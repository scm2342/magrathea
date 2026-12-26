package server

import (
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/internal/pki"
	"github.com/scm2342/magrathea/internal/policy"
	"github.com/scm2342/magrathea/internal/statemodel"
	"go.yaml.in/yaml/v3"
)

// IssueUnmanagedCertificate issues the certificate of an unmanaged device (plans/25, ADR-0036) in the window of an
// AuthorizeUnmanagedCertificate, for the Nebula public key that the admin gave, and returns the parts of its
// configuration: the CA bundle, the lighthouses, the compiled firewall and the unsafe routes of the device.
func (a *adminService) IssueUnmanagedCertificate(ctx context.Context, req *connect.Request[apiv1.IssueUnmanagedCertificateRequest]) (*connect.Response[apiv1.IssueUnmanagedCertificateResponse], error) {
	s := a.s
	user, err := s.caller(ctx, adminRoles)
	if err != nil {
		return nil, err
	}
	n, err := s.network(ctx)
	if err != nil {
		return nil, err
	}
	var id string
	var gate, until, lifetimeMs int64
	err = s.cfg.State.QueryRowContext(ctx, `SELECT d.id, n.unmanaged_max_lifetime_ms, u.issue_until_ms, u.issue_lifetime_ms
		FROM devices d JOIN unmanaged_devices u ON u.device_id = d.id JOIN networks n ON n.id = d.network_id
		WHERE d.name = ? AND d.state = 'active'`, req.Msg.GetDevice()).Scan(&id, &gate, &until, &lifetimeMs)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, connect.NewError(connect.CodeNotFound, fmt.Errorf("no active unmanaged device %q", req.Msg.GetDevice()))
	}
	if err != nil {
		return nil, err
	}
	now := s.cfg.Now()
	switch {
	case gate == 0:
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("unmanaged clients are off in this network"))
	case now.UnixMilli() >= until:
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("no authorization: an admin must "+
			"authorize the certificate first (magrathea admin unmanaged renew), and the window is 1 hour"))
	}
	var state string
	if err := s.cfg.State.QueryRowContext(ctx, `SELECT state FROM nodes WHERE id = ?`, s.cfg.NodeID).Scan(&state); err != nil {
		return nil, err
	}
	if state != "active" {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("this server node was removed from the network"))
	}
	d, err := loadDevice(ctx, s.cfg.State, id)
	if err != nil {
		return nil, err
	}
	unsafe, err := statemodel.UnsafeNetworks(ctx, s.cfg.State, d.id)
	if err != nil {
		return nil, err
	}
	ca, err := s.signingCA(ctx)
	if err != nil {
		return nil, err
	}
	lifetime := min(time.Duration(min(lifetimeMs, gate))*time.Millisecond, ca.Certificate().NotAfter().Sub(now)-time.Minute)
	proof, err := s.proof(ctx, "unmanaged", d.id) // ADR-0052
	if err != nil {
		return nil, err
	}
	// An unmanaged device has no limits (plan 68 §4.1, SEC-14): no cap.
	c, err := issueCert(ca, pki.HostCertRequest{Name: d.certName(n.zone),
		Networks:       []netip.Prefix{netip.PrefixFrom(d.ip4, n.cidr4.Bits()), netip.PrefixFrom(d.ip6, n.cidr6.Bits())},
		UnsafeNetworks: unsafe, Groups: d.groups, PublicKey: d.nebulaPub, Lifetime: lifetime, Proof: proof}, now, nil)
	if err != nil {
		s.metrics.certs.WithLabelValues("unmanaged", "error").Inc()
		return nil, err
	}
	s.metrics.certs.WithLabelValues("unmanaged", "ok").Inc()
	pem, err := c.MarshalPEM()
	if err != nil {
		return nil, err
	}
	if err := s.recordIssued(ctx, d.id, d.keyEpoch, "operational", d.groups, proof.Line, c.Fingerprint, c.NotBefore(), c.NotAfter(), now); err != nil {
		return nil, err
	}
	s.audit(ctx, user, auditUnmanagedCert, d.id, map[string]any{"lifetime_ms": lifetime.Milliseconds(),
		"not_after_ms": c.NotAfter().UnixMilli()})
	s.log.Info("certificate of an unmanaged device", "device", d.id, "not_after", c.NotAfter())

	// The parts of the configuration: from the bundle that the node compiles for the device.
	snap, err := s.config(ctx)
	if err != nil {
		return nil, err
	}
	b := snap.bundles[d.id]
	if b == nil {
		return nil, errors.New("server: no configuration for the device")
	}
	var nc nebulaConfig
	if err := yaml.Unmarshal(b.GetNebulaConfig(), &nc); err != nil {
		return nil, err
	}
	resp := &apiv1.IssueUnmanagedCertificateResponse{Certificate: pem, CaBundle: b.GetCaBundle(), Name: d.certName(n.zone),
		Ip4: d.ip4.String(), Ip6: d.ip6.String(), NotAfterMs: c.NotAfter().UnixMilli(), Network: n.name}
	// Nebula before 1.12 (for example 1.10 of nixpkgs) refuses a rule without a port; the agent has a newer one.
	for _, rules := range [][]policy.FirewallRule{nc.Firewall.Inbound, nc.Firewall.Outbound} {
		for i := range rules {
			if rules[i].Port == "" {
				rules[i].Port = "any"
			}
		}
	}
	if resp.Firewall, err = yaml.Marshal(map[string]any{"firewall": nc.Firewall}); err != nil {
		return nil, err
	}
	if nc.Tun != nil {
		if resp.Tun, err = yaml.Marshal(map[string]any{"tun": nc.Tun}); err != nil {
			return nil, err
		}
	}
	for _, fp := range b.GetBlocklist() {
		resp.Blocklist = append(resp.Blocklist, hex.EncodeToString(fp))
	}
	for _, node := range b.GetServerNodes() {
		resp.Lighthouses = append(resp.Lighthouses, &apiv1.UnmanagedLighthouse{Node: node.GetNodeId(), Ip4: node.GetIp4(),
			Endpoints: nc.StaticHostMap[node.GetIp4()]})
	}
	return connect.NewResponse(resp), nil
}
