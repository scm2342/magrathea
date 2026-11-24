package fsm

import (
	"context"
	"crypto/sha256"
	"net/url"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/manifest"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/proto"
)

// addNode adds a server node (plans/23, question 95): the request of the new node (signed by its key) and the next
// cluster manifest with it, signed by the offline root or a majority of the voters (the same rules as the agents).
func (c *changeSet) addNode(ctx context.Context, o *raftv1.AddNode) error {
	if err := c.require(rolesAdmin, "AddNode"); err != nil {
		return err
	}
	req := &signv1.NodeJoinRequest{}
	if err := proto.Unmarshal(o.GetRequest().GetBody(), req); err != nil {
		return reject("malformed node request")
	}
	if len(req.GetApiPubkey()) != 32 || len(req.GetTlsSpkiHash()) != 32 {
		return reject("node request: key sizes")
	}
	if err := sign.VerifyAll(sign.PurposeNodeJoin, o.GetRequest(), sign.PublicKey{Algorithm: signv1.Algorithm_ALGORITHM_ED25519,
		Key: req.GetApiPubkey()}); err != nil {
		return reject("node request: signature of the new node key: %v", err)
	}
	switch {
	case !ids.Valid(ids.Node, req.GetNodeId()):
		return reject("node ID %q invalid", req.GetNodeId())
	case !validName(req.GetName()):
		return reject("node name %q is not a DNS label", req.GetName())
	case o.GetRole() != "voter" && o.GetRole() != "nonvoter":
		return reject("node role %q (voter or nonvoter)", o.GetRole())
	case len(req.GetEndpoints()) == 0 || len(req.GetApiEndpoints()) == 0:
		return reject("node request: no endpoints")
	}
	for _, e := range req.GetEndpoints() {
		if err := checkText("endpoint", e, 255); err != nil {
			return err
		}
	}
	for _, e := range req.GetApiEndpoints() {
		u, err := url.Parse(e)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.Path != "" || len(e) > 255 {
			return reject("API endpoint %q (https://host:port)", e)
		}
	}
	if taken, err := c.exists(ctx, `SELECT 1 FROM nodes WHERE id = ? OR (network_id = ? AND name = ? AND state = 'active')`,
		req.GetNodeId(), c.net.id, req.GetName()); err != nil {
		return err
	} else if taken {
		return reject("node %s or name %q exists", req.GetNodeId(), req.GetName())
	}
	ca, caFP, err := parseNodeCA(req.GetCaCertificate(), c.now)
	if err != nil {
		return err
	}
	if used, err := c.exists(ctx, `SELECT 1 FROM node_cas WHERE fingerprint = ?`, caFP); err != nil {
		return err
	} else if used {
		return reject("the CA of the node is in use")
	}

	// The next manifest: the chain of the state, then the new manifest with the rules of the agents.
	chain, err := loadChain(ctx, c.apply, c.net.id)
	if err != nil {
		return err
	}
	prev := chain.Current()
	if err := chain.Append(o.GetManifest()); err != nil {
		return reject("the manifest with the new node: %v", err)
	}
	next := chain.Current()
	role := signv1.ManifestNode_ROLE_VOTER
	if o.GetRole() == "nonvoter" {
		role = signv1.ManifestNode_ROLE_NONVOTER
	}
	want := append(append([]*signv1.ManifestNode{}, prev.GetNodes()...), &signv1.ManifestNode{Id: req.GetNodeId(),
		Name: req.GetName(), Role: role, ApiPubkey: req.GetApiPubkey(), TlsSpkiHash: req.GetTlsSpkiHash(),
		CaCertificate: req.GetCaCertificate(), Endpoints: req.GetEndpoints(), ApiEndpoints: req.GetApiEndpoints()})
	if len(next.GetNodes()) != len(want) || !proto.Equal(&signv1.Manifest{RootPubkey: next.GetRootPubkey(),
		Nodes: next.GetNodes(), RemovedCaFingerprints: next.GetRemovedCaFingerprints()}, &signv1.Manifest{
		RootPubkey: prev.GetRootPubkey(), Nodes: want, RemovedCaFingerprints: prev.GetRemovedCaFingerprints()}) {
		return reject("the manifest is not the current manifest with the new node")
	}

	// The host number: the smallest free number of the nodes (1 to 15; devices start at 16).
	host := uint32(0)
	for h := uint32(1); h < FirstDeviceHost; h++ {
		if used, err := c.exists(ctx, `SELECT 1 FROM ip_allocations WHERE network_id = ? AND host_number = ?`, c.net.id, h); err != nil {
			return err
		} else if !used {
			host = h
			break
		}
	}
	if host == 0 {
		return reject("no free node address (at most %d nodes)", FirstDeviceHost-1)
	}
	p4, err := parseCIDR4(c.net.cidr4)
	if err != nil {
		return err
	}
	p6, err := parseCIDR6(c.net.cidr6)
	if err != nil {
		return err
	}
	ip4, ip6, err := hostAddrs(p4, p6, host)
	if err != nil {
		return err
	}
	signedM, err := proto.MarshalOptions{Deterministic: true}.Marshal(o.GetManifest())
	if err != nil {
		return err
	}
	bodyHash := sha256.Sum256(o.GetManifest().GetBody())
	for _, s := range []stmt{
		{`INSERT INTO nodes VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, 'active', ?)`, []any{req.GetNodeId(), c.net.id, req.GetName(),
			o.GetRole(), ip4.String(), ip6.String(), req.GetApiPubkey(), req.GetTlsSpkiHash(), c.now}},
		{`INSERT INTO ip_allocations VALUES (?, ?, NULL, ?, NULL)`, []any{c.net.id, host, req.GetNodeId()}},
		{`INSERT INTO node_cas VALUES (?, ?, ?, ?, ?, 'active')`, []any{caFP, c.net.id, req.GetNodeId(),
			req.GetCaCertificate(), ca.NotAfter().UnixMilli()}},
		{`INSERT INTO manifests VALUES (?, ?, ?, ?)`, []any{c.net.id, next.GetVersion(), signedM, bodyHash[:]}},
	} {
		if err := c.exec(ctx, s.q, s.args...); err != nil {
			return err
		}
	}
	for _, e := range req.GetEndpoints() {
		if err := c.exec(ctx, `INSERT INTO node_endpoints VALUES (?, ?)`, req.GetNodeId(), e); err != nil {
			return err
		}
	}
	return nil
}

// loadChain returns the manifest chain of the state, verified from version 1 (the fingerprint of the network).
func loadChain(ctx context.Context, a *apply, networkID string) (*manifest.Chain, error) {
	rows, err := a.tx.QueryContext(ctx, `SELECT signed FROM manifests WHERE network_id = ? ORDER BY version`, networkID)
	if err != nil {
		return nil, err
	}
	var raws [][]byte
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			rows.Close()
			return nil, err
		}
		raws = append(raws, raw)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	var chain *manifest.Chain
	for i, raw := range raws {
		s := &signv1.Signed{}
		if err := proto.Unmarshal(raw, s); err != nil {
			return nil, err
		}
		if i == 0 {
			// Version 1 of the state is the trust anchor (InitNetwork checked it against the fingerprint); the preview
			// has no configuration.
			if chain, err = manifest.New(s, manifest.Fingerprint(s)); err != nil {
				return nil, err
			}
			continue
		}
		if err := chain.Append(s); err != nil {
			return nil, err
		}
	}
	if chain == nil {
		return nil, reject("no manifest")
	}
	return chain, nil
}
