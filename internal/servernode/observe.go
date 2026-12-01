package servernode

import (
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	"github.com/scm2342/magrathea/internal/nebulactl"
	"github.com/scm2342/magrathea/internal/server"
	"github.com/scm2342/magrathea/internal/store"
)

// unloggedGrace: a certificate of a cluster CA in the hostmap that no issue log has after this time is an anomaly
// (plans/02, question 99): the issue logs replicate within minutes.
var unloggedGrace = 10 * time.Minute

// unloggedReport is a certificate to report (ReportUnloggedCert).
type unloggedReport struct {
	fingerprint, issuer []byte
	name                string
	firstSeen           time.Time
}

// unlogged compares the certificates of the tunnels with the issue logs (question 99). cas are the CAs of the
// cluster by hex fingerprint; known reports whether an issue log (replicated or local) has a fingerprint. seen has
// the first time of each unknown certificate; unlogged updates it and returns the certificates that are unknown
// for longer than the grace time. A certificate of another CA is not checked. The own certificate of a node (its
// CA, its overlay address) is not in an issue log and is not checked.
func unlogged(tunnels []nebulactl.Tunnel, cas map[string]server.ClusterCA, known func([]byte) bool, seen map[string]time.Time,
	now time.Time, grace time.Duration) []unloggedReport {
	var out []unloggedReport
	current := map[string]bool{}
	for _, t := range tunnels {
		if t.Cert == nil {
			continue
		}
		ca, ok := cas[t.Cert.Details.Issuer]
		if !ok {
			continue
		}
		if nodeCert(t, ca) {
			continue
		}
		fp, err := hex.DecodeString(t.Cert.Fingerprint)
		issuer, err2 := hex.DecodeString(t.Cert.Details.Issuer)
		if err != nil || err2 != nil || len(fp) != 32 || len(issuer) != 32 {
			continue
		}
		current[t.Cert.Fingerprint] = true
		if known(fp) {
			delete(seen, t.Cert.Fingerprint)
			continue
		}
		first, ok := seen[t.Cert.Fingerprint]
		if !ok {
			seen[t.Cert.Fingerprint] = now
			continue
		}
		if now.Sub(first) >= grace {
			out = append(out, unloggedReport{fingerprint: fp, issuer: issuer, name: t.Cert.Details.Name, firstSeen: first})
		}
	}
	for fp := range seen {
		if !current[fp] {
			delete(seen, fp)
		}
	}
	return out
}

// nodeCert reports whether the certificate is the own certificate of the node of its CA: its first network is the
// overlay address of that node.
func nodeCert(t nebulactl.Tunnel, ca server.ClusterCA) bool {
	if len(t.Cert.Details.Networks) == 0 {
		return false
	}
	p, err := netip.ParsePrefix(t.Cert.Details.Networks[0])
	return err == nil && p.Addr() == ca.IP4
}

// watchUnlogged runs the observation check of question 99 each minute on the Nebula of this node (a lighthouse).
func (rt *runtime) watchUnlogged(ctx context.Context) {
	seen := map[string]time.Time{}
	reported := map[string]bool{}
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		tunnels, err := nebulactl.New(rt.cfg.NebulaSocket, 5*time.Second).Hostmap()
		if err != nil {
			continue // Nebula is starting or restarting
		}
		cas, err := rt.srv.ClusterCAs(ctx)
		if err != nil {
			rt.log.Warn("issue log comparison", "error", err)
			continue
		}
		known := func(fp []byte) bool { ok, err := rt.srv.CertLogged(ctx, fp); return ok || err != nil }
		for _, r := range unlogged(tunnels, cas, known, seen, time.Now(), unloggedGrace) {
			key := hex.EncodeToString(r.fingerprint)
			if reported[key] {
				continue
			}
			rt.log.Error("a certificate of a cluster CA is not in an issue log", "name", r.name, "fingerprint", key,
				"first_seen", r.firstSeen)
			if err := rt.srv.ReportUnloggedCert(ctx, r.fingerprint, r.issuer, r.name, r.firstSeen); err != nil {
				rt.log.Warn("report the certificate", "error", err)
				continue
			}
			reported[key] = true
		}
	}
}

// watchPresence reports every server.PresenceInterval the devices that this node sees (release 0.19, plan 33): the
// tunnels of its Nebula and the long-polls of the agents. Without its Nebula (starting), only the long-polls.
func (rt *runtime) watchPresence(ctx context.Context) {
	interval := server.PresenceInterval
	// Only for the VM tests: a shorter interval (MAGRATHEA_PRESENCE_INTERVAL, for example 20s).
	if d, err := time.ParseDuration(os.Getenv("MAGRATHEA_PRESENCE_INTERVAL")); err == nil && d >= time.Second {
		interval = d
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		var addrs []netip.Addr
		if tunnels, err := nebulactl.New(rt.cfg.NebulaSocket, 5*time.Second).Hostmap(); err == nil {
			for _, tn := range tunnels {
				for _, v := range tn.VpnAddrs {
					if a, err := netip.ParseAddr(v); err == nil {
						addrs = append(addrs, a)
					}
				}
			}
		}
		if _, err := rt.srv.ReportPresence(ctx, addrs); err != nil && ctx.Err() == nil {
			rt.log.Warn("presence report", "error", err)
		}
	}
}

// watchPaths reports the live paths each minute (release 0.25, plan 34, ADR-0056): of the hostmap of this node and
// of the reports of its devices. Unchanged paths only every few minutes (server.ReportPaths).
func (rt *runtime) watchPaths(ctx context.Context) {
	interval := time.Minute
	if d, err := time.ParseDuration(os.Getenv("MAGRATHEA_PRESENCE_INTERVAL")); err == nil && d >= time.Second {
		interval = d // only for the VM tests
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		tunnels, err := nebulactl.New(rt.cfg.NebulaSocket, 5*time.Second).Hostmap()
		if err != nil {
			continue
		}
		if _, err := rt.srv.ReportPaths(ctx, tunnels); err != nil && ctx.Err() == nil {
			rt.log.Warn("paths report", "error", err)
		}
	}
}

// RevokeLocal revokes a device on the node of dir without quorum and without an admin session (plans/07: root
// access on the node): `magrathea server revoke-local`. The running node blocks the device at its next
// configuration; without a signed statement, the cluster does not get the revocation: an admin must revoke the
// device in the cluster too (until then, an alert). device is a device ID or a name. It returns the device ID.
func RevokeLocal(ctx context.Context, dir, device string) (string, error) {
	state, err := store.Open(ctx, filepath.Join(dir, "state.db"), store.KindState)
	if err != nil {
		return "", err
	}
	defer state.Close()
	local, err := store.Open(ctx, filepath.Join(dir, "local.db"), store.KindLocal)
	if err != nil {
		return "", err
	}
	defer local.Close()
	var id string
	err = state.QueryRowContext(ctx, `SELECT id FROM devices WHERE (id = ? OR name = ?) AND state <> 'revoked'`, device, device).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", fmt.Errorf("servernode: no device %q that is not revoked", device)
	}
	if err != nil {
		return "", err
	}
	_, err = local.ExecContext(ctx, `INSERT INTO local_revocations VALUES (?, NULL, 'root', ?, NULL, NULL)
		ON CONFLICT (device_id) DO NOTHING`, id, time.Now().UnixMilli())
	return id, err
}
