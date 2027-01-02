package server

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"

	"connectrpc.com/connect"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/fsm"
	"github.com/scm2342/magrathea/internal/sign"
	"github.com/scm2342/magrathea/internal/store"
	"google.golang.org/protobuf/proto"
)

// The enrollment without quorum (plans/07, plans/08 G3, question 100). When the cluster can not accept an
// EnrollDevice command and the token is a profile token, the node enrolls the device with an address of its IP
// pool lease and within its part of the token uses, and keeps the node-signed command in its local queue
// (local_queue). Until the cluster has the device, the node knows it from an overlay: a copy of its state with
// the queued commands applied by an FSM. ReplicateLogs sends the queue when quorum returns.

// queuedEnroll is an EnrollDevice command of the local queue that the cluster has not committed.
type queuedEnroll struct {
	seq   int64
	entry []byte
	p     *raftv1.EnrollDevice
	oidc  bool // an EnrollOidcDevice (question 210): only the bootstrap certificate until the cluster has it
	// k8s: an EnrollK8sProxy (plan 56 §5.5): the new keys of the device of a publication; p is then empty.
	k8s *raftv1.EnrollK8SProxy
}

// overlay is the copy of the state with the queued commands.
type overlay struct {
	mu   sync.Mutex
	db   *sql.DB
	path string
	key  string // applied index and the last queue sequence of the copy
}

// queued returns the EnrollDevice commands of the local queue that are not committed and not failed.
func (s *Server) queued(ctx context.Context) ([]queuedEnroll, error) {
	rows, err := s.cfg.Local.QueryContext(ctx, `SELECT seq, payload FROM local_queue WHERE command_type IN (?, ?, ?)
		AND committed_ms IS NULL ORDER BY seq`, int64(raftv1.CommandType_COMMAND_TYPE_ENROLL_DEVICE),
		int64(raftv1.CommandType_COMMAND_TYPE_ENROLL_OIDC_DEVICE), int64(raftv1.CommandType_COMMAND_TYPE_ENROLL_K8S_PROXY))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []queuedEnroll
	for rows.Next() {
		var q queuedEnroll
		if err := rows.Scan(&q.seq, &q.entry); err != nil {
			return nil, err
		}
		env := &raftv1.Envelope{}
		q.p = &raftv1.EnrollDevice{}
		if proto.Unmarshal(q.entry, env) != nil {
			return nil, fmt.Errorf("server: local queue entry %d is malformed", q.seq)
		}
		if env.GetType() == raftv1.CommandType_COMMAND_TYPE_ENROLL_K8S_PROXY {
			q.k8s = &raftv1.EnrollK8SProxy{}
			if proto.Unmarshal(env.GetPayload(), q.k8s) != nil {
				return nil, fmt.Errorf("server: local queue entry %d is malformed", q.seq)
			}
		} else if env.GetType() == raftv1.CommandType_COMMAND_TYPE_ENROLL_OIDC_DEVICE {
			o := &raftv1.EnrollOidcDevice{}
			if proto.Unmarshal(env.GetPayload(), o) != nil || o.GetDevice() == nil {
				return nil, fmt.Errorf("server: local queue entry %d is malformed", q.seq)
			}
			q.p, q.oidc = o.GetDevice(), true
		} else if proto.Unmarshal(env.GetPayload(), q.p) != nil {
			return nil, fmt.Errorf("server: local queue entry %d is malformed", q.seq)
		}
		out = append(out, q)
	}
	return out, rows.Err()
}

// view returns the database to read devices from: the state, or the overlay when the local queue has devices.
func (s *Server) view(ctx context.Context) (*sql.DB, error) {
	qs, err := s.queued(ctx)
	if err != nil {
		return nil, err
	}
	s.over.mu.Lock()
	defer s.over.mu.Unlock()
	if len(qs) == 0 {
		s.dropOverlay()
		return s.cfg.State, nil
	}
	var index uint64
	if err := s.cfg.State.QueryRowContext(ctx, `SELECT applied_index FROM fsm_state`).Scan(&index); err != nil {
		return nil, err
	}
	key := fmt.Sprintf("%d/%d", index, qs[len(qs)-1].seq)
	if s.over.db != nil && s.over.key == key {
		return s.over.db, nil
	}
	db, path, err := s.buildOverlay(ctx, index, qs)
	if err != nil {
		return nil, err
	}
	s.dropOverlay()
	s.over.db, s.over.path, s.over.key = db, path, key
	return db, nil
}

// dropOverlay closes and deletes the overlay (s.over.mu is held).
func (s *Server) dropOverlay() {
	if s.over.db != nil {
		s.over.db.Close()
		os.RemoveAll(filepath.Dir(s.over.path)) // the directory of the copy (F07)
		s.over.db = nil
	}
}

// buildOverlay copies the state (VACUUM INTO) and applies the queued commands with an FSM. A command that the
// FSM rejects is not in the overlay; the replay reports it.
func (s *Server) buildOverlay(ctx context.Context, index uint64, qs []queuedEnroll) (*sql.DB, string, error) {
	// A new directory of mode 0700 (F07): no other user can make a file with the name of the copy first.
	dir, err := os.MkdirTemp("", "magrathea-overlay-*")
	if err != nil {
		return nil, "", err
	}
	path := filepath.Join(dir, "overlay.db")
	if _, err := s.cfg.State.ExecContext(ctx, `VACUUM INTO ?`, path); err != nil {
		os.RemoveAll(dir)
		return nil, "", fmt.Errorf("server: overlay copy: %w", err)
	}
	db, err := sql.Open("sqlite", store.URI(path, "_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)"))
	if err != nil {
		os.RemoveAll(filepath.Dir(path))
		return nil, "", err
	}
	var fp []byte
	if err := db.QueryRowContext(ctx, `SELECT body_hash FROM manifests WHERE version = 1`).Scan(&fp); err != nil {
		db.Close()
		os.RemoveAll(filepath.Dir(path))
		return nil, "", err
	}
	m, err := fsm.New(db, fsm.Config{NetworkFingerprint: fp})
	if err != nil {
		db.Close()
		os.RemoveAll(filepath.Dir(path))
		return nil, "", err
	}
	for i, q := range qs {
		// The seal of this node, as for the log (raftApply): the state machine refuses an entry without it (F08).
		entry, err := s.seal(q.entry)
		if err != nil {
			db.Close()
			os.RemoveAll(filepath.Dir(path))
			return nil, "", err
		}
		res, err := m.Apply(ctx, index+1+uint64(i), 0, entry)
		if err != nil {
			db.Close()
			os.RemoveAll(filepath.Dir(path))
			return nil, "", err
		}
		if res.Rejected() {
			s.log.Warn("queued enrollment not in the overlay", "device", q.p.GetDeviceId(), "reason", res.Reason)
		}
	}
	return db, path, nil
}

// isQueued reports whether the device is only in the local queue (not in the state).
func (s *Server) isQueued(ctx context.Context, id string) bool {
	var n int
	if err := s.cfg.State.QueryRowContext(ctx, `SELECT count(*) FROM devices WHERE id = ?`, id).Scan(&n); err != nil || n > 0 {
		return false
	}
	qs, err := s.queued(ctx)
	if err != nil {
		return false
	}
	for _, q := range qs {
		if q.p.GetDeviceId() == id {
			return true
		}
	}
	return false
}

// queuedOidc reports whether the device is an enrollment with OIDC of the local queue (question 210).
func (s *Server) queuedOidc(ctx context.Context, id string) bool {
	qs, err := s.queued(ctx)
	if err != nil {
		return false
	}
	for _, q := range qs {
		if q.p.GetDeviceId() == id {
			return q.oidc
		}
	}
	return false
}

// enrollQueued makes the EnrollDevice command of an enrollment without quorum (question 100): only for a profile
// token that is valid now and has uses left in the part of this node, with an address of the IP pool lease of
// this node. It puts the command into the local queue and returns it.
func (s *Server) enrollQueued(ctx context.Context, p *raftv1.EnrollDevice, networkID string) error {
	var kind string
	var maxUses, uses, expires int64
	var revoked sql.NullInt64
	err := s.cfg.State.QueryRowContext(ctx, `SELECT kind, max_uses, uses, expires_ms, revoked_ms FROM tokens WHERE hash = ?`,
		p.GetTokenHash()).Scan(&kind, &maxUses, &uses, &expires, &revoked)
	if err != nil {
		return err
	}
	unavailable := func(msg string) error {
		return connect.NewError(connect.CodeUnavailable, errors.New("the cluster has no quorum: "+msg))
	}
	if _, fixed, err := fsm.TokenAddress(ctx, s.cfg.State, p.GetTokenHash()); err != nil {
		return err
	} else if fixed {
		return unavailable("a token with a fixed address needs quorum")
	}
	switch {
	case kind != "profile":
		return unavailable("a user token needs quorum (single use)")
	case revoked.Valid || expires <= p.GetTimeMs():
		return connect.NewError(connect.CodeFailedPrecondition, errors.New("the token is revoked or expired"))
	}
	qs, err := s.queued(ctx)
	if err != nil {
		return err
	}
	usedHosts := map[string]bool{}
	local := int64(0)
	for _, q := range qs {
		usedHosts[q.p.GetIp4()] = true
		if string(q.p.GetTokenHash()) == string(p.GetTokenHash()) {
			local++
		}
	}
	if maxUses > 0 {
		// The part of this node: the uses that are left, divided by the active nodes (plans/07).
		var nodes int64
		if err := s.cfg.State.QueryRowContext(ctx, `SELECT count(*) FROM nodes WHERE state = 'active'`).Scan(&nodes); err != nil {
			return err
		}
		if share := (maxUses - uses) / max(nodes, 1); local >= share {
			return unavailable(fmt.Sprintf("the part of this node of the token uses (%d) is used", share))
		}
	}
	ip4, ip6, err := s.leaseAddrs(ctx, networkID, p.GetTimeMs(), usedHosts)
	if err != nil {
		return err
	}
	p.Ip4, p.Ip6 = ip4, ip6
	signed, err := sign.SignMessage(sign.PurposeRaftCommand, p, s.signer)
	if err != nil {
		return err
	}
	entry, err := proto.Marshal(&raftv1.Envelope{Version: 1, Type: raftv1.CommandType_COMMAND_TYPE_ENROLL_DEVICE,
		Payload: signed.GetBody(), Signer: s.cfg.NodeID, Signatures: signed.GetSignatures()})
	if err != nil {
		return err
	}
	if _, err := s.cfg.Local.ExecContext(ctx, `INSERT INTO local_queue (command_type, payload, created_ms) VALUES (?, ?, ?)`,
		int64(raftv1.CommandType_COMMAND_TYPE_ENROLL_DEVICE), entry, s.cfg.Now().UnixMilli()); err != nil {
		return err
	}
	s.metrics.queued.Inc()
	return nil
}

// replayQueue sends the queued enrollments to the cluster (question 100). It returns false when an entry is still
// queued (no quorum): the issue logs wait, because their devices are not in the state yet. A rejected entry is
// marked with its error and an alert.
func (s *Server) replayQueue(ctx context.Context) (bool, error) {
	qs, err := s.queued(ctx)
	if err != nil || len(qs) == 0 {
		return err == nil, err
	}
	for _, q := range qs {
		res, err := s.raftApply(ctx, q.entry)
		if err != nil {
			return false, nil // still no quorum
		}
		reason := sql.NullString{}
		if res.Rejected() && q.k8s != nil {
			reason = sql.NullString{String: res.Reason, Valid: true}
			s.log.Error("queued keys of a Kubernetes proxy rejected by the cluster: the proxy enrolls again",
				"publication", q.k8s.GetPublicationId(), "reason", res.Reason)
			s.metrics.alerts.WithLabelValues("queued_enrollment_rejected").Inc()
		} else if res.Rejected() {
			reason = sql.NullString{String: res.Reason, Valid: true}
			s.log.Error("queued enrollment rejected by the cluster: the device has certificates, but the cluster does not know it",
				"device", q.p.GetDeviceId(), "name", q.p.GetName(), "reason", res.Reason)
			s.metrics.alerts.WithLabelValues("queued_enrollment_rejected").Inc()
		} else {
			s.log.Info("queued enrollment committed", "device", q.p.GetDeviceId(), "name", q.p.GetName())
		}
		if _, err := s.cfg.Local.ExecContext(ctx, `UPDATE local_queue SET committed_ms = ?, error = ? WHERE seq = ?`,
			s.cfg.Now().UnixMilli(), reason, q.seq); err != nil {
			return false, err
		}
	}
	return true, nil
}

// leaseAddrs returns an address of the IP pool lease of this node that the queue does not use (usedHosts: the IPv4
// addresses of the queue).
func (s *Server) leaseAddrs(ctx context.Context, networkID string, timeMs int64, usedHosts map[string]bool) (string, string, error) {
	unavailable := func(msg string) error {
		return connect.NewError(connect.CodeUnavailable, errors.New("the cluster has no quorum: "+msg))
	}
	// An address of the lease that the queue does not use.
	// Not an address that a token reserves (question 175): the lease loop releases it for the token.
	reserved, err := fsm.LeaseRequests(ctx, s.cfg.State, s.cfg.NodeID, timeMs)
	if err != nil {
		return "", "", err
	}
	rows, err := s.cfg.State.QueryContext(ctx, `SELECT host_number FROM ip_leases WHERE node_id = ? ORDER BY host_number DESC`,
		s.cfg.NodeID)
	if err != nil {
		return "", "", err
	}
	var hosts []uint32
	for rows.Next() {
		var h uint32
		if err := rows.Scan(&h); err != nil {
			rows.Close()
			return "", "", err
		}
		if !slices.Contains(reserved, h) { // only valid tokens (not expired, uses left) reserve an address
			hosts = append(hosts, h)
		}
	}
	rows.Close()
	ip4, ip6 := "", ""
	for _, h := range hosts {
		a4, a6, err := fsm.HostAddrs(ctx, s.cfg.State, networkID, h)
		if err != nil {
			return "", "", err
		}
		if !usedHosts[a4.String()] {
			ip4, ip6 = a4.String(), a6.String()
			break
		}
	}
	if ip4 == "" {
		return "", "", unavailable("the IP pool lease of this node is used")
	}
	return ip4, ip6, nil
}
