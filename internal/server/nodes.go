package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/credential"
	"github.com/scm2342/magrathea/internal/fsm"
	"github.com/scm2342/magrathea/internal/manifest"
	"github.com/scm2342/magrathea/internal/sign"
	"github.com/scm2342/magrathea/internal/textsafe"
	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/nacl/box"
	"google.golang.org/protobuf/proto"
)

// membership is the Raft membership of the node (internal/raftnode.Node; the fakes of the tests have none).
type membership interface {
	Servers() (map[string]bool, error)
	Leader() string
}

// currentChain returns the manifest chain of the state.
func (s *Server) currentChain(ctx context.Context) (*manifest.Chain, error) {
	rows, err := s.cfg.State.QueryContext(ctx, `SELECT signed FROM manifests ORDER BY version`)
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
	var chain *manifest.Chain
	for _, raw := range raws {
		m := &signv1.Signed{}
		if err := proto.Unmarshal(raw, m); err != nil {
			return nil, err
		}
		if chain == nil {
			chain, err = manifest.New(m, manifest.Fingerprint(m))
		} else {
			err = chain.Append(m)
		}
		if err != nil {
			return nil, err
		}
	}
	if chain == nil {
		return nil, errors.New("server: no manifest")
	}
	return chain, nil
}

// ListNodes returns the server nodes of the state with their Raft membership (plans/23). The role monitor gets only
// the ID and the name of each node: the monitor commands ask each node for its telemetry (plan 55).
func (a *adminService) ListNodes(ctx context.Context, _ *connect.Request[apiv1.ListNodesRequest]) (*connect.Response[apiv1.ListNodesResponse], error) {
	s := a.s
	if _, err := s.caller(ctx, readRoles); err != nil {
		if _, err := s.caller(ctx, monitorRoles); err != nil {
			return nil, err
		}
		return s.monitorNodes(ctx)
	}
	chain, err := s.currentChain(ctx)
	if err != nil {
		return nil, err
	}
	cur := chain.Current()
	resp := &apiv1.ListNodesResponse{ManifestVersion: cur.GetVersion(), OfflineRoot: len(cur.GetRootPubkey()) > 0,
		AnsweredBy: s.cfg.NodeID, Fingerprint: hex.EncodeToString(manifest.Fingerprint(chain.Signed(0)[0]))}
	var servers map[string]bool
	leader := ""
	if m, ok := s.cfg.Raft.(membership); ok {
		servers, _ = m.Servers()
		leader = m.Leader()
	}
	api := map[string][]string{}
	cas := map[string]*signv1.ManifestNode{}
	for _, n := range cur.GetNodes() {
		api[n.GetId()], cas[n.GetId()] = n.GetApiEndpoints(), n
	}
	rows, err := s.cfg.State.QueryContext(ctx, `SELECT n.id, n.name, n.role, n.ip4, coalesce(v.binary_version, ''), n.credentials = 1,
			n.strict_outbound = 1, n.relay = 1, coalesce(v.signer_state, ''), coalesce(v.key_protection, '')
		FROM nodes n LEFT JOIN node_versions v ON v.node_id = n.id WHERE n.state = 'active' ORDER BY n.name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		n := &apiv1.ServerNode{}
		if err := rows.Scan(&n.Id, &n.Name, &n.Role, &n.Ip4, &n.Version, &n.Credentials, &n.StrictOutbound,
			&n.Relay, &n.SignerState, &n.KeyProtection); err != nil {
			return nil, err
		}
		switch voter, ok := servers[n.GetId()]; {
		case servers == nil:
			n.Raft = "unknown"
		case !ok:
			n.Raft = "missing"
		case voter:
			n.Raft = "voter"
		default:
			n.Raft = "nonvoter"
		}
		n.Leader, n.ApiEndpoints = n.GetId() == leader, api[n.GetId()]
		if mn := cas[n.GetId()]; mn != nil { // ADR-0047
			n.CaNotAfterMs, n.NextCaNotAfterMs = caNotAfter(mn.GetCaCertificate()), caNotAfter(mn.GetNextCaCertificate())
		}
		resp.Nodes = append(resp.Nodes, n)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	for _, n := range resp.Nodes { // plan 26
		if err := s.cfg.State.QueryRowContext(ctx, `SELECT next_ca FROM ca_rotations WHERE node_id = ?`,
			n.GetId()).Scan(&n.ProposedCa); err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
		if err := s.nodeKeysInfo(ctx, n); err != nil {
			return nil, err
		}
		if n.Groups, err = column(ctx, s.cfg.State, `SELECT g.name FROM node_groups ng JOIN groups g ON g.id = ng.group_id
			WHERE ng.node_id = ? AND g.deleted_ms IS NULL ORDER BY g.name`, n.GetId()); err != nil {
			return nil, err
		}
	}
	if err := s.voterInfo(ctx, resp); err != nil {
		return nil, err
	}
	return connect.NewResponse(resp), nil
}

// voterInfo adds the voter management, the warnings and the recommendation to resp (plans/23, questions 96, 98).
func (s *Server) voterInfo(ctx context.Context, resp *apiv1.ListNodesResponse) error {
	if err := s.cfg.State.QueryRowContext(ctx, `SELECT voter_management, voter_target, max_replica_staleness_ms, node_routing,
			unmanaged_max_lifetime_ms, restricted_ms, pending_expiry_ms, restricted_for_users FROM networks`).Scan(
		&resp.VoterManagement, &resp.VoterTarget, &resp.MaxReplicaStalenessMs, &resp.NodeRouting,
		&resp.UnmanagedMaxLifetimeMs, &resp.RestrictedMs, &resp.PendingExpiryMs, &resp.RestrictedForUsers); err != nil {
		return err
	}
	resp.StalenessMs = s.staleness().Milliseconds()
	if err := s.cfg.State.QueryRowContext(ctx, `SELECT audit_retention_ms, presence FROM networks`).Scan(&resp.AuditRetentionMs,
		&resp.Presence); err != nil {
		return err
	}
	var start int64 // release 0.28 (plan 35): the network defaults of the limits
	if err := s.cfg.State.QueryRowContext(ctx, `SELECT idle_user_ms, idle_service_ms, confirm_user_ms, confirm_service_ms,
		idle_start_ms, device_limit FROM networks`).Scan(&resp.IdleUserMs, &resp.IdleServiceMs, &resp.ConfirmUserMs,
		&resp.ConfirmServiceMs, &start, &resp.DeviceLimit); err != nil {
		return err
	}
	resp.IdleStarted = start > 0
	waits, err := fsm.DeviceLimitWaits(ctx, s.cfg.State)
	if err != nil {
		return err
	}
	resp.DeviceLimitWaits = waits
	recipients, err := fsm.BackupRecipients(ctx, s.cfg.State)
	if err != nil {
		return err
	}
	resp.BackupRecipients = recipients
	rows, err := s.cfg.State.QueryContext(ctx, `SELECT hex(fingerprint), source, reason FROM issue_anomalies
		WHERE resolved_index IS NULL ORDER BY detected_index DESC LIMIT 20`)
	if err != nil {
		return err
	}
	for rows.Next() {
		var fp, source, reason string
		if err := rows.Scan(&fp, &source, &reason); err != nil {
			rows.Close()
			return err
		}
		resp.IssueAnomalies = append(resp.IssueAnomalies, fmt.Sprintf("%s %s… %s", source, strings.ToLower(fp[:16]), reason))
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	voters, nonvoters := 0, 0
	for _, n := range resp.GetNodes() {
		if n.GetRole() == "voter" {
			voters++
		} else {
			nonvoters++
		}
	}
	resp.Warnings = VoterWarnings(voters, nonvoters, int(resp.GetVoterTarget()))
	resp.Warnings = append(resp.Warnings, signerWarnings(resp.GetNodes(), voters)...)
	if n := len(resp.GetIssueAnomalies()); n > 0 {
		resp.Warnings = append(resp.Warnings, fmt.Sprintf("%d certificates differ from the issue logs or the state "+
			"(question 99): examine the issuing node", n))
	}
	// The CAs of the nodes that end soon (F11 of plan 30).
	if m, err := s.CurrentManifest(ctx); err == nil {
		resp.Warnings = append(resp.Warnings, caExpiryWarnings(m.GetNodes(), s.cfg.Now())...)
		waiting, err := column(ctx, s.cfg.State, `SELECT n.name FROM ca_rotations r JOIN nodes n ON n.id = r.node_id
			ORDER BY n.name`)
		if err != nil {
			return err
		}
		resp.Warnings = append(resp.Warnings, caRotationWarnings(waiting, len(m.GetRootPubkey()) > 0)...)
		resp.Warnings = append(resp.Warnings, keysWarnings(resp.GetNodes(), len(m.GetRootPubkey()) > 0, s.cfg.Now())...)
		if !m.GetCredentialRoles() { // S-10, release 0.26 (ADR-0058)
			resp.Warnings = append(resp.Warnings, "the manifest has no credential nodes: the edge accepts the relay "+
				"requests of each server node; after the update of all nodes, run: magrathea admin node credential-roles")
		}
	}
	var promote, reason string
	err = s.cfg.State.QueryRowContext(ctx, `SELECT n.name, r.reason FROM voter_recommendations r
		JOIN nodes n ON n.id = r.promote_node_id`).Scan(&promote, &reason)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	resp.Recommendation = &apiv1.VoterRecommendation{Promote: promote, Reason: reason}
	return nil
}

// VoterWarnings returns the warnings of question 96 for a cluster with these numbers of nodes.
func VoterWarnings(voters, nonvoters, target int) []string {
	var out []string
	switch {
	case voters == 2:
		out = append(out, "2 voters: no fault tolerance (the loss of one voter stops the changes)")
	case voters > 2 && voters%2 == 0:
		out = append(out, fmt.Sprintf("%d voters: an even number has no more fault tolerance than %d", voters, voters-1))
	}
	if voters < target && nonvoters > 0 {
		out = append(out, fmt.Sprintf("%d voters, target %d: promote a non-voter (magrathea admin node promote)", voters, target))
	}
	return out
}

// signerWarnings are the warnings of the signers (S-08) and of one voter (S-18, ADR-0057).
func signerWarnings(nodes []*apiv1.ServerNode, voters int) []string {
	var out []string
	// S-18: with one voter, that node is the majority: the entitlements (ADR-0052) do not protect.
	if voters == 1 {
		out = append(out, OneVoterWarning)
	}
	// S-08: a signer that refuses certificates (its guard has no pin or no verified manifest).
	for _, n := range nodes {
		if n.GetSignerState() != "" {
			out = append(out, fmt.Sprintf("the signer of %s refuses certificates: %s (refer to the repair of the "+
				"signer in the documentation of the server nodes)", n.GetName(), n.GetSignerState()))
		}
		// Plan 57 step i, plan 69 §3.6: the weaker protection of the keys of the signer and of the server process
		// (ADR-0100): wrapping keys in files (OpenBSD and FreeBSD), sealed only with the host key, or plain key files.
		switch n.GetKeyProtection() {
		case "file":
			out = append(out, fmt.Sprintf("the keys of %s have their wrapping keys in files (no TPM): root and a copy "+
				"of the disk have the keys; encrypt the disk", n.GetName()))
		case "host":
			// S-366: a systemd credential without a TPM: the host key is a file on the same disk.
			out = append(out, fmt.Sprintf("the wrapping keys of the keys of %s are sealed only with the host key (no "+
				"TPM): root and a copy of the disk have the keys; encrypt the disk", n.GetName()))
		case "none":
			out = append(out, fmt.Sprintf("the keys of %s are plain files (no wrapping key): root and a copy of the "+
				"disk have the keys", n.GetName()))
		}
	}
	return out
}

// OneVoterWarning is the warning of a network with one voter (S-18).
const OneVoterWarning = "1 voter: the entitlements have no effect (that node is the majority of the voters; a " +
	"compromised node can issue each certificate): add two voters"

// Recommend stores the recommendation of the automatic voter management (question 98) when it differs from the
// state: rec nil (or an empty promote_node_id) clears it. Only the leader calls it.
func (s *Server) Recommend(ctx context.Context, rec *raftv1.RecommendVoter) error {
	if rec == nil {
		rec = &raftv1.RecommendVoter{}
	}
	var promote, voter, reason string
	err := s.cfg.State.QueryRowContext(ctx, `SELECT promote_node_id, coalesce(voter_node_id, ''), reason
		FROM voter_recommendations`).Scan(&promote, &voter, &reason)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if promote == rec.GetPromoteNodeId() && voter == rec.GetVoterNodeId() && (promote == "" || reason == rec.GetReason()) {
		return nil
	}
	entry, err := nodeCommand(s.signer, s.cfg.NodeID, raftv1.CommandType_COMMAND_TYPE_RECOMMEND_VOTER, rec)
	if err != nil {
		return err
	}
	res, err := s.raftApply(ctx, entry)
	if err != nil {
		return err
	}
	if res.Rejected() {
		return fmt.Errorf("server: voter recommendation rejected: %s", res.Reason)
	}
	if rec.GetPromoteNodeId() != "" {
		s.log.Warn("voter recommendation", "promote", rec.GetPromoteNodeId(), "reason", rec.GetReason())
	}
	return nil
}

// Version is the version of the binary (set by main). The node reports it with its features (plans/23).
var Version = "dev"

// ReportVersion sends the version and the features of this binary to the cluster (ReportNodeVersion), when the
// state has another report of this node. The feature gate of the FSM uses the reports (question 97). A report that
// opens the gate check/entitlements does not store the Nebula key yet (ADR-0052): then a second report follows.
func (s *Server) ReportVersion(ctx context.Context, sharePub []byte) error {
	for range 2 {
		if done, err := s.reportVersion(ctx, sharePub, false); err != nil || done {
			return err
		}
	}
	return nil
}

// reportVersion is one step of ReportVersion. done: the state has the report (nothing was sent). always: send it also
// then (SignEntitlements uses it as an entry that confirms the replica, S-692). The two callers are different
// goroutines: each one reads its values and submits them alone, else the older values can replace the newer ones, and
// the next report comes only after 5 minutes.
func (s *Server) reportVersion(ctx context.Context, sharePub []byte, always bool) (bool, error) {
	s.reportMu.Lock()
	defer s.reportMu.Unlock()
	features := fsm.Features()
	var version, stored, storedSigner, storedProtection string
	var storedShare, storedNebula []byte
	err := s.cfg.State.QueryRowContext(ctx, `SELECT coalesce(v.binary_version, ''), coalesce(v.features, ''),
		n.credential_share_pubkey, n.nebula_pubkey, coalesce(v.signer_state, ''), coalesce(v.key_protection, '')
		FROM nodes n LEFT JOIN node_versions v ON v.node_id = n.id WHERE n.id = ?`,
		s.cfg.NodeID).Scan(&version, &stored, &storedShare, &storedNebula, &storedSigner, &storedProtection)
	// S-08: the state of the guard of the signer (after the gate of release 0.24).
	signerState := ""
	if s.cfg.SignerState != nil {
		if st, serr := s.cfg.SignerState(ctx); serr != nil {
			signerState = "the signer does not answer: " + serr.Error()
		} else {
			signerState = st
		}
		signerState = clip(textsafe.Clean(signerState))
	}
	if on, ferr := fsm.FeatureOn(ctx, s.cfg.State, fsm.FeatureFixes024); ferr != nil || !on {
		storedSigner, signerState = "", ""
	}
	// Plan 57 step i: the protection of the wrapping key of the signer (after the gate check/key-protection). An
	// error of the signer leaves it as it is.
	protection := storedProtection
	if s.cfg.KeyProtection != nil {
		if p, perr := s.cfg.KeyProtection(ctx); perr == nil {
			protection = p
		}
	}
	if on, ferr := fsm.FeatureOn(ctx, s.cfg.State, fsm.FeatureKeyProtection); ferr != nil || !on {
		storedProtection, protection = "", ""
	}
	// The Nebula key goes into the state after the gate (ADR-0052): until the state has it, the report comes again.
	nebulaDone := len(s.cfg.NebulaPub) == 0 || bytes.Equal(storedNebula, s.cfg.NebulaPub)
	if on, ferr := fsm.FeatureOn(ctx, s.cfg.State, "check/entitlements"); ferr != nil || !on {
		nebulaDone = true
	}
	if err == nil && !always && version == Version && stored == strings.Join(features, "\n") &&
		(sharePub == nil || bytes.Equal(storedShare, sharePub)) && nebulaDone && storedSigner == signerState &&
		storedProtection == protection {
		return true, nil
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}
	entry, err := nodeCommand(s.signer, s.cfg.NodeID, raftv1.CommandType_COMMAND_TYPE_REPORT_NODE_VERSION,
		&raftv1.ReportNodeVersion{NodeId: s.cfg.NodeID, BinaryVersion: Version, Features: features,
			CredentialSharePubkey: sharePub, NebulaPubkey: s.cfg.NebulaPub, SignerState: signerState,
			KeyProtection: protection})
	if err != nil {
		return false, err
	}
	res, err := s.raftApply(ctx, entry)
	if err != nil {
		return false, err
	}
	if res.Rejected() {
		return false, fmt.Errorf("server: version report rejected: %s", res.Reason)
	}
	if always {
		return false, nil
	}
	s.log.Info("version reported", "version", Version, "features", len(features))
	return false, nil
}

// SignManifests signs, as a voter of the current manifest, the cluster manifests of the approved change sets
// (plans/23, the signature round without an offline root). The FSM put them into the state "approved" only after
// the approvals; it applies a change set when a majority of the voters signed. It returns the number of
// signatures.
func (s *Server) SignManifests(ctx context.Context) (int, error) {
	var manifests int
	if err := s.cfg.State.QueryRowContext(ctx, `SELECT count(*) FROM manifests`).Scan(&manifests); err != nil || manifests == 0 {
		return 0, err // a new node before the snapshot
	}
	chain, err := s.currentChain(ctx)
	if err != nil {
		return 0, err
	}
	voter := false
	for _, n := range chain.Current().GetNodes() {
		voter = voter || (n.GetId() == s.cfg.NodeID && n.GetRole() == signv1.ManifestNode_ROLE_VOTER)
	}
	if !voter {
		return 0, nil
	}
	now := s.cfg.Now().UnixMilli()
	rows, err := s.cfg.State.QueryContext(ctx, `SELECT id, signed FROM change_sets
		WHERE state = 'approved' AND expires_ms > ? AND base_revision = (SELECT coalesce(max(number), 0) FROM revisions)
		AND id NOT IN (SELECT change_set_id FROM manifest_signatures WHERE node_id = ?) ORDER BY created_ms`, now, s.cfg.NodeID)
	if err != nil {
		return 0, err
	}
	type pending struct {
		id   string
		body []byte
	}
	var todo []pending
	for rows.Next() {
		var id string
		var raw []byte
		if err := rows.Scan(&id, &raw); err != nil {
			rows.Close()
			return 0, err
		}
		signed, cs := &signv1.Signed{}, &raftv1.ChangeSet{}
		if proto.Unmarshal(raw, signed) != nil || proto.Unmarshal(signed.GetBody(), cs) != nil {
			continue
		}
		for _, op := range cs.GetOperations() {
			if m := fsm.ManifestOf(op); m != nil {
				todo = append(todo, pending{id, m.GetBody()})
			}
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	done := 0
	for _, p := range todo {
		sig, vote, err := s.manifestSignature(chain.Current(), p.body)
		if err != nil {
			return done, err
		}
		entry, err := nodeCommand(s.signer, s.cfg.NodeID, raftv1.CommandType_COMMAND_TYPE_SIGN_MANIFEST,
			&raftv1.SignManifest{ChangeSetId: p.id, Signature: sig, VoteSignature: vote, TimeMs: now})
		if err != nil {
			return done, err
		}
		res, err := s.raftApply(ctx, entry)
		if err != nil {
			return done, err
		}
		if res.Rejected() {
			s.log.Warn("manifest signature rejected", "change_set", p.id, "reason", res.Reason)
			continue
		}
		s.log.Info("manifest signed", "change_set", p.id)
		done++
	}
	return done, nil
}

// credentialKey returns the credential key of the network (nil: this node is not a credential node now).
func (s *Server) credentialKey() (pub, priv *[32]byte) {
	s.credMu.RLock()
	defer s.credMu.RUnlock()
	return s.cfg.CredentialPub, s.cfg.CredentialPriv
}

func (s *Server) credentialPub() *[32]byte  { p, _ := s.credentialKey(); return p }
func (s *Server) credentialPriv() *[32]byte { _, p := s.credentialKey(); return p }

// SetCredentialStatement sets the source of the newest statement of the voters about the credential key (ADR-0078):
// GetCredentialKey gives it to the agents.
func (s *Server) SetCredentialStatement(get func() *signv1.Signed) { s.credStatement.Store(&get) }

// SetAdminSessionStatement sets the source of the statement of the voters about the session of an admin on a device
// (plan 65 §5, question 561): the long-poll of the device gives it.
func (s *Server) SetAdminSessionStatement(get func(ctx context.Context, deviceID string, startMs int64) *signv1.Signed) {
	s.adminStatement.Store(&get)
}

// StateAdminSessions returns the open sessions of the admins under a debug grant of the generator version 3 in the
// state of this node (the keeper of the statements; a voter signs only these).
func (s *Server) StateAdminSessions(ctx context.Context) ([]*signv1.AdminSessionStatement, error) {
	return fsm.AdminSessions(ctx, s.cfg.State, s.cfg.Now().UnixMilli())
}

// SetAttachmentStatement sets the source of the newest statement of the voters about the document versions with
// attachments (plan 60 §3.4): GetAttachmentStatement gives it to the agents.
func (s *Server) SetAttachmentStatement(get func() (*signv1.Signed, [][]byte)) {
	s.attStatement.Store(&get)
}

// StateAttachmentHashes returns the hashes of the current document versions with attachments of the replicated
// state, for a statement of the voters.
func (s *Server) StateAttachmentHashes(ctx context.Context) ([][]byte, error) {
	return fsm.AttachmentHashes(ctx, s.cfg.State)
}

// StateCredentialKey returns the credential key of the replicated state for a statement of the voters (ADR-0078):
// nil when the state has no key or a new key is due.
func (s *Server) StateCredentialKey(ctx context.Context) []byte {
	var key []byte
	var due int
	if err := s.cfg.State.QueryRowContext(ctx, `SELECT credential_pubkey, credential_rotation_due FROM networks`).Scan(&key,
		&due); err != nil || due != 0 || len(key) != 32 {
		return nil
	}
	return key
}

// RecordCredentialKey records the credential key of this node in the state once (ADR-0078): only a credential node
// with the key, when the state has none and the gate is open. It reports whether it recorded it.
func (s *Server) RecordCredentialKey(ctx context.Context) (bool, error) {
	pub, priv := s.credentialKey()
	if pub == nil || priv == nil {
		return false, nil
	}
	var cur []byte
	var due, mine int
	if err := s.cfg.State.QueryRowContext(ctx, `SELECT credential_pubkey, credential_rotation_due FROM networks`).Scan(&cur,
		&due); err != nil || len(cur) > 0 || due != 0 {
		return false, nil // a key already, a new key is due, or a state before the migration
	}
	if err := s.cfg.State.QueryRowContext(ctx, `SELECT credentials FROM nodes WHERE id = ? AND state = 'active'`,
		s.cfg.NodeID).Scan(&mine); err != nil || mine != 1 {
		return false, nil
	}
	if on, err := fsm.FeatureOn(ctx, s.cfg.State, fsm.FeatureCredentialKey); err != nil || !on {
		return false, err
	}
	entry, err := nodeCommand(s.signer, s.cfg.NodeID, raftv1.CommandType_COMMAND_TYPE_RECORD_CREDENTIAL_KEY,
		&raftv1.RecordCredentialKey{CredentialPubkey: pub[:]})
	if err != nil {
		return false, err
	}
	res, err := s.raftApply(ctx, entry)
	if err != nil {
		return false, err
	}
	if res.Rejected() {
		return false, fmt.Errorf("the credential key was not recorded: %s", res.Reason)
	}
	return true, nil
}

// HasCredentialKey reports whether this node has the credential key.
func (s *Server) HasCredentialKey() bool {
	pub, priv := s.credentialKey()
	return pub != nil && priv != nil
}

// ShareCredentialKey gives the credential key to each active credential node without its share (plans/07,
// plans/23): sealed to the share key of the node, in the node-signed command ShareCredentialKey. Only a node
// that has the key and is a credential node in the state shares it. It returns the number of shares.
func (s *Server) ShareCredentialKey(ctx context.Context) (int, error) {
	pub, priv := s.credentialKey()
	if pub == nil || priv == nil {
		return 0, nil
	}
	var mine int
	if err := s.cfg.State.QueryRowContext(ctx, `SELECT credentials FROM nodes WHERE id = ? AND state = 'active'`,
		s.cfg.NodeID).Scan(&mine); err != nil || mine != 1 {
		return 0, nil // not (yet) in the state, or not a credential node
	}
	rows, err := s.cfg.State.QueryContext(ctx, `SELECT n.id, n.credential_share_pubkey FROM nodes n
		LEFT JOIN credential_key_shares k ON k.node_id = n.id AND k.credential_pubkey = ?
		WHERE n.state = 'active' AND n.credentials = 1 AND n.id != ? AND n.credential_share_pubkey IS NOT NULL
		AND k.node_id IS NULL`, pub[:], s.cfg.NodeID)
	if err != nil {
		return 0, err
	}
	type receiver struct {
		id  string
		key []byte
	}
	var todo []receiver
	for rows.Next() {
		var r receiver
		if err := rows.Scan(&r.id, &r.key); err != nil {
			rows.Close()
			return 0, err
		}
		todo = append(todo, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	done := 0
	for _, r := range todo {
		var to [32]byte
		copy(to[:], r.key)
		sealed, err := box.SealAnonymous(nil, priv[:], &to, rand.Reader)
		if err != nil {
			return done, err
		}
		entry, err := nodeCommand(s.signer, s.cfg.NodeID, raftv1.CommandType_COMMAND_TYPE_SHARE_CREDENTIAL_KEY,
			&raftv1.ShareCredentialKey{NodeId: r.id, CredentialPubkey: pub[:], SealedKey: sealed})
		if err != nil {
			return done, err
		}
		res, err := s.raftApply(ctx, entry)
		if err != nil {
			return done, err
		}
		if res.Rejected() {
			s.log.Warn("credential key share rejected", "node", r.id, "reason", res.Reason)
			continue
		}
		s.log.Info("credential key shared", "node", r.id)
		done++
	}
	return done, nil
}

// OpenCredentialShare takes the credential key from the share of this node in the state (plans/23), when this
// node has no credential key yet. sharePub and sharePriv are the share key of the node. It returns the key when it
// opened a share (the caller stores it), else nil.
func (s *Server) OpenCredentialShare(ctx context.Context, sharePub, sharePriv *[32]byte) (*[32]byte, error) {
	if sharePriv == nil {
		return nil, nil
	}
	var credPub, sealed []byte
	err := s.cfg.State.QueryRowContext(ctx, `SELECT k.credential_pubkey, k.sealed_key FROM credential_key_shares k
		JOIN nodes n ON n.id = k.node_id WHERE k.node_id = ? AND n.credentials = 1 AND n.state = 'active'`,
		s.cfg.NodeID).Scan(&credPub, &sealed)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if cur := s.credentialPub(); cur != nil && bytes.Equal(cur[:], credPub) {
		return nil, nil // the key of the share is the key of this node
	}
	raw, ok := box.OpenAnonymous(nil, sealed, sharePub, sharePriv)
	if !ok || len(raw) != 32 {
		return nil, errors.New("server: the credential key share does not open with the share key of this node")
	}
	var priv, pub [32]byte
	copy(priv[:], raw)
	p, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		return nil, err
	}
	copy(pub[:], p)
	if !bytes.Equal(pub[:], credPub) {
		return nil, errors.New("server: the shared credential key does not match its public key")
	}
	s.credMu.Lock()
	s.cfg.CredentialPub, s.cfg.CredentialPriv = &pub, &priv
	s.credMu.Unlock()
	s.log.Info("credential key received from the share: this node is a credential node")
	return &priv, nil
}

// RotateCredentialKey makes a new credential key when the state says that it is due (plans/07: a credential node
// was removed or lost the setting): each credential record encrypted again, and a share for each credential node
// with a share key. It returns the new private key when the cluster accepted it (the caller stores it).
func (s *Server) RotateCredentialKey(ctx context.Context) (*[32]byte, error) {
	oldPub, oldPriv := s.credentialKey()
	if oldPub == nil || oldPriv == nil {
		return nil, nil
	}
	var due, mine int
	if err := s.cfg.State.QueryRowContext(ctx, `SELECT credential_rotation_due FROM networks`).Scan(&due); err != nil || due != 1 {
		return nil, err
	}
	if err := s.cfg.State.QueryRowContext(ctx, `SELECT credentials FROM nodes WHERE id = ? AND state = 'active'`,
		s.cfg.NodeID).Scan(&mine); err != nil || mine != 1 {
		return nil, err
	}
	newPub, newPriv, err := credential.GenerateKey()
	if err != nil {
		return nil, err
	}
	p := &raftv1.RotateCredentialKey{OldPubkey: oldPub[:], NewPubkey: newPub[:]}
	rows, err := s.cfg.State.QueryContext(ctx, `SELECT id, user_id, data FROM credentials ORDER BY id`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var id, user string
		var data []byte
		if err := rows.Scan(&id, &user, &data); err != nil {
			rows.Close()
			return nil, err
		}
		sec, err := credential.Open(oldPub, oldPriv, data, user, id)
		if err != nil {
			rows.Close()
			return nil, fmt.Errorf("server: credential record %s does not open with the credential key: %w", id, err)
		}
		sealed, err := credential.Seal(newPub, sec)
		if err != nil {
			rows.Close()
			return nil, err
		}
		p.Records = append(p.Records, &raftv1.SealedCredential{Id: id, Data: sealed})
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if err := s.resealOthers(ctx, p, oldPub, oldPriv, newPub); err != nil {
		return nil, err
	}
	nrows, err := s.cfg.State.QueryContext(ctx, `SELECT id, credential_share_pubkey FROM nodes WHERE state = 'active'
		AND credentials = 1 AND credential_share_pubkey IS NOT NULL ORDER BY id`)
	if err != nil {
		return nil, err
	}
	for nrows.Next() {
		var id string
		var key []byte
		if err := nrows.Scan(&id, &key); err != nil {
			nrows.Close()
			return nil, err
		}
		var to [32]byte
		copy(to[:], key)
		sealed, err := box.SealAnonymous(nil, newPriv[:], &to, rand.Reader)
		if err != nil {
			nrows.Close()
			return nil, err
		}
		p.Shares = append(p.Shares, &raftv1.ShareCredentialKey{NodeId: id, CredentialPubkey: newPub[:], SealedKey: sealed})
	}
	nrows.Close()
	if err := nrows.Err(); err != nil {
		return nil, err
	}
	entry, err := nodeCommand(s.signer, s.cfg.NodeID, raftv1.CommandType_COMMAND_TYPE_ROTATE_CREDENTIAL_KEY, p)
	if err != nil {
		return nil, err
	}
	res, err := s.raftApply(ctx, entry)
	if err != nil {
		return nil, err
	}
	if res.Rejected() {
		return nil, fmt.Errorf("server: new credential key rejected: %s", res.Reason)
	}
	s.credMu.Lock()
	s.cfg.CredentialPub, s.cfg.CredentialPriv = newPub, newPriv
	s.credMu.Unlock()
	s.log.Info("new credential key", "records", len(p.GetRecords()), "credential_nodes", len(p.GetShares()))
	return newPriv, nil
}

// DropStaleCredentialKey forgets the credential key when this node is not a credential node in the state any more,
// or when the state has a newer credential key (a share with another public key) (plans/07). It reports whether
// it dropped the key (the caller deletes keys/credential.key).
func (s *Server) DropStaleCredentialKey(ctx context.Context) (bool, error) {
	pub := s.credentialPub()
	if pub == nil {
		return false, nil
	}
	var creds int
	err := s.cfg.State.QueryRowContext(ctx, `SELECT credentials FROM nodes WHERE id = ?`, s.cfg.NodeID).Scan(&creds)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil // a new node before the snapshot
	}
	if err != nil {
		return false, err
	}
	newer := false
	if creds == 1 {
		if err := s.cfg.State.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM credential_key_shares WHERE credential_pubkey != ?)`,
			pub[:]).Scan(&newer); err != nil {
			return false, err
		}
	}
	if creds == 1 && !newer {
		return false, nil
	}
	s.credMu.Lock()
	s.cfg.CredentialPub, s.cfg.CredentialPriv = nil, nil
	s.credMu.Unlock()
	s.log.Warn("credential key dropped: this node is not a credential node, or the key is old")
	return true, nil
}

// ClusterCA is a CA of a server node: the node and its overlay address.
type ClusterCA struct {
	Node string
	IP4  netip.Addr
}

// ClusterCAs returns the active CAs of the active server nodes by hex fingerprint (question 99).
func (s *Server) ClusterCAs(ctx context.Context) (map[string]ClusterCA, error) {
	rows, err := s.cfg.State.QueryContext(ctx, `SELECT c.fingerprint, n.id, n.ip4 FROM node_cas c JOIN nodes n ON n.id = c.node_id
		WHERE c.state = 'active' AND n.state = 'active'`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]ClusterCA{}
	for rows.Next() {
		var fp []byte
		var node, ip string
		if err := rows.Scan(&fp, &node, &ip); err != nil {
			return nil, err
		}
		addr, err := netip.ParseAddr(ip)
		if err != nil {
			return nil, err
		}
		out[hex.EncodeToString(fp)] = ClusterCA{Node: node, IP4: addr}
	}
	return out, rows.Err()
}

// CertLogged reports whether the replicated issue log or the local issue log of this node has the certificate.
func (s *Server) CertLogged(ctx context.Context, fp []byte) (bool, error) {
	var n int
	if err := s.cfg.State.QueryRowContext(ctx, `SELECT count(*) FROM issued_certs WHERE fingerprint = ?`, fp).Scan(&n); err != nil || n > 0 {
		return n > 0, err
	}
	err := s.cfg.Local.QueryRowContext(ctx, `SELECT count(*) FROM local_issued_certs WHERE fingerprint = ?`, fp).Scan(&n)
	return n > 0, err
}

// ReportUnloggedCert reports a certificate of a cluster CA that no issue log has (question 99). A rejection "in
// the issue log" is not an error: the log came in the meantime.
func (s *Server) ReportUnloggedCert(ctx context.Context, fp, issuer []byte, name string, firstSeen time.Time) error {
	entry, err := nodeCommand(s.signer, s.cfg.NodeID, raftv1.CommandType_COMMAND_TYPE_REPORT_UNLOGGED_CERT,
		&raftv1.ReportUnloggedCert{Fingerprint: fp, Name: name, IssuerCaFingerprint: issuer, FirstSeenMs: firstSeen.UnixMilli()})
	if err != nil {
		return err
	}
	res, err := s.raftApply(ctx, entry)
	if err != nil {
		return err
	}
	if res.Rejected() && !strings.Contains(res.Reason, "in the issue log") {
		return fmt.Errorf("server: report rejected: %s", res.Reason)
	}
	return nil
}

// KeepLease tops the IP pool lease of this node up to size addresses when less than half of it is left (plans/07):
// without quorum, the node enrolls devices only with these addresses.
func (s *Server) KeepLease(ctx context.Context, size int) error {
	var active int
	if err := s.cfg.State.QueryRowContext(ctx, `SELECT count(*) FROM nodes WHERE id = ? AND state = 'active'`, s.cfg.NodeID).Scan(&active); err != nil || active == 0 {
		return err // a new node before the snapshot, or a removed node
	}
	// A rejected answer does not stop the top-up below (it comes again at the next tick).
	if err := s.answerLeaseRequests(ctx); err != nil {
		s.log.Warn("the answer to the token addresses in the IP pool lease", "error", err)
	}
	var have int
	var networkID string
	if err := s.cfg.State.QueryRowContext(ctx, `SELECT count(*), (SELECT id FROM networks) FROM ip_leases WHERE node_id = ?`,
		s.cfg.NodeID).Scan(&have, &networkID); err != nil {
		return err
	}
	// At most 1/8 of the free addresses (question 175): the state machine gives no more.
	size, err := fsm.LeaseLimit(ctx, s.cfg.State, networkID, s.cfg.NodeID, size, s.cfg.Now().UnixMilli())
	if err != nil {
		return err
	}
	if have > size {
		return s.releaseSurplus(ctx, networkID, have-size)
	}
	if have*2 >= size {
		return nil
	}
	entry, err := nodeCommand(s.signer, s.cfg.NodeID, raftv1.CommandType_COMMAND_TYPE_LEASE_IP_POOL,
		&raftv1.LeaseIPPool{Count: uint32(size), TimeMs: s.cfg.Now().UnixMilli()})
	if err != nil {
		return err
	}
	res, err := s.raftApply(ctx, entry)
	if err != nil {
		return err
	}
	if res.Rejected() {
		return fmt.Errorf("server: IP pool lease rejected: %s", res.Reason)
	}
	return nil
}

// releaseSurplus gives back n addresses of the lease of this node above its limit (question 175: for example the
// lease of 64 of release 0.15 in a small network, or a smaller configured size): the lowest addresses that the
// local queue does not use and no token reserves (the answer to the tokens releases those).
func (s *Server) releaseSurplus(ctx context.Context, networkID string, n int) error {
	if on, err := fsm.FeatureOn(ctx, s.cfg.State, "cmd/33/1"); err != nil || !on {
		return err // a server node before release 0.16: the lease stays
	}
	qs, err := s.queued(ctx)
	if err != nil {
		return err
	}
	used := map[string]bool{}
	for _, q := range qs {
		used[q.p.GetIp4()] = true
	}
	reserved, err := fsm.LeaseRequests(ctx, s.cfg.State, s.cfg.NodeID, s.cfg.Now().UnixMilli())
	if err != nil {
		return err
	}
	rows, err := s.cfg.State.QueryContext(ctx, `SELECT host_number FROM ip_leases WHERE node_id = ? ORDER BY host_number`,
		s.cfg.NodeID)
	if err != nil {
		return err
	}
	var hosts []uint32
	for rows.Next() {
		var h uint32
		if err := rows.Scan(&h); err != nil {
			rows.Close()
			return err
		}
		hosts = append(hosts, h)
	}
	rows.Close()
	p := &raftv1.ReleaseLeaseHost{}
	for _, h := range hosts {
		if len(p.Released) == n {
			break
		}
		a4, _, err := fsm.HostAddrs(ctx, s.cfg.State, networkID, h)
		if err != nil {
			return err
		}
		if !used[a4.String()] && !slices.Contains(reserved, h) {
			p.Released = append(p.Released, h)
		}
	}
	if len(p.Released) == 0 {
		return nil
	}
	entry, err := nodeCommand(s.signer, s.cfg.NodeID, raftv1.CommandType_COMMAND_TYPE_RELEASE_LEASE_HOST, p)
	if err != nil {
		return err
	}
	res, err := s.raftApply(ctx, entry)
	if err != nil {
		return err
	}
	if res.Rejected() {
		return fmt.Errorf("server: the release of the surplus of the lease rejected: %s", res.Reason)
	}
	s.log.Info("the IP pool lease above its limit: addresses given back", "released", len(p.Released))
	return nil
}

// answerLeaseRequests answers the tokens with a fixed address in the IP pool lease of this node (question 175): an
// address that the local queue does not use is released; an address that an offline enrollment of the queue uses
// is refused (the state machine revokes the token).
func (s *Server) answerLeaseRequests(ctx context.Context) error {
	reqs, err := fsm.LeaseRequests(ctx, s.cfg.State, s.cfg.NodeID, s.cfg.Now().UnixMilli())
	if err != nil || len(reqs) == 0 {
		return err
	}
	qs, err := s.queued(ctx)
	if err != nil {
		return err
	}
	used := map[string]bool{}
	for _, q := range qs {
		used[q.p.GetIp4()] = true
	}
	var networkID string
	if err := s.cfg.State.QueryRowContext(ctx, `SELECT id FROM networks`).Scan(&networkID); err != nil {
		return err
	}
	p := &raftv1.ReleaseLeaseHost{}
	for _, h := range reqs {
		a4, _, err := fsm.HostAddrs(ctx, s.cfg.State, networkID, h)
		if err != nil {
			return err
		}
		if used[a4.String()] {
			p.Refused = append(p.Refused, h)
			s.log.Warn("a token address is in the local queue of this node: refused", "address", a4)
		} else {
			p.Released = append(p.Released, h)
		}
	}
	entry, err := nodeCommand(s.signer, s.cfg.NodeID, raftv1.CommandType_COMMAND_TYPE_RELEASE_LEASE_HOST, p)
	if err != nil {
		return err
	}
	res, err := s.raftApply(ctx, entry)
	if err != nil {
		return err
	}
	if res.Rejected() {
		return fmt.Errorf("server: the release of leased addresses rejected: %s", res.Reason)
	}
	s.log.Info("leased addresses for tokens", "released", len(p.Released), "refused", len(p.Refused))
	return nil
}

// ApplyRecovery sends the manifest of a recovery (plans/08 G8, RecoverCluster) to the cluster.
// ApplyRestore sends the restore of this new node (RecoverCluster version 2, ADR-0046, ADR-0050): the manifest of
// the root with this node as the only voter, its request, and the new owner invitation.
func (s *Server) ApplyRestore(ctx context.Context, p *raftv1.RecoverCluster) error {
	signed, err := sign.SignMessage(sign.PurposeRaftCommand, p, s.signer)
	if err != nil {
		return err
	}
	entry, err := proto.Marshal(&raftv1.Envelope{Version: 2, Type: raftv1.CommandType_COMMAND_TYPE_RECOVER_CLUSTER,
		Payload: signed.GetBody(), Signer: s.cfg.NodeID, Signatures: signed.GetSignatures()})
	if err != nil {
		return err
	}
	res, err := s.raftApply(ctx, entry)
	if err != nil {
		return err
	}
	if res.Rejected() {
		return fmt.Errorf("server: restore rejected: %s", res.Reason)
	}
	s.log.Warn("restored cluster: this node is the only voter; the users set their credentials again (ADR-0050)")
	return nil
}

func (s *Server) ApplyRecovery(ctx context.Context, m *signv1.Signed) error {
	entry, err := nodeCommand(s.signer, s.cfg.NodeID, raftv1.CommandType_COMMAND_TYPE_RECOVER_CLUSTER,
		&raftv1.RecoverCluster{Manifest: m})
	if err != nil {
		return err
	}
	res, err := s.raftApply(ctx, entry)
	if err != nil {
		return err
	}
	if res.Rejected() {
		return fmt.Errorf("server: recovery manifest rejected: %s", res.Reason)
	}
	s.log.Warn("recovered cluster: this node is the only voter; the other nodes join with magrathea server rejoin")
	return nil
}

// resealOthers adds the other values sealed to the credential key to a new key (S-74, SR-2026-12-03): the client
// secrets of the IdPs, the refresh tokens and the webhook, after the gate check/fixes-0.33. A value that does not open
// with the old key stays out (the state machine clears it), with a log entry.
func (s *Server) resealOthers(ctx context.Context, p *raftv1.RotateCredentialKey, oldPub, oldPriv, newPub *[32]byte) error {
	var on int
	if err := s.cfg.State.QueryRowContext(ctx, `SELECT count(*) FROM enabled_features WHERE feature = ?`,
		fsm.FeatureFixes033).Scan(&on); err != nil || on == 0 {
		return err
	}
	rows, err := s.cfg.State.QueryContext(ctx, `SELECT idp_id, kind, secret FROM idp_clients WHERE secret IS NOT NULL
		ORDER BY idp_id, kind`)
	if err != nil {
		return err
	}
	type clientRow struct {
		idp, kind string
		data      []byte
	}
	var clients []clientRow
	for rows.Next() {
		var c clientRow
		if err := rows.Scan(&c.idp, &c.kind, &c.data); err != nil {
			rows.Close()
			return err
		}
		clients = append(clients, c)
	}
	rows.Close()
	for _, c := range clients {
		sec, err := credential.Open(oldPub, oldPriv, c.data, credential.IdpSecretUser(c.idp), c.kind)
		if err != nil {
			s.log.Error("new credential key: the secret of a client of an IdP does not open; it is cleared", "idp", c.idp,
				"client", c.kind, "error", err)
			continue
		}
		sealed, err := credential.Seal(newPub, sec)
		if err != nil {
			return err
		}
		p.IdpClients = append(p.IdpClients, &raftv1.SealedIdpClient{IdpId: c.idp, Kind: c.kind, Data: sealed})
	}
	trows, err := s.cfg.State.QueryContext(ctx, `SELECT user_id, refresh_token FROM idp_proofs WHERE refresh_token IS NOT NULL
		ORDER BY user_id`)
	if err != nil {
		return err
	}
	type tokenRow struct {
		user string
		data []byte
	}
	var tokens []tokenRow
	for trows.Next() {
		var t tokenRow
		if err := trows.Scan(&t.user, &t.data); err != nil {
			trows.Close()
			return err
		}
		tokens = append(tokens, t)
	}
	trows.Close()
	for _, t := range tokens {
		sec, err := credential.Open(oldPub, oldPriv, t.data, t.user, credential.IdpRefreshID)
		if err != nil {
			s.log.Warn("new credential key: a refresh token does not open; it is cleared (a new login)", "user", t.user)
			continue
		}
		sealed, err := credential.Seal(newPub, sec)
		if err != nil {
			return err
		}
		p.RefreshTokens = append(p.RefreshTokens, &raftv1.SealedRefreshToken{UserId: t.user, Data: sealed})
	}
	n, err := s.network(ctx)
	if err != nil {
		return err
	}
	// Plan 44 §3.1: the secrets of the backup targets (a secret that does not open: credentials-missing).
	secrets, err := fsm.BackupSecrets(ctx, s.cfg.State, n.id)
	if err != nil {
		return err
	}
	for _, b := range secrets {
		sec, err := credential.OpenBytes(oldPub, oldPriv, b.GetData())
		if err != nil {
			s.log.Error("new credential key: the secret of a backup target does not open; set it again", "target", b.GetTargetId())
			continue
		}
		sealed, err := credential.SealBytes(newPub, sec)
		if err != nil {
			return err
		}
		p.BackupSecrets = append(p.BackupSecrets, &raftv1.SealedBackupSecret{TargetId: b.GetTargetId(), Pending: b.GetPending(),
			Data: sealed})
	}
	w, ok, err := fsm.LoadWebhook(ctx, s.cfg.State, n.id)
	if err != nil || !ok {
		return err
	}
	sec, err1 := credential.OpenBytes(oldPub, oldPriv, w.SealedSecret)
	u, err2 := credential.OpenBytes(oldPub, oldPriv, w.SealedURL)
	if err1 != nil || err2 != nil {
		s.log.Error("new credential key: the webhook does not open; it is removed (set it again)")
		return nil
	}
	if p.WebhookSecret, err = credential.SealBytes(newPub, sec); err != nil {
		return err
	}
	p.WebhookUrl, err = credential.SealBytes(newPub, u)
	return err
}

// monitorNodes is ListNodes for the role monitor: the IDs and the names of the active nodes, nothing else.
func (s *Server) monitorNodes(ctx context.Context) (*connect.Response[apiv1.ListNodesResponse], error) {
	rows, err := s.cfg.State.QueryContext(ctx, `SELECT id, name FROM nodes WHERE state = 'active' ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	resp := &apiv1.ListNodesResponse{}
	for rows.Next() {
		n := &apiv1.ServerNode{}
		if err := rows.Scan(&n.Id, &n.Name); err != nil {
			return nil, err
		}
		resp.Nodes = append(resp.Nodes, n)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return connect.NewResponse(resp), nil
}
