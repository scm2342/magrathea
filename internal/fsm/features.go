package fsm

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"regexp"
	"slices"
	"strings"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

// The feature gate (plans/23, question 97). A feature is a command version ("cmd/<type>/<version>"), an
// operation of a change set ("op/<field number>") or a part of the policy language ("policy/<name>"). A feature is enabled when it is in baseFeatures, or when each
// active server node reported it (ReportNodeVersion). The FSM checks the gate with the replicated state only, thus
// all nodes, old and new, get the same result:
//   - not enabled: each node rejects the entry (also a node that knows the feature);
//   - enabled, but unknown to this binary: this node is older than the others (or was downgraded); it stops at the
//     entry (ErrUnknownCommand) and continues after the upgrade.

// baseFeatures are the features of release 0.6.0, the first release with more than one node. All 0.6 binaries
// have them; they need no report. Until the release 0.6.0, add each new feature here. After it, do not change the
// list: a newer feature needs the reports of all nodes.
var baseFeatures = func() map[string]bool {
	m := map[string]bool{}
	for _, f := range []string{"cmd/1/1", "cmd/2/1", "cmd/2/2", "cmd/3/1", "cmd/3/2", "cmd/4/1", "cmd/6/1", "cmd/7/1",
		"cmd/8/1", "cmd/9/1", "cmd/10/1", "cmd/11/1", "cmd/13/1", "cmd/14/1", "cmd/15/1", "cmd/16/1", "cmd/17/1", "cmd/18/1", "cmd/19/1", "cmd/20/1", "cmd/21/1", "cmd/22/1", "cmd/23/1", "cmd/24/1"} {
		m[f] = true
	}
	for n := 1; n <= 25; n++ {
		m[fmt.Sprintf("op/%d", n)] = true
	}
	return m
}()

// knownOps are the operations (field numbers of Operation.op) that this binary applies. TestKnownOps compares
// them with the Operation message.
var knownOps = map[protowire.Number]bool{1: true, 2: true, 3: true, 4: true, 5: true, 6: true, 7: true, 8: true,
	9: true, 10: true, 11: true, 12: true, 13: true, 14: true, 15: true, 16: true, 17: true, 18: true, 19: true, 20: true, 21: true, 22: true, 23: true, 24: true, 25: true,
	26: true, 27: true, 28: true, 29: true, 30: true, 31: true, 32: true, 33: true, 34: true, 35: true, 36: true, 37: true,
	38: true, 39: true, 40: true, 41: true, 42: true, 43: true, 44: true, 45: true, 46: true, 47: true, 48: true, 49: true}

// otherFeatures are the features after release 0.6 that are not an operation or a command: parts of the policy
// language, and new checks of the FSM. A node of an older release has a different result for them; thus they apply
// only when all nodes report them.
var otherFeatures = []string{featurePolicyNode, featureHostNames, featureDeviceP256, featureWebAuthn, featureDisableSuspends,
	featureReservedAny, featureDecisionRoles,
	featureHumanApproval, featureCleanAudit,
	featureEnvelopeSeal, featureRatchet,
	featureTokenProof, featurePasskeyApproval,
	featureRiskGroups, featureAuditChain, featureVoteKey, featureTokenAddress}

const (
	// featurePolicyNode: the selector node:<name> (plans/17, question 116).
	featurePolicyNode = "policy/node"
	// featureHostNames: devices and server nodes share the names (plan 26).
	featureHostNames = "check/host-names"
	// featureDeviceP256: a device signing key in ECDSA P-256, the key of the Android Keystore (plan 28, ADR-0039).
	featureDeviceP256 = "key/device-p256"
	// featureWebAuthn: passkeys of local users: the record type webauthn and the removal of a record (plans/29).
	featureWebAuthn = "credential/webauthn"
	// featureDisableSuspends: the disable of a user suspends the devices of the user (F34 of the security review).
	featureDisableSuspends = "check/disable-suspends"
	// featureReservedAny: any is not a group name and not a login, and group:any matches nothing (F19 of the
	// security review): Nebula reads the group any as each host.
	featureReservedAny = "check/reserved-any"
	// featureDecisionRoles: a decision on the change set of another user needs the role owner or admin, and a
	// rejection of risk medium or higher a step-up (F17 of the security review).
	featureDecisionRoles = "check/decision-roles"
	// featureHumanApproval: the approval of a proposal with an origin (MCP) needs a step-up for this change set
	// (F31 of the security review).
	featureHumanApproval = "check/human-approval"
	// featureCleanAudit: the text fields of the audit events without control characters (F32 of the review).
	featureCleanAudit = "check/clean-audit"
	// featureAuditChain: the hash chain of the audit log, and no event far after the time of its entry (F22 of
	// the security review, release 0.14).
	featureAuditChain = "check/audit-chain"
	// featureVoteKey: the vote key of a server node (vote_pubkey of the manifest node; ADR-0048, F11 of the
	// security review): the manifests count it, and a voter with it signs with both keys.
	featureVoteKey = "key/vote"
	// featureEnvelopeSeal: each entry has the seal of the node that submits it; replays and old times are refused
	// (F08 and F20 of the security review).
	featureEnvelopeSeal = "check/envelope-seal"
	// featureRatchet: an enabled feature stays enabled (table enabled_features); a node can not turn a check off
	// for the cluster with a report of fewer features (F23 of the security review).
	featureRatchet = "gate/ratchet"
	// featureTokenProof: a token has the public key from its value, and an enrollment needs its signature (F21).
	featureTokenProof = "check/token-proof"
	// featurePasskeyApproval: under the policy webauthn (webauthn-high), an approval contains a passkey assertion
	// that the state machine checks; the passkeys have their public keys in plain text (F21, question 150).
	featurePasskeyApproval = "check/passkey-approval"
	// featureRiskGroups: a membership with a source group of the policy and a join token for another user are high
	// (F18 of the security review, question 151).
	featureRiskGroups = "check/risk-groups"
	// featureTokenAddress: a single-use token can have a fixed overlay address, or replace a revoked device (plan 31,
	// question 168).
	featureTokenAddress = "check/token-address"
)

// enabled reports whether all active nodes have the feature f.
func (a *apply) enabled(ctx context.Context, f string) (bool, error) {
	lack, err := featureLack(ctx, a, f)
	return len(lack) == 0, err
}

func featureCmd(t raftv1.CommandType, v uint32) string { return fmt.Sprintf("cmd/%d/%d", int32(t), v) }

func featureOp(n protowire.Number) string { return fmt.Sprintf("op/%d", n) }

// Features returns the features of this binary, sorted (ReportNodeVersion).
func Features() []string {
	var out []string
	for t, vs := range commands {
		for v := range vs {
			out = append(out, featureCmd(t, v))
		}
	}
	for n := range knownOps {
		out = append(out, featureOp(n))
	}
	out = append(out, otherFeatures...)
	slices.Sort(out)
	return out
}

// featureLack returns the active nodes that do not have the feature f ("name (version)"); empty: f is enabled.
func featureLack(ctx context.Context, a *apply, f string) ([]string, error) {
	if baseFeatures[f] {
		return nil, nil
	}
	if on, err := recorded(ctx, a, f); err != nil || on {
		return nil, err
	}
	lack, err := reportLack(ctx, a, f)
	if err != nil || len(lack) > 0 {
		return lack, err
	}
	// Enabled now: with the ratchet, it stays enabled.
	if on, err := recorded(ctx, a, featureRatchet); err != nil {
		return nil, err
	} else if on {
		_, err = a.tx.ExecContext(ctx, `INSERT OR IGNORE INTO enabled_features VALUES (?)`, f)
		return nil, err
	}
	return nil, nil
}

// recorded reports whether the ratchet recorded the feature f.
func recorded(ctx context.Context, a *apply, f string) (bool, error) {
	var n int
	err := a.tx.QueryRowContext(ctx, `SELECT count(*) FROM enabled_features WHERE feature = ?`, f).Scan(&n)
	return n > 0, err
}

// recordEnabled records each feature that all active nodes report, when the ratchet is enabled (after a report).
func recordEnabled(ctx context.Context, a *apply) error {
	on, err := recorded(ctx, a, featureRatchet)
	if err != nil {
		return err
	}
	if !on {
		lack, err := reportLack(ctx, a, featureRatchet)
		if err != nil || len(lack) > 0 {
			return err
		}
	}
	rows, err := a.tx.QueryContext(ctx, `SELECT coalesce(v.features, '') FROM nodes n
		LEFT JOIN node_versions v ON v.node_id = n.id WHERE n.state = 'active'`)
	if err != nil {
		return err
	}
	var common map[string]bool
	for rows.Next() {
		var fs string
		if err := rows.Scan(&fs); err != nil {
			rows.Close()
			return err
		}
		next := map[string]bool{}
		for _, f := range strings.Split(fs, "\n") {
			if f != "" && (common == nil || common[f]) {
				next[f] = true
			}
		}
		common = next
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, f := range sortedKeys(common) {
		if baseFeatures[f] {
			continue
		}
		if _, err := a.tx.ExecContext(ctx, `INSERT OR IGNORE INTO enabled_features VALUES (?)`, f); err != nil {
			return err
		}
	}
	return nil
}

// unknownEnabled returns a recorded feature that this binary does not know (a newer node enabled it); empty: none.
func unknownEnabled(ctx context.Context, tx *sql.Tx) (string, error) {
	fs, err := column(ctx, tx, `SELECT feature FROM enabled_features ORDER BY feature`)
	if err != nil {
		return "", err
	}
	known := Features()
	for _, f := range fs {
		if _, ok := slices.BinarySearch(known, f); !ok {
			return f, nil
		}
	}
	return "", nil
}

// reportLack returns the active nodes whose report does not have the feature f.
func reportLack(ctx context.Context, a *apply, f string) ([]string, error) {
	rows, err := a.tx.QueryContext(ctx, `SELECT n.name, coalesce(v.binary_version, ''), coalesce(v.features, '')
		FROM nodes n LEFT JOIN node_versions v ON v.node_id = n.id WHERE n.state = 'active' ORDER BY n.name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var lack []string
	nodes := 0
	for rows.Next() {
		var name, version, features string
		if err := rows.Scan(&name, &version, &features); err != nil {
			return nil, err
		}
		nodes++
		if version == "" {
			lack = append(lack, name+" (no report)")
		} else if !slices.Contains(strings.Split(features, "\n"), f) {
			lack = append(lack, name+" ("+version+")")
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if nodes == 0 {
		return []string{"(no node)"}, nil
	}
	return lack, nil
}

// opNumber returns the field number of the operation: the set field of the oneof, else the field of an operation
// that this binary does not know (the unknown fields). It rejects an operation with more than one field.
func opNumber(op *raftv1.Operation) (protowire.Number, error) {
	m := op.ProtoReflect()
	unknown := m.GetUnknown()
	if fd := m.WhichOneof(m.Descriptor().Oneofs().ByName("op")); fd != nil {
		if len(unknown) > 0 {
			return 0, reject("operation %s with unknown fields", fd.Name())
		}
		return fd.Number(), nil
	}
	n, _, l := protowire.ConsumeField(unknown)
	if l <= 0 || l != len(unknown) {
		return 0, reject("operation without exactly one field")
	}
	if knownOps[n] {
		// A known operation as an unknown field: the wire type is wrong (F15).
		return 0, reject("operation %d is malformed", n)
	}
	return n, nil
}

// gateOp checks the feature gate of an operation. It returns a rejection when the feature is not enabled, and
// ErrUnknownCommand when it is enabled but unknown to this binary.
func (c *changeSet) gateOp(ctx context.Context, op *raftv1.Operation) error {
	n, err := opNumber(op)
	if err != nil {
		return err
	}
	lack, err := featureLack(ctx, c.apply, featureOp(n))
	if err != nil {
		return err
	}
	if len(lack) > 0 {
		return reject("operation %d needs a newer Magrathea on the nodes %s", n, strings.Join(lack, ", "))
	}
	if !knownOps[n] {
		return fmt.Errorf("%w: operation %d is enabled in the cluster, but this binary does not know it",
			ErrUnknownCommand, n)
	}
	return nil
}

var featureRE = regexp.MustCompile(`^[a-z0-9][a-z0-9/._-]{0,63}$`)

// applyReportNodeVersion stores the version and the features of the signing node (plans/23).
func applyReportNodeVersion(ctx context.Context, a *apply) error {
	net, err := loadNetwork(ctx, a)
	if err != nil {
		return err
	}
	if err := verifyNodeSigner(ctx, a, net.id); err != nil {
		return err
	}
	p := &raftv1.ReportNodeVersion{}
	if err := proto.Unmarshal(a.env.GetPayload(), p); err != nil {
		return reject("malformed ReportNodeVersion")
	}
	switch fs := p.GetFeatures(); {
	case p.GetNodeId() != a.env.GetSigner():
		return reject("node %q is not the signer", p.GetNodeId())
	case len(fs) == 0 || len(fs) > 4096:
		return reject("%d features (1 to 4096)", len(fs))
	}
	if err := checkText("binary version", p.GetBinaryVersion(), 64); err != nil {
		return err
	}
	if p.GetBinaryVersion() == "" {
		return reject("no binary version")
	}
	for i, f := range p.GetFeatures() {
		if !featureRE.MatchString(f) {
			return reject("feature %q", f)
		}
		if i > 0 && f <= p.GetFeatures()[i-1] {
			return reject("features are not sorted or not unique")
		}
	}
	// The share key of the node (plans/23): a new key makes the old share useless.
	if k := p.GetCredentialSharePubkey(); len(k) > 0 {
		if len(k) != 32 {
			return reject("share key size")
		}
		var cur []byte
		if err := a.tx.QueryRowContext(ctx, `SELECT credential_share_pubkey FROM nodes WHERE id = ?`, p.GetNodeId()).Scan(&cur); err != nil {
			return err
		}
		if !bytes.Equal(cur, k) {
			for _, q := range []string{`UPDATE nodes SET credential_share_pubkey = ? WHERE id = ?`,
				`DELETE FROM credential_key_shares WHERE node_id = ?`} {
				args := []any{k, p.GetNodeId()}
				if strings.HasPrefix(q, "DELETE") {
					args = args[1:]
				}
				if _, err := a.tx.ExecContext(ctx, q, args...); err != nil {
					return err
				}
			}
		}
	}
	_, err = a.tx.ExecContext(ctx, `INSERT INTO node_versions VALUES (?, ?, ?, ?) ON CONFLICT (node_id) DO UPDATE SET
		binary_version = excluded.binary_version, features = excluded.features, reported_index = excluded.reported_index`,
		p.GetNodeId(), p.GetBinaryVersion(), strings.Join(p.GetFeatures(), "\n"), a.index)
	if err != nil {
		return err
	}
	return recordEnabled(ctx, a)
}

// checkDeviceKey checks a new signing key of a device (enrollment, key rotation): Ed25519, or P-256 when all nodes
// have the feature key/device-p256. An older node rejects each key that is not Ed25519; thus the gate.
func checkDeviceKey(ctx context.Context, a *apply, key []byte) error {
	if err := sign.CheckDeviceKey(key); err != nil {
		return reject("signing key: %v", err)
	}
	if len(key) != sign.P256KeySize {
		return nil
	}
	lack, err := featureLack(ctx, a, featureDeviceP256)
	if err != nil {
		return err
	}
	if len(lack) > 0 {
		return reject("a P-256 signing key needs a newer Magrathea on the nodes %s", strings.Join(lack, ", "))
	}
	return nil
}
