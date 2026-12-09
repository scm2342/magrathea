package fsm

import (
	"context"
	"database/sql"
	"encoding/hex"
	"slices"
	"time"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/consent"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/manifest"
	"github.com/scm2342/magrathea/internal/sign"
	"github.com/slackhq/nebula/cert"
	"google.golang.org/protobuf/proto"
)

// DefaultAuthMethods are the authentication methods of a new network (plans/13): with webauthn since release 0.12
// (plans/29); oidc comes in Phase 7. `server init` puts them into InitNetwork.auth_methods.
var DefaultAuthMethods = []string{"password", "totp", "recovery", "webauthn"}

// oldAuthMethods are the methods of an InitNetwork without auth_methods (the releases before 0.12).
var oldAuthMethods = []string{"password", "totp", "recovery"}

// authMethodKnown: the methods that a network can have (oidc: Phase 7).
var authMethodKnown = map[string]bool{"password": true, "totp": true, "recovery": true, "webauthn": true}

// applyInitNetwork applies the first command of a network (plans/15): the network, the first node and its CA,
// manifest version 1, the first owner (invited), the invitation token, the empty policy (default deny, plans/17)
// and revision 0.
//
// Order of the checks: the payload must be parsed first, because it carries the key. But the key is only trusted
// after manifest version 1 matches the configured network fingerprint (the trust anchor), and the content is only
// used after the signature of the first node over the exact payload bytes is valid.
func applyInitNetwork(ctx context.Context, a *apply) error {
	p := &raftv1.InitNetwork{}
	if err := proto.Unmarshal(a.env.GetPayload(), p); err != nil {
		return reject("malformed InitNetwork")
	}
	var n int
	if err := a.tx.QueryRowContext(ctx, `SELECT count(*) FROM networks`).Scan(&n); err != nil {
		return err
	}
	if n != 0 {
		return reject("the network exists already")
	}

	// Trust anchor and signature.
	chain, err := manifest.New(p.GetManifest(), a.cfg.NetworkFingerprint)
	if err != nil {
		return reject("manifest: %v", err)
	}
	m := chain.Current()
	if len(m.GetNodes()) != 1 || m.GetNodes()[0].GetRole() != signv1.ManifestNode_ROLE_VOTER {
		return reject("manifest version 1 must have exactly one node, a voter")
	}
	node := m.GetNodes()[0]
	if a.env.GetSigner() != node.GetId() {
		return reject("signer %q is not the first node", a.env.GetSigner())
	}
	nodeKey := sign.PublicKey{Algorithm: signv1.Algorithm_ALGORITHM_ED25519, Key: node.GetApiPubkey()}
	signed := &signv1.Signed{Body: a.env.GetPayload(), Signatures: a.env.GetSignatures()}
	if err := sign.VerifyAll(sign.PurposeRaftCommand, signed, nodeKey); err != nil {
		return reject("signature: %v", err)
	}

	// Content.
	now := p.GetTimeMs()
	if now <= 0 {
		return reject("time_ms not set")
	}
	if !ids.Valid(ids.Network, p.GetNetworkId()) || p.GetNetworkId() != m.GetNetworkId() {
		return reject("network ID %q invalid or not the network ID of the manifest", p.GetNetworkId())
	}
	if !validName(p.GetName()) {
		return reject("network name %q is not a DNS label", p.GetName())
	}
	if !validZone(p.GetDnsZone()) {
		return reject("dns_zone %q is not a DNS name", p.GetDnsZone())
	}
	p4, err := parseCIDR4(p.GetCidr4())
	if err != nil {
		return err
	}
	p6, err := parseCIDR6(p.GetCidr6())
	if err != nil {
		return err
	}
	if !ids.Valid(ids.Node, node.GetId()) || !validName(node.GetName()) {
		return reject("node ID %q or name %q invalid", node.GetId(), node.GetName())
	}
	if err := checkLen("tls_spki_hash", node.GetTlsSpkiHash(), 32); err != nil {
		return err
	}
	if len(node.GetEndpoints()) > 16 {
		return reject("more than 16 endpoints")
	}
	for _, e := range node.GetEndpoints() {
		if err := checkText("endpoint", e, 255); err != nil {
			return err
		}
	}
	ca, caFP, err := parseNodeCA(node.GetCaCertificate(), now)
	if err != nil {
		return err
	}
	owner := p.GetOwner()
	if err := checkUser(owner); err != nil {
		return err
	}
	if !hasRole(owner.GetRoles(), "owner") {
		return reject("the first user must have the role owner")
	}
	tok := p.GetOwnerInvitation()
	if !ids.Valid(ids.Token, tok.GetId()) {
		return reject("token ID %q invalid", tok.GetId())
	}
	if err := checkLen("token hash", tok.GetHash(), 32); err != nil {
		return err
	}
	if tok.GetKind() != "user" || tok.GetUserId() != owner.GetId() || tok.GetProfileId() != "" {
		return reject("the owner invitation must be a user token for the owner")
	}
	if tok.GetMaxUses() != 1 {
		return reject("the owner invitation must be single-use")
	}
	if !approvalModes[tok.GetApprovalMode()] {
		return reject("approval mode %q unknown", tok.GetApprovalMode())
	}
	if tok.GetExpiresMs() <= now {
		return reject("the owner invitation expires before time_ms")
	}

	// Writes.
	ip4, ip6, err := hostAddrs(p4, p6, 1)
	if err != nil {
		return err
	}
	signedBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(p.GetManifest())
	if err != nil {
		return err
	}
	netID := p.GetNetworkId()
	stmts := []stmt{
		{`INSERT INTO networks (id, name, cidr4, cidr6, dns_zone, cert_version, created_ms) VALUES (?, ?, ?, ?, ?, 2, ?)`,
			[]any{netID, p.GetName(), p4.String(), p6.String(), p.GetDnsZone(), now}},
		{`INSERT INTO nodes (id, network_id, name, role, ip4, ip6, api_pubkey, tls_spki_hash, credentials, state, created_ms, credential_share_pubkey, strict_outbound)
			VALUES (?, ?, ?, 'voter', ?, ?, ?, ?, 1, 'active', ?, NULL, 0)`,
			[]any{node.GetId(), netID, node.GetName(), ip4.String(), ip6.String(), node.GetApiPubkey(),
				node.GetTlsSpkiHash(), now}},
		{`INSERT INTO ip_allocations VALUES (?, 1, NULL, ?, NULL)`, []any{netID, node.GetId()}},
		{`INSERT INTO node_cas (fingerprint, network_id, node_id, certificate, not_after_ms, state)
			VALUES (?, ?, ?, ?, ?, 'active')`,
			[]any{caFP, netID, node.GetId(), node.GetCaCertificate(), ca.NotAfter().UnixMilli()}},
		{`INSERT INTO manifests VALUES (?, 1, ?, ?)`, []any{netID, signedBytes, a.cfg.NetworkFingerprint}},
		{`INSERT INTO users (id, network_id, login, display_name, email, kind, state, created_ms) VALUES (?, ?, ?, ?, ?, 'local', 'invited', ?)`,
			[]any{owner.GetId(), netID, owner.GetLogin(), owner.GetDisplayName(), nullString(owner.GetEmail()), now}},
		{`INSERT INTO tokens (id, network_id, hash, kind, user_id, profile_id, approval_mode, max_uses, uses, expires_ms, created_by, created_ms, revoked_ms, proof_pubkey) VALUES (?, ?, ?, 'user', ?, NULL, ?, 1, 0, ?, ?, ?, NULL, NULL)`,
			[]any{tok.GetId(), netID, tok.GetHash(), owner.GetId(), tok.GetApprovalMode(), tok.GetExpiresMs(),
				node.GetId(), now}},
		{`INSERT INTO policies VALUES (?, '', 0)`, []any{netID}},
		{`INSERT INTO revisions VALUES (?, 0, NULL, ?, NULL, ?, NULL)`,
			[]any{netID, RevisionHash(netID, 0, nil, a.env.GetPayload()), now}},
	}
	for _, e := range node.GetEndpoints() {
		stmts = append(stmts, stmt{`INSERT INTO node_endpoints (node_id, endpoint) VALUES (?, ?)`, []any{node.GetId(), e}})
	}
	for _, r := range owner.GetRoles() {
		stmts = append(stmts, stmt{`INSERT INTO user_roles VALUES (?, ?)`, []any{owner.GetId(), r}})
	}
	// Release 0.36 (plan 32 §2.11): oidc.local_credentials of a new network; empty (an older entry): permitted.
	if lc := p.GetLocalCredentials(); lc != "" {
		if !slices.Contains(LocalCredentialsModes, lc) {
			return reject("InitNetwork: oidc.local_credentials %q (refused or permitted)", lc)
		}
		stmts = append(stmts, stmt{`UPDATE networks SET oidc_local_credentials = ? WHERE id = ?`, []any{lc, netID}})
	}
	methods := p.GetAuthMethods()
	if len(methods) == 0 {
		methods = oldAuthMethods
	}
	seen := map[string]bool{}
	for _, am := range methods {
		if !authMethodKnown[am] || seen[am] {
			return reject("authentication method %q unknown or twice", am)
		}
		seen[am] = true
		stmts = append(stmts, stmt{`INSERT INTO network_auth_methods VALUES (?, ?)`, []any{netID, am}})
	}
	for _, s := range stmts {
		if _, err := a.tx.ExecContext(ctx, s.q, s.args...); err != nil {
			return err
		}
	}
	// Release 0.40 (plan 47 §6.2, question 339): the carrier grant of a new network, required.
	if id := p.GetCarrierDocumentId(); id != "" {
		if !ids.Valid(ids.Document, id) {
			return reject("InitNetwork: the carrier document ID %q", id)
		}
		if err := initCarrierDocument(ctx, a.tx, netID, id, now); err != nil {
			return err
		}
	}
	return nil
}

// CarrierDocumentTitle is the title of the carrier grant of a new network.
const CarrierDocumentTitle = "This device carries the traffic of others"

// initCarrierDocument adds the required carrier grant of a new network (no own text).
func initCarrierDocument(ctx context.Context, tx *sql.Tx, networkID, id string, now int64) error {
	text := templateText(consent.TypeCarrier, "")
	v := &raftv1.DocumentVersion{NetworkId: networkID, DocumentId: id, Kind: consent.KindGrant, Type: consent.TypeCarrier,
		Title: CarrierDocumentTitle, Text: text, Version: 1, Generator: consent.CarrierGenerator}
	if _, err := tx.ExecContext(ctx, `INSERT INTO documents (id, network_id, kind, type, target, required, grace_ms,
		accept_valid_ms, version, created_ms, display_until_ms, own_text) VALUES (?, ?, 'grant', ?, 'network', 1, ?, 0, 1, ?, 0, '')`,
		id, networkID, consent.TypeCarrier, DefaultDocumentGrace.Milliseconds(), now); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO document_versions (document_id, version, hash, title, text, published_ms, generator)
		VALUES (?, 1, ?, ?, ?, ?, ?)`, id, consent.HashVersion(v), CarrierDocumentTitle, text, now, consent.CarrierGenerator)
	return err
}

// parseNodeCA checks the CA certificate of a node: a self-signed v2 Curve25519 CA that is valid at now.
func parseNodeCA(pem []byte, now int64) (cert.Certificate, []byte, error) {
	c, rest, err := cert.UnmarshalCertificateFromPEM(pem)
	if err != nil || len(rest) != 0 {
		return nil, nil, reject("node CA certificate: not one PEM certificate")
	}
	if !c.IsCA() || c.Version() != cert.Version2 || c.Curve() != cert.Curve_CURVE25519 ||
		!c.CheckSignature(c.PublicKey()) {
		return nil, nil, reject("node CA certificate: not a self-signed v2 Curve25519 CA")
	}
	if c.Expired(time.UnixMilli(now)) {
		return nil, nil, reject("node CA certificate: not valid at time_ms")
	}
	fp, err := c.Fingerprint()
	if err != nil {
		return nil, nil, reject("node CA certificate: %v", err)
	}
	raw, err := hex.DecodeString(fp)
	if err != nil {
		return nil, nil, err
	}
	return c, raw, nil
}

func checkUser(u *raftv1.CreateUser) error {
	if !ids.Valid(ids.User, u.GetId()) {
		return reject("user ID %q invalid", u.GetId())
	}
	if !validName(u.GetLogin()) {
		return reject("login %q is not a DNS label", u.GetLogin())
	}
	if err := checkText("display name", u.GetDisplayName(), 200); err != nil {
		return err
	}
	if len(u.GetEmail()) > 254 {
		return reject("email too long")
	}
	return checkRoles(u.GetRoles())
}

func hasRole(roles []string, r string) bool {
	for _, x := range roles {
		if x == r {
			return true
		}
	}
	return false
}

// stmt is one SQL statement with its arguments.
type stmt struct {
	q    string
	args []any
}

func nullString(s string) any {
	if s == "" {
		return nil
	}
	return s
}
