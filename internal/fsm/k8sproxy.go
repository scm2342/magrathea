package fsm

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"time"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/k8stoken"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/proto"
)

// K8sProxyExpect returns what the token of the proxy of a publication must have (plan 56 §5.4): the issuer, the
// audience and the pinned keys of its cluster, the namespace of the proxies and the ServiceAccount of the publication.
// Not found: nil.
func K8sProxyExpect(ctx context.Context, q querier, networkID, pub string) (*K8sProxyCheck, error) {
	var x K8sProxyCheck
	var jwks []byte
	err := q.QueryRowContext(ctx, `SELECT c.id, c.issuer, c.audience, c.jwks, c.proxy_namespace, p.service_account,
			p.service_account_uid, c.profile_id
		FROM k8s_publications p JOIN k8s_clusters c ON c.id = p.cluster_id
		WHERE p.id = ? AND c.network_id = ?`, pub, networkID).Scan(&x.Cluster, &x.Expect.Issuer, &x.Expect.Audience,
		&jwks, &x.Namespace, &x.ServiceAccount, &x.ServiceAccountUID, &x.Profile)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if x.Expect.Keys, err = k8stoken.ParseJWKS(jwks); err != nil {
		return nil, err
	}
	return &x, nil
}

// K8sProxyCheck is what the token of a proxy must have.
type K8sProxyCheck struct {
	Cluster, Profile                             string
	Expect                                       k8stoken.Expect
	Namespace, ServiceAccount, ServiceAccountUID string
}

// Check verifies the token of a proxy at now: the signature and the claims (k8stoken.Verify), and the namespace and
// the ServiceAccount (name and UID) of the publication.
func (x *K8sProxyCheck) Check(token string, now time.Time) (*k8stoken.Claims, error) {
	c, err := k8stoken.Verify(token, x.Expect, now)
	if err != nil {
		return nil, err
	}
	if c.Namespace != x.Namespace || c.ServiceAccount != x.ServiceAccount || c.ServiceAccountUID != x.ServiceAccountUID {
		return nil, errors.New("the token is not of the ServiceAccount of the publication")
	}
	return c, nil
}

// applyEnrollK8sProxy gives the device of a publication its keys (ENROLL_K8S_PROXY, plan 56 §5.4). The first
// enrollment makes the device with the reserved name and address, the profile of the cluster and the groups of the
// publication; a later one changes its keys as RotateDeviceKeys (the certificates of the older epochs go to the
// blocklist). The same keys again change nothing (a proxy with its keys in a Secret, or a command of the queue). The
// command has the statement of the signer of the node, not the token (S-331).
func applyEnrollK8sProxy(ctx context.Context, a *apply) error {
	net, err := loadNetwork(ctx, a)
	if err != nil {
		return err
	}
	if err := verifyNodeSigner(ctx, a, net.id); err != nil {
		return err
	}
	p := &raftv1.EnrollK8SProxy{}
	if err := proto.Unmarshal(a.env.GetPayload(), p); err != nil {
		return reject("malformed EnrollK8sProxy")
	}
	now := p.GetTimeMs()
	switch {
	case now <= 0:
		return reject("ENROLL_K8S_PROXY: time_ms not set")
	case len(p.GetNebulaPubkey()) != 32:
		return reject("ENROLL_K8S_PROXY: need an X25519 Nebula key")
	}
	// S-337: no freshness rule; the order of the tokens (iat) protects a queued command against a replay.
	if err := a.notAhead(now); err != nil {
		return err
	}
	if err := checkDeviceKey(ctx, a, p.GetSigningPubkey()); err != nil {
		return err
	}
	x, err := K8sProxyExpect(ctx, a.tx, net.id, p.GetPublicationId())
	if err != nil {
		return err
	}
	if x == nil {
		return reject("ENROLL_K8S_PROXY: no publication %s", p.GetPublicationId())
	}
	st, err := verifyK8sEnrollment(ctx, a, net.id, p, x)
	if err != nil {
		return err
	}
	var name string
	var host uint32
	var device sql.NullString
	var lastHash []byte
	var lastIat int64
	if err := a.tx.QueryRowContext(ctx, `SELECT name, host_number, device_id, token_hash, token_iat_ms FROM k8s_proxies
		WHERE publication_id = ? AND replica = 0`, p.GetPublicationId()).Scan(&name, &host, &device, &lastHash,
		&lastIat); err != nil {
		return err
	}
	if device.Valid {
		var nebula, signing []byte
		if err := a.tx.QueryRowContext(ctx, `SELECT nebula_pubkey, signing_pubkey FROM devices WHERE id = ?`,
			device.String).Scan(&nebula, &signing); err != nil {
			return err
		}
		if bytes.Equal(nebula, p.GetNebulaPubkey()) && bytes.Equal(signing, p.GetSigningPubkey()) {
			return nil
		}
	}
	// S-332: one token gives one enrollment, and a token older than the token of the last enrollment gives none.
	if bytes.Equal(lastHash, st.GetTokenHash()) || st.GetTokenIatMs() < lastIat {
		return reject("ENROLL_K8S_PROXY: the token was used for the last enrollment or is older (a replay)")
	}
	var n int
	if err := a.tx.QueryRowContext(ctx, `SELECT count(*) FROM devices WHERE nebula_pubkey = ? OR signing_pubkey = ?`,
		p.GetNebulaPubkey(), p.GetSigningPubkey()).Scan(&n); err != nil {
		return err
	}
	if n != 0 {
		return reject("ENROLL_K8S_PROXY: a key of the device is in use")
	}
	keyID := sign.DeviceKey(p.GetSigningPubkey()).ID()
	if device.Valid {
		var state string
		if err := a.tx.QueryRowContext(ctx, `SELECT state FROM devices WHERE id = ?`, device.String).Scan(&state); err != nil {
			return err
		}
		if !rotateStates[state] {
			return reject("ENROLL_K8S_PROXY: the device %s of the publication is %s", device.String, state)
		}
		if _, err := a.tx.ExecContext(ctx, `UPDATE devices SET nebula_pubkey = ?, signing_pubkey = ?, signing_key_id = ?,
			key_epoch = key_epoch + 1 WHERE id = ?`, p.GetNebulaPubkey(), p.GetSigningPubkey(), keyID[:], device.String); err != nil {
			return err
		}
	} else {
		if err := newK8sProxyDevice(ctx, a, net, p, x.Profile, name, host); err != nil {
			return err
		}
		device = sql.NullString{String: p.GetDeviceId(), Valid: true}
	}
	_, err = a.tx.ExecContext(ctx, `UPDATE k8s_proxies SET device_id = ?, token_hash = ?, token_iat_ms = ?, pod = ?,
		pod_uid = ?, k8s_node = ?, enrolled_ms = ? WHERE publication_id = ? AND replica = 0`, device.String,
		st.GetTokenHash(), st.GetTokenIatMs(), st.GetPod(), st.GetPodUid(), st.GetKubernetesNode(), now,
		p.GetPublicationId())
	if err != nil {
		return err
	}
	return syncProxyGroups(ctx, a.tx, p.GetPublicationId())
}

// verifyK8sEnrollment checks the statement of the signer of a node in an ENROLL_K8S_PROXY (S-331): signed by an
// active node of the network (purpose k8s-enrollment, which only the signer makes after its check of the token), for
// the publication, its ServiceAccount and the keys of the command.
func verifyK8sEnrollment(ctx context.Context, a *apply, networkID string, p *raftv1.EnrollK8SProxy,
	x *K8sProxyCheck) (*signv1.K8SEnrollment, error) {
	st, err := k8sStatement(ctx, a, networkID, p.GetEnrollment(), "ENROLL_K8S_PROXY")
	if err != nil {
		return nil, err
	}
	// S-635: a node of release 0.57 does not know the field of the class and applies the command; the refusal
	// waits for the gate, so that all nodes come to the same state.
	classGate, err := gateOpen(ctx, a, FeatureFixes058)
	if err != nil {
		return nil, err
	}
	switch {
	case st.GetWorkloadClassId() != "" && classGate:
		return nil, reject("ENROLL_K8S_PROXY: the statement is for a workload class")
	case st.GetVersion() != 1 || st.GetNetworkId() != networkID || st.GetPublicationId() != p.GetPublicationId():
		return nil, reject("ENROLL_K8S_PROXY: the statement is for another network or publication")
	case !bytes.Equal(st.GetNebulaPubkey(), p.GetNebulaPubkey()) || !bytes.Equal(st.GetSigningPubkey(), p.GetSigningPubkey()):
		return nil, reject("ENROLL_K8S_PROXY: the statement is for other keys")
	case st.GetNamespace() != x.Namespace || st.GetServiceAccount() != x.ServiceAccount ||
		st.GetServiceAccountUid() != x.ServiceAccountUID:
		return nil, reject("ENROLL_K8S_PROXY: the token is not of the ServiceAccount of the publication")
	case len(st.GetTokenHash()) != 32 || st.GetTokenIatMs() <= 0:
		return nil, reject("ENROLL_K8S_PROXY: the statement has no token hash or iat")
	}
	return st, nil
}

// k8sStatement parses the statement of the signer of a node on a ServiceAccount token and checks its signature: an
// active node of the network, the purpose k8s-enrollment (only the signer makes it, after its check of the token).
func k8sStatement(ctx context.Context, a *apply, networkID string, signed *signv1.Signed,
	what string) (*signv1.K8SEnrollment, error) {
	st := &signv1.K8SEnrollment{}
	if err := proto.Unmarshal(signed.GetBody(), st); err != nil || signed == nil {
		return nil, reject("%s: no statement of the signer", what)
	}
	var key []byte
	err := a.tx.QueryRowContext(ctx, `SELECT api_pubkey FROM nodes WHERE id = ? AND network_id = ? AND state = 'active'`,
		st.GetNodeId(), networkID).Scan(&key)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, reject("%s: a statement of an unknown node", what)
	}
	if err != nil {
		return nil, err
	}
	if err := sign.VerifyAll(sign.PurposeK8sEnrollment, signed, sign.PublicKey{
		Algorithm: signv1.Algorithm_ALGORITHM_ED25519, Key: key}); err != nil {
		return nil, reject("%s: the signature of the statement: %v", what, err)
	}
	return st, nil
}

// newK8sProxyDevice makes the device of a publication at its first enrollment: active, without an owner user, with
// the profile of the cluster, the reserved name and address.
func newK8sProxyDevice(ctx context.Context, a *apply, net *network, p *raftv1.EnrollK8SProxy, profile, name string,
	host uint32) error {
	if !ids.Valid(ids.Device, p.GetDeviceId()) {
		return reject("ENROLL_K8S_PROXY: device ID %q", p.GetDeviceId())
	}
	var n int
	if err := a.tx.QueryRowContext(ctx, `SELECT count(*) FROM devices WHERE id = ?`, p.GetDeviceId()).Scan(&n); err != nil {
		return err
	}
	if n != 0 {
		return reject("ENROLL_K8S_PROXY: the device ID %s is in use", p.GetDeviceId())
	}
	p4, err := parseCIDR4(net.cidr4)
	if err != nil {
		return err
	}
	p6, err := parseCIDR6(net.cidr6)
	if err != nil {
		return err
	}
	ip4, ip6, err := hostAddrs(p4, p6, host)
	if err != nil {
		return err
	}
	now := p.GetTimeMs()
	keyID := sign.DeviceKey(p.GetSigningPubkey()).ID()
	if _, err := a.tx.ExecContext(ctx, `INSERT INTO devices (id, network_id, name, owner_user_id, owner_profile_id,
		state, nebula_pubkey, signing_pubkey, signing_key_id, key_epoch, host_number, ip4, ip6, created_ms,
		suspended_with_owner, restricted_until_ms, state_since_ms) VALUES (?, ?, ?, NULL, ?, 'active', ?, ?, ?, 0, ?, ?, ?,
		?, 0, NULL, ?)`, p.GetDeviceId(), net.id, name, profile, p.GetNebulaPubkey(), p.GetSigningPubkey(), keyID[:], host,
		ip4.String(), ip6.String(), now, now); err != nil {
		return err
	}
	return allocateDeviceHost(ctx, a, net.id, host, p.GetDeviceId(), now, false)
}
