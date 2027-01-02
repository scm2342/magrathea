package server

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"filippo.io/age"
	"filippo.io/age/armor"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/scm2342/magrathea/internal/pki"

	"connectrpc.com/connect"
	"github.com/hashicorp/raft"
	"github.com/prometheus/client_golang/prometheus"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/apiclient"
	"github.com/scm2342/magrathea/internal/consent"
	"github.com/scm2342/magrathea/internal/devfeature"
	"github.com/scm2342/magrathea/internal/fsm"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/joindesc"
	"github.com/scm2342/magrathea/internal/manifest"
	"github.com/scm2342/magrathea/internal/nebulacfg"
	"github.com/scm2342/magrathea/internal/netdoc"
	"github.com/scm2342/magrathea/internal/policy"
	"github.com/scm2342/magrathea/internal/raftnode"
	"github.com/scm2342/magrathea/internal/sign"
	"github.com/scm2342/magrathea/internal/statemodel"
	"github.com/scm2342/magrathea/internal/store"
	"github.com/scm2342/magrathea/internal/telemetry"
	"github.com/slackhq/nebula/cert"
	"go.yaml.in/yaml/v3"
	"google.golang.org/protobuf/proto"
)

// env is one node with its API on a TLS test server.
type env struct {
	t      *testing.T
	net    *Network
	srv    *Server
	node   *raftnode.Node
	state  *sql.DB
	local  *sql.DB
	url    string
	logBuf *bytes.Buffer
	reg    *prometheus.Registry
}

func newEnv(t *testing.T, maxWait time.Duration) *env {
	t.Helper()
	ctx := context.Background()
	n, err := NewNetwork(NetworkParams{Name: "home", NodeName: "n1", Endpoints: []string{"192.0.2.1:4242"},
		Cidr4: netip.MustParsePrefix("10.87.0.0/16"), OwnerLogin: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	state, err := store.Open(ctx, filepath.Join(dir, "state.db"), store.KindState)
	if err != nil {
		t.Fatal(err)
	}
	local, err := store.Open(ctx, filepath.Join(dir, "local.db"), store.KindLocal)
	if err != nil {
		t.Fatal(err)
	}
	f, err := fsm.New(state, fsm.Config{NetworkFingerprint: n.Fingerprint})
	if err != nil {
		t.Fatal(err)
	}
	node, err := raftnode.Open(ctx, raftnode.Config{NodeID: n.NodeID, DataDir: dir, FSM: f, DB: state, Bootstrap: true,
		LogOutput: io.Discard, Tune: func(c *raft.Config) {
			// 200 ms, not 50 ms: a node starved under the load of check missed its own lease (raftnode: fast).
			c.HeartbeatTimeout, c.ElectionTimeout, c.LeaderLeaseTimeout = 200*time.Millisecond, 200*time.Millisecond,
				200*time.Millisecond
		}})
	if err != nil {
		t.Fatal(err)
	}
	// As in the raftnode tests: under heavy I/O, an election with these short timeouts wins only with a probability
	// of about 1/2 (the fsync of the own vote is slower than the timer), so wait for some of them.
	wctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := node.WaitLeader(wctx); err != nil {
		t.Fatal(err)
	}
	if res, err := node.Apply(ctx, n.InitEntry); err != nil || res.Rejected() {
		t.Fatalf("InitNetwork: %+v %v", res, err)
	}
	logBuf := &bytes.Buffer{}
	reg := prometheus.NewRegistry()
	srv, err := New(Config{NodeID: n.NodeID, NodeKey: n.NodeKey, VoteKey: n.VoteKey, CA: n.CA, State: state, Local: local, Raft: node,
		MaxWait: maxWait, Logger: slog.New(slog.NewTextHandler(logBuf, nil)), Registry: reg})
	if err != nil {
		t.Fatal(err)
	}
	tlsCfg, err := srv.TLSConfig()
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewUnstartedServer(srv.Handler())
	ts.TLS = tlsCfg
	ts.StartTLS()
	e := &env{t: t, net: n, srv: srv, node: node, state: state, local: local, url: ts.URL, logBuf: logBuf, reg: reg}
	t.Cleanup(func() {
		ts.Close()
		node.Close()
		state.Close()
		local.Close()
		if t.Failed() {
			t.Logf("server log:\n%s", logBuf.String())
		}
	})
	return e
}

// agent is an enrolled device.
type agent struct {
	id     string
	signer sign.Signer
	nebula []byte
	resp   *apiv1.EnrollResponse
	client apiv1connect.AgentServiceClient
}

func (e *env) enrollClient() apiv1connect.EnrollServiceClient {
	return apiv1connect.NewEnrollServiceClient(apiclient.New([][]byte{e.net.TLSPin}, nil, ""), e.url)
}

// enrollRequest makes a signed enrollment request with new keys. edit changes the body before it is signed.
func (e *env) enrollRequest(token, name string, edit func(*apiv1.EnrollBody)) (*apiv1.EnrollRequest, sign.Signer, []byte) {
	e.t.Helper()
	signer, _, err := sign.GenerateEd25519()
	if err != nil {
		e.t.Fatal(err)
	}
	return e.enrollRequestWith(signer, token, name, edit)
}

// enrollRequestWith is enrollRequest with the signing key of the device (for example P-256, plan 28).
func (e *env) enrollRequestWith(signer sign.Signer, token, name string, edit func(*apiv1.EnrollBody)) (*apiv1.EnrollRequest, sign.Signer, []byte) {
	t := e.t
	t.Helper()
	nk, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256([]byte(token))
	body := &apiv1.EnrollBody{Version: 1, NetworkFingerprint: e.net.Fingerprint, TokenHash: h[:], DeviceName: name,
		Platform: "linux", NebulaPubkey: nk.PublicKey().Bytes(), SigningPubkey: signer.Public().Key,
		TimeMs: time.Now().UnixMilli()}
	if edit != nil {
		edit(body)
	}
	signed, err := sign.SignMessage(sign.PurposeEnroll, body, signer)
	if err != nil {
		t.Fatal(err)
	}
	// A token with a proof key (F21): the hash and the proof, as the agent of 0.14; else the value (older agents).
	var key []byte
	_ = e.state.QueryRow(`SELECT proof_pubkey FROM tokens WHERE hash = ?`, h[:]).Scan(&key)
	if len(key) > 0 {
		proof, err := sign.Sign(sign.PurposeEnrollToken, signed.GetBody(), joindesc.TokenProofKey(token))
		if err != nil {
			t.Fatal(err)
		}
		return &apiv1.EnrollRequest{TokenHash: h[:], TokenProof: proof.GetSignatures(), Body: signed}, signer, body.NebulaPubkey
	}
	return &apiv1.EnrollRequest{Token: token, Body: signed}, signer, body.NebulaPubkey
}

// proofKey is the proof key of a new token (F21).
func (e *env) proofKey(value string) []byte { return joindesc.TokenProofKey(value).Public().Key }

func (e *env) enroll(token, name string) *agent {
	e.t.Helper()
	req, signer, nebula := e.enrollRequest(token, name, nil)
	resp, err := e.enrollClient().Enroll(context.Background(), connect.NewRequest(req))
	if err != nil {
		e.t.Fatalf("enroll %s: %v", name, err)
	}
	return &agent{id: resp.Msg.GetDeviceId(), signer: signer, nebula: nebula, resp: resp.Msg,
		client: apiv1connect.NewAgentServiceClient(apiclient.New([][]byte{e.net.TLSPin}, signer, e.net.NodeID), e.url)}
}

// changeSet applies a self-approved change set of the owner through Raft (the ChangeService comes later).
func (e *env) changeSet(owner *agent, ops ...*raftv1.Operation) fsm.Result {
	e.t.Helper()
	res, err := e.node.Apply(context.Background(), e.changeSetEntry(owner, ops...))
	if err != nil {
		e.t.Fatal(err)
	}
	return res
}

// changeSetEntry is the sealed entry of changeSet.
func (e *env) changeSetEntry(owner *agent, ops ...*raftv1.Operation) []byte {
	t := e.t
	t.Helper()
	var user string
	var base uint64
	if err := e.state.QueryRow(`SELECT owner_user_id FROM devices WHERE id = ?`, owner.id).Scan(&user); err != nil {
		t.Fatal(err)
	}
	if err := e.state.QueryRow(`SELECT max(number) FROM revisions`).Scan(&base); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	csID, _ := ids.New(ids.ChangeSet, now)
	cs := &raftv1.ChangeSet{Version: 1, Id: csID, NetworkId: e.net.NetworkID, BaseRevision: base, Operations: ops,
		AuthorUserId: user, CreatedMs: now.UnixMilli(), ExpiresMs: now.Add(time.Hour).UnixMilli()}
	scs, err := sign.SignMessage(sign.PurposeChangeSet, cs, owner.signer)
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(scs.GetBody())
	ap, err := sign.SignMessage(sign.PurposeApproval, &raftv1.Approval{Version: 1, ChangeSetHash: h[:], BaseRevision: base,
		Decision: raftv1.Approval_DECISION_APPROVE, UserId: user, TimeMs: now.UnixMilli()}, owner.signer)
	if err != nil {
		t.Fatal(err)
	}
	payload, _ := proto.Marshal(&raftv1.ApplyChangeSet{ChangeSet: scs, Approvals: []*signv1.Signed{ap}, TimeMs: now.UnixMilli()})
	entry, _ := proto.Marshal(&raftv1.Envelope{Version: 1, Type: raftv1.CommandType_COMMAND_TYPE_APPLY_CHANGE_SET,
		Payload: payload, Signer: user})
	entry, err = e.srv.seal(entry) // as the server does (F08)
	if err != nil {
		t.Fatal(err)
	}
	return entry
}

func parseCert(t *testing.T, pemBytes []byte) cert.Certificate {
	t.Helper()
	c, _, err := cert.UnmarshalCertificateFromPEM(pemBytes)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestNewNetwork(t *testing.T) {
	n, err := NewNetwork(NetworkParams{Name: "home", NodeName: "n1", OwnerLogin: "alice",
		Avoid: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/9")}})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(n.Fingerprint, manifest.Fingerprint(n.Manifest)) || !strings.HasPrefix(n.OwnerToken, "mgj_") {
		t.Error("fingerprint or token")
	}
	env := &raftv1.Envelope{}
	p := &raftv1.InitNetwork{}
	if proto.Unmarshal(n.InitEntry, env) != nil || proto.Unmarshal(env.GetPayload(), p) != nil {
		t.Fatal("InitEntry")
	}
	c4 := netip.MustParsePrefix(p.GetCidr4())
	if c4.Bits() != 16 || c4.Addr().As4()[1] < 128 || c4.Addr().As4()[0] != 10 {
		t.Errorf("cidr4 %s overlaps the avoided network or is outside 10.128.0.0/9", c4)
	}
	if c6 := netip.MustParsePrefix(p.GetCidr6()); c6.Bits() != 64 || c6.Addr().As16()[0] != 0xfd {
		t.Errorf("cidr6 %s", c6)
	}
	if p.GetDnsZone() != "home.internal" {
		t.Errorf("zone %s", p.GetDnsZone())
	}
	if n.NodeCert != nil {
		t.Error("NodeCert without root")
	}
	// With an offline root: the root signs manifest version 1 and the NodeCert; a descriptor verifies.
	root, _, _ := sign.GenerateEd25519()
	nr, err := NewNetwork(NetworkParams{Name: "home", NodeName: "n1", OwnerLogin: "alice", Root: root})
	if err != nil {
		t.Fatal(err)
	}
	chain, err := manifest.New(nr.Manifest, nr.Fingerprint)
	if err != nil {
		t.Fatal(err)
	}
	sd, err := joindesc.Make(joindesc.Params{NetworkName: "home", Fingerprint: nr.Fingerprint, Token: nr.OwnerToken,
		Expires: time.Now().Add(time.Hour), IssuerNodeID: nr.NodeID}, sign.NewEd25519Signer(nr.NodeKey), nr.NodeCert)
	if err != nil {
		t.Fatal(err)
	}
	if v, err := joindesc.Verify(sd, chain, time.Now()); err != nil || v.RootKey == nil {
		t.Errorf("descriptor with root: %v", err)
	}
}

func TestEnrollOwner(t *testing.T) {
	e := newEnv(t, time.Second)
	a := e.enroll(e.net.OwnerToken, "laptop")
	r := a.resp
	if r.GetState() != apiv1.DeviceState_DEVICE_STATE_ACTIVE || len(r.GetVerificationCode()) != 7 || r.GetVerificationCode()[3] != '-' {
		t.Errorf("state %v, code %q", r.GetState(), r.GetVerificationCode())
	}
	caPub := e.net.CA.Cert.PublicKey()
	boot, op := parseCert(t, r.GetCerts().GetBootstrapCert()), parseCert(t, r.GetCerts().GetOperationalCert())
	if boot.Name() != a.id || strings.Join(boot.Groups(), ",") != "mg:bootstrap" || !boot.CheckSignature(caPub) {
		t.Errorf("bootstrap certificate %s %v", boot.Name(), boot.Groups())
	}
	if op.Name() != "laptop.alice.home.internal" || strings.Join(op.Groups(), ",") != "mg:member,u:alice" || !op.CheckSignature(caPub) {
		t.Errorf("operational certificate %s %v", op.Name(), op.Groups())
	}
	if got := op.Networks(); len(got) != 2 || got[0].String() != "10.87.0.16/16" {
		t.Errorf("networks %v", got)
	}
	if !bytes.Equal(op.PublicKey(), a.nebula) {
		t.Error("certificate for another key")
	}
	if life := time.Until(op.NotAfter()); life < 31*time.Hour || life > 33*time.Hour {
		t.Errorf("operational lifetime %v, want 32 h (outage budget 1 day)", life)
	}
	if len(r.GetManifests()) != 1 || !bytes.Equal(manifest.Fingerprint(r.GetManifests()[0]), e.net.Fingerprint) {
		t.Error("manifests")
	}
	cfg := string(r.GetConfig().GetNebulaConfig())
	for _, want := range []string{"disconnect_invalid: true", "10.87.0.1:\n        - 192.0.2.1:4242", "hosts:\n        - 10.87.0.1",
		"host: any"} {
		if !strings.Contains(cfg, want) {
			t.Errorf("config without %q:\n%s", want, cfg)
		}
	}
	caPEM, _ := e.net.CA.Cert.MarshalPEM()
	if !bytes.Equal(r.GetConfig().GetCaBundle(), caPEM) {
		t.Error("CA bundle")
	}
	var n int
	if err := e.local.QueryRow(`SELECT count(*) FROM local_issued_certs`).Scan(&n); err != nil || n != 2 {
		t.Errorf("local issue log %d, %v", n, err)
	}
	// Signed calls of the new device operate.
	if m, err := a.client.GetManifests(context.Background(), connect.NewRequest(&apiv1.GetManifestsRequest{})); err != nil ||
		len(m.Msg.GetManifests()) != 1 {
		t.Errorf("GetManifests: %v", err)
	}
}

func TestEnrollRefused(t *testing.T) {
	e := newEnv(t, time.Second)
	other, _, _ := sign.GenerateEd25519()
	cases := map[string]struct {
		token string
		edit  func(*apiv1.EnrollBody)
		code  connect.Code
	}{
		"key of another signer":  {edit: func(b *apiv1.EnrollBody) { b.SigningPubkey = other.Public().Key }, code: connect.CodeUnauthenticated},
		"body for another token": {token: "mgj_other", code: connect.CodeInvalidArgument},
		"other network":          {edit: func(b *apiv1.EnrollBody) { b.NetworkFingerprint = make([]byte, 32) }, code: connect.CodeInvalidArgument},
		"old request":            {edit: func(b *apiv1.EnrollBody) { b.TimeMs -= 6 * 60 * 1000 }, code: connect.CodeInvalidArgument},
		"bad name":               {edit: func(b *apiv1.EnrollBody) { b.DeviceName = "My PC" }, code: connect.CodeInvalidArgument},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			req, _, _ := e.enrollRequest(e.net.OwnerToken, "laptop", c.edit)
			if c.token != "" {
				req.Token = c.token
			}
			_, err := e.enrollClient().Enroll(context.Background(), connect.NewRequest(req))
			if connect.CodeOf(err) != c.code {
				t.Errorf("err = %v, want %v", err, c.code)
			}
		})
	}
	// The token is still unused; after one use it is refused by the FSM.
	e.enroll(e.net.OwnerToken, "laptop")
	req, _, _ := e.enrollRequest(e.net.OwnerToken, "phone", nil)
	_, err := e.enrollClient().Enroll(context.Background(), connect.NewRequest(req))
	if connect.CodeOf(err) != connect.CodeFailedPrecondition || !strings.Contains(err.Error(), "no uses left") {
		t.Errorf("used token: %v", err)
	}
}

// post sends a raw request with the given signature header.
func (e *env) post(procedure string, msg proto.Message, header string) int {
	e.t.Helper()
	body, _ := proto.Marshal(msg)
	req, _ := http.NewRequest(http.MethodPost, e.url+procedure, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/proto")
	if header != "" {
		req.Header.Set(sign.RequestHeaderName, header)
	}
	resp, err := apiclient.New([][]byte{e.net.TLSPin}, nil, "").Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

func TestSignedRequests(t *testing.T) {
	e := newEnv(t, time.Second)
	a := e.enroll(e.net.OwnerToken, "laptop")
	proc := apiv1connect.AgentServiceGetManifestsProcedure
	msg := &apiv1.GetManifestsRequest{}
	body, _ := proto.Marshal(msg)
	header, err := sign.SignRequest(a.signer, http.MethodPost, proc, e.net.NodeID, "", body, time.Now(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if code := e.post(proc, msg, header); code != http.StatusOK {
		t.Fatalf("signed request: %d", code)
	}
	if code := e.post(proc, msg, header); code != http.StatusUnauthorized {
		t.Errorf("replay: %d", code)
	}
	if code := e.post(proc, msg, ""); code != http.StatusUnauthorized {
		t.Errorf("unsigned: %d", code)
	}
	if code := e.post(proc, &apiv1.GetManifestsRequest{SinceVersion: 1}, mustSign(t, a.signer, proc, e.net.NodeID, body)); code != http.StatusUnauthorized {
		t.Errorf("signature over another body: %d", code)
	}
	if code := e.post(proc, msg, mustSign(t, a.signer, proc, "nod_other", body)); code != http.StatusUnauthorized {
		t.Errorf("request for another node: %d", code)
	}
	stranger, _, _ := sign.GenerateEd25519()
	if code := e.post(proc, msg, mustSign(t, stranger, proc, e.net.NodeID, body)); code != http.StatusUnauthorized {
		t.Errorf("unknown key: %d", code)
	}
	if code := e.post(apiv1connect.EnrollServiceGetEnrollmentStatusProcedure, &apiv1.GetEnrollmentStatusRequest{}, ""); code != http.StatusUnauthorized {
		t.Errorf("unsigned GetEnrollmentStatus: %d", code)
	}
}

// TestDeviceKeyP256 (plan 28, ADR-0039): a device with a P-256 signing key (the Android Keystore) enrolls, and its
// signed requests are valid.
func TestDeviceKeyP256(t *testing.T) {
	e := newEnv(t, time.Second)
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer := sign.NewP256Signer(k)
	req, _, _ := e.enrollRequestWith(signer, e.net.OwnerToken, "phone", nil)
	if _, err := e.enrollClient().Enroll(context.Background(), connect.NewRequest(req)); err != nil {
		t.Fatalf("enrollment: %v", err)
	}
	proc := apiv1connect.AgentServiceGetManifestsProcedure
	msg := &apiv1.GetManifestsRequest{}
	body, _ := proto.Marshal(msg)
	if code := e.post(proc, msg, mustSign(t, signer, proc, e.net.NodeID, body)); code != http.StatusOK {
		t.Fatalf("signed request of the P-256 device: %d", code)
	}
}

func mustSign(t *testing.T, s sign.Signer, proc, node string, body []byte) string {
	h, err := sign.SignRequest(s, http.MethodPost, proc, node, "", body, time.Now(), nil)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestOverlaySource(t *testing.T) {
	e := newEnv(t, time.Second)
	d := &device{id: "dev_x", ip4: netip.MustParseAddr("10.87.0.16"), ip6: netip.MustParseAddr("fd00::10")}
	ctx := context.Background()
	var c6 string
	if err := e.state.QueryRow(`SELECT cidr6 FROM networks`).Scan(&c6); err != nil {
		t.Fatal(err)
	}
	d.ip6 = netip.MustParsePrefix(c6).Addr().Next().Next() // any address inside cidr6
	other6 := d.ip6.Next()
	for remote, ok := range map[string]bool{
		"10.87.0.16:4000": true, "10.87.0.17:4000": false, "192.0.2.5:4000": true,
		"[" + d.ip6.String() + "]:1": true, "[" + other6.String() + "]:1": false, "[::ffff:10.87.0.17]:1": false,
	} {
		if err := e.srv.checkSource(ctx, remote, d); (err == nil) != ok {
			t.Errorf("%s: %v", remote, err)
		}
	}
}

func TestWatchConfig(t *testing.T) {
	e := newEnv(t, 3*time.Second)
	a := e.enroll(e.net.OwnerToken, "laptop")
	ctx := context.Background()
	first, err := a.client.WatchConfig(ctx, connect.NewRequest(&apiv1.WatchConfigRequest{}))
	if err != nil || first.Msg.GetConfig() == nil || first.Msg.GetLatestManifestVersion() != 1 {
		t.Fatalf("first watch: %v", err)
	}
	known := first.Msg.GetConfig()
	// A policy change arrives during the long-poll.
	go func() {
		time.Sleep(300 * time.Millisecond)
		g := &raftv1.CreateGroup{Id: mustID(ids.Group), Name: "eng"}
		res := e.changeSet(a, op(g), op(&raftv1.SetDeviceGroups{DeviceId: a.id, GroupIds: []string{g.Id}}),
			op(&raftv1.SetPolicy{Text: "allow from group:eng to any tcp/22\n"}))
		if res.Rejected() {
			t.Errorf("change set: %s", res.Reason)
		}
	}()
	start := time.Now()
	next, err := a.client.WatchConfig(ctx, connect.NewRequest(&apiv1.WatchConfigRequest{KnownVersion: known.GetConfigVersion(),
		KnownHash: known.GetConfigHash(), KnownManifestVersion: 1}))
	if err != nil {
		t.Fatal(err)
	}
	c := next.Msg.GetConfig()
	if c == nil || time.Since(start) < 250*time.Millisecond || c.GetConfigVersion() <= known.GetConfigVersion() ||
		!strings.Contains(string(c.GetNebulaConfig()), "group: eng") {
		t.Fatalf("watch after the change: %v", c)
	}
	// Without a change, the long-poll ends after MaxWait without a configuration.
	start = time.Now()
	idle, err := a.client.WatchConfig(ctx, connect.NewRequest(&apiv1.WatchConfigRequest{KnownHash: c.GetConfigHash(),
		KnownManifestVersion: 1}))
	if err != nil || idle.Msg.GetConfig() != nil || time.Since(start) < 2*time.Second {
		t.Errorf("idle watch: %v %v after %v", err, idle.Msg.GetConfig(), time.Since(start))
	}
	// The server time is the time of the answer, not of the start of the long-poll (else the agent warns about
	// a clock difference of MaxWait).
	if d := time.Since(time.UnixMilli(idle.Msg.GetServerTimeMs())).Abs(); d > time.Second {
		t.Errorf("server time of the idle answer differs by %v", d)
	}
}

// TestManifestsLimit (S-04 of the review of 2026-11-29): the open GetNetworkManifests has a rate limit for each
// source address.
func TestManifestsLimit(t *testing.T) {
	e := newEnv(t, time.Second)
	ctx := context.Background()
	var err error
	n := 0
	for ; n < 200; n++ {
		if _, err = e.enrollClient().GetNetworkManifests(ctx, connect.NewRequest(&apiv1.GetNetworkManifestsRequest{})); err != nil {
			break
		}
	}
	if connect.CodeOf(err) != connect.CodeResourceExhausted || n < 50 {
		t.Fatalf("after %d calls: %v; want a rate limit after the burst", n, err)
	}
}

// TestWatchConfigLimit (S-04 of the review of 2026-11-29): a device has at most 2 parallel long-polls; a third one
// ends the oldest (an answer without a configuration, as after MaxWait), the others continue.
func TestWatchConfigLimit(t *testing.T) {
	e := newEnv(t, 3*time.Second)
	a := e.enroll(e.net.OwnerToken, "laptop")
	ctx := context.Background()
	first, err := a.client.WatchConfig(ctx, connect.NewRequest(&apiv1.WatchConfigRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	idle := &apiv1.WatchConfigRequest{KnownHash: first.Msg.GetConfig().GetConfigHash(), KnownManifestVersion: 1}
	ended := make([]chan time.Duration, 3)
	start := time.Now()
	for i := range ended {
		ended[i] = make(chan time.Duration, 1)
		go func() {
			if _, err := a.client.WatchConfig(ctx, connect.NewRequest(idle)); err != nil {
				t.Errorf("long-poll %d: %v", i, err)
			}
			ended[i] <- time.Since(start)
		}()
		time.Sleep(300 * time.Millisecond) // the order of the long-polls
	}
	if d := <-ended[0]; d > 1500*time.Millisecond {
		t.Errorf("the oldest long-poll ended after %v; want at the start of the third (0.6 s)", d)
	}
	for i := 1; i < 3; i++ {
		if d := <-ended[i]; d < 2500*time.Millisecond {
			t.Errorf("long-poll %d ended after %v; want after MaxWait", i, d)
		}
	}
}

func TestDeviceStates(t *testing.T) {
	e := newEnv(t, 300*time.Millisecond)
	owner := e.enroll(e.net.OwnerToken, "laptop")
	ctx := context.Background()
	prf := mustID(ids.Profile)
	tokenValue, _ := NewToken(rand.Reader)
	h := sha256.Sum256([]byte(tokenValue))
	if res := e.changeSet(owner,
		op(&raftv1.PutProfile{Id: prf, Name: "server", OutageBudgetMs: 3 * 24 * 3600_000, BootstrapLifetimeMs: 30 * 24 * 3600_000,
			ApprovalMode: "holding"}),
		op(&raftv1.CreateToken{Id: mustID(ids.Token), Hash: h[:], Kind: "profile", ProfileId: prf, ApprovalMode: "holding",
			ExpiresMs: time.Now().Add(time.Hour).UnixMilli(), ProofPubkey: e.proofKey(tokenValue)})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	srv := e.enroll(tokenValue, "db")
	if srv.resp.GetState() != apiv1.DeviceState_DEVICE_STATE_QUARANTINED || srv.resp.GetCerts().GetOperationalCert() != nil {
		t.Fatalf("quarantined device got %v", srv.resp.GetState())
	}
	if life := time.Until(parseCert(t, srv.resp.GetCerts().GetBootstrapCert()).NotAfter()); life < 29*24*time.Hour {
		t.Errorf("bootstrap lifetime of the profile: %v", life)
	}
	_, err := srv.client.Renew(ctx, connect.NewRequest(&apiv1.RenewRequest{Operational: true}))
	if connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("operational renewal of a quarantined device: %v", err)
	}
	if r, err := srv.client.Renew(ctx, connect.NewRequest(&apiv1.RenewRequest{Bootstrap: true})); err != nil ||
		r.Msg.GetCerts().GetBootstrapCert() == nil {
		t.Errorf("bootstrap renewal: %v", err)
	}
	if w, err := srv.client.WatchConfig(ctx, connect.NewRequest(&apiv1.WatchConfigRequest{})); err != nil ||
		!strings.Contains(string(w.Msg.GetConfig().GetNebulaConfig()), "inbound: []") {
		t.Errorf("config of a quarantined device: %v", err)
	}

	// Approval with the profile: active, operational certificate with the lifetime of the profile (4 days).
	if res := e.changeSet(owner, op(&raftv1.ApproveDevice{DeviceId: srv.id})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	r, err := srv.client.Renew(ctx, connect.NewRequest(&apiv1.RenewRequest{Operational: true}))
	if err != nil {
		t.Fatal(err)
	}
	opCert := parseCert(t, r.Msg.GetCerts().GetOperationalCert())
	if opCert.Name() != "db.home.internal" || time.Until(opCert.NotAfter()) < 95*time.Hour {
		t.Errorf("operational certificate %s until %v", opCert.Name(), opCert.NotAfter())
	}

	// Revocation: the device can not call the API; its certificates are on the blocklist of the others.
	if res := e.changeSet(owner, op(&raftv1.SetDeviceState{DeviceId: srv.id, State: "revoked"})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	if _, err := srv.client.GetManifests(ctx, connect.NewRequest(&apiv1.GetManifestsRequest{})); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Errorf("revoked device: %v", err)
	}
	w, err := owner.client.WatchConfig(ctx, connect.NewRequest(&apiv1.WatchConfigRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	fp, _ := opCert.Fingerprint()
	var want [][]byte
	rows, err := e.local.Query(`SELECT payload FROM local_issued_certs`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var payload []byte
		_ = rows.Scan(&payload)
		c := &raftv1.IssuedCert{}
		if proto.Unmarshal(payload, c) == nil && c.GetDeviceId() == srv.id {
			want = append(want, c.GetFingerprint())
		}
	}
	rows.Close()
	bl := w.Msg.GetConfig().GetBlocklist()
	if len(want) < 2 || len(bl) != len(want) || !strings.Contains(string(w.Msg.GetConfig().GetNebulaConfig()), fp) {
		t.Errorf("blocklist has %d entries, want the %d certificates of the revoked device", len(bl), len(want))
	}
	for _, f := range bl {
		if !slices.ContainsFunc(want, func(x []byte) bool { return bytes.Equal(x, f) }) {
			t.Errorf("blocklist entry %x is not a certificate of the revoked device", f)
		}
	}
}

// TestRotateKeys: a key rotation (plans/02, plans/16). The device keeps its ID and address; the certificates of
// the old keys go to the blocklist; the old signing key can not call the API any more.
func TestRotateKeys(t *testing.T) {
	e := newEnv(t, 200*time.Millisecond)
	ctx := context.Background()
	a := e.enroll(e.net.OwnerToken, "laptop")
	oldOp := parseCert(t, a.resp.GetCerts().GetOperationalCert())
	oldFP, _ := oldOp.Fingerprint()
	newSigner, _, _ := sign.GenerateEd25519()
	nk, _ := ecdh.X25519().GenerateKey(rand.Reader)
	rotation := func(device string, epoch uint64, signers ...sign.Signer) *signv1.Signed {
		s, err := sign.SignMessage(sign.PurposeRotate, &signv1.RotateDeviceKeys{Version: 1, DeviceId: device, KeyEpoch: epoch,
			NewNebulaPubkey: nk.PublicKey().Bytes(), NewSigningPubkey: newSigner.Public().Key, TimeMs: time.Now().UnixMilli()},
			signers...)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	if _, err := a.client.RotateKeys(ctx, connect.NewRequest(&apiv1.RotateKeysRequest{Rotation: rotation("dev_other", 1, a.signer, newSigner)})); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Errorf("rotation of another device: %v", err)
	}
	if _, err := a.client.RotateKeys(ctx, connect.NewRequest(&apiv1.RotateKeysRequest{Rotation: rotation(a.id, 1, a.signer)})); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Errorf("rotation without the new key: %v", err)
	}
	resp, err := a.client.RotateKeys(ctx, connect.NewRequest(&apiv1.RotateKeysRequest{Rotation: rotation(a.id, 1, a.signer, newSigner)}))
	if err != nil {
		t.Fatalf("rotation: %v", err)
	}
	op := parseCert(t, resp.Msg.GetCerts().GetOperationalCert())
	if !bytes.Equal(op.PublicKey(), nk.PublicKey().Bytes()) || op.Name() != oldOp.Name() ||
		op.Networks()[0] != oldOp.Networks()[0] {
		t.Errorf("new certificate: %s %v", op.Name(), op.Networks())
	}
	if _, err := a.client.Renew(ctx, connect.NewRequest(&apiv1.RenewRequest{Bootstrap: true})); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Errorf("old key after the rotation: %v", err)
	}
	nc := apiv1connect.NewAgentServiceClient(apiclient.New([][]byte{e.net.TLSPin}, newSigner, e.net.NodeID), e.url)
	w, err := nc.WatchConfig(ctx, connect.NewRequest(&apiv1.WatchConfigRequest{}))
	if err != nil {
		t.Fatalf("new key: %v", err)
	}
	newFP, _ := op.Fingerprint()
	blocked := strings.Join(func() []string {
		var out []string
		for _, b := range w.Msg.GetConfig().GetBlocklist() {
			out = append(out, hex.EncodeToString(b))
		}
		return out
	}(), ",")
	if !strings.Contains(blocked, oldFP) || strings.Contains(blocked, newFP) || len(w.Msg.GetConfig().GetBlocklist()) != 2 {
		t.Errorf("blocklist %s: want the old bootstrap and operational certificates", blocked)
	}
	if w.Msg.GetConfig().GetKeyRotationMs() != (365 * 24 * time.Hour).Milliseconds() {
		t.Errorf("key rotation %d", w.Msg.GetConfig().GetKeyRotationMs())
	}
	// A replay with the new key as the caller: the epoch is old.
	if _, err := nc.RotateKeys(ctx, connect.NewRequest(&apiv1.RotateKeysRequest{Rotation: rotation(a.id, 1, a.signer, newSigner)})); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Errorf("replay: %v", err)
	}
}

func op(m proto.Message) *raftv1.Operation {
	switch v := m.(type) {
	case *raftv1.RevokeToken:
		return &raftv1.Operation{Op: &raftv1.Operation_RevokeToken{RevokeToken: v}}
	case *raftv1.CreateUser:
		return &raftv1.Operation{Op: &raftv1.Operation_CreateUser{CreateUser: v}}
	case *raftv1.SetPresence:
		return &raftv1.Operation{Op: &raftv1.Operation_SetPresence{SetPresence: v}}
	case *raftv1.SetUserState:
		return &raftv1.Operation{Op: &raftv1.Operation_SetUserState{SetUserState: v}}
	case *raftv1.SetBackupRecipients:
		return &raftv1.Operation{Op: &raftv1.Operation_SetBackupRecipients{SetBackupRecipients: v}}
	case *raftv1.SetBackupPolicy:
		return &raftv1.Operation{Op: &raftv1.Operation_SetBackupPolicy{SetBackupPolicy: v}}
	case *raftv1.SetBackupTarget:
		return &raftv1.Operation{Op: &raftv1.Operation_SetBackupTarget{SetBackupTarget: v}}
	case *raftv1.PutIdp:
		return &raftv1.Operation{Op: &raftv1.Operation_PutIdp{PutIdp: v}}
	case *raftv1.RemoveIdp:
		return &raftv1.Operation{Op: &raftv1.Operation_RemoveIdp{RemoveIdp: v}}
	case *raftv1.SetUserIdp:
		return &raftv1.Operation{Op: &raftv1.Operation_SetUserIdp{SetUserIdp: v}}
	case *raftv1.SetIdentityRules:
		return &raftv1.Operation{Op: &raftv1.Operation_SetIdentityRules{SetIdentityRules: v}}
	case *raftv1.DecideRuleMembership:
		return &raftv1.Operation{Op: &raftv1.Operation_DecideRuleMembership{DecideRuleMembership: v}}
	case *raftv1.SetGroupIdp:
		return &raftv1.Operation{Op: &raftv1.Operation_SetGroupIdp{SetGroupIdp: v}}
	case *raftv1.SetEdgeAttachment:
		return &raftv1.Operation{Op: &raftv1.Operation_SetEdgeAttachment{SetEdgeAttachment: v}}
	case *raftv1.DecideScimHold:
		return &raftv1.Operation{Op: &raftv1.Operation_DecideScimHold{DecideScimHold: v}}
	case *raftv1.SetScimToken:
		return &raftv1.Operation{Op: &raftv1.Operation_SetScimToken{SetScimToken: v}}
	case *raftv1.SetRequestAccess:
		return &raftv1.Operation{Op: &raftv1.Operation_SetRequestAccess{SetRequestAccess: v}}
	case *raftv1.SetWebhook:
		return &raftv1.Operation{Op: &raftv1.Operation_SetWebhook{SetWebhook: v}}
	case *raftv1.DecideAccessRequest:
		return &raftv1.Operation{Op: &raftv1.Operation_DecideAccessRequest{DecideAccessRequest: v}}
	case *raftv1.CreateGroup:
		return &raftv1.Operation{Op: &raftv1.Operation_CreateGroup{CreateGroup: v}}
	case *raftv1.SetNodeGroups:
		return &raftv1.Operation{Op: &raftv1.Operation_SetNodeGroups{SetNodeGroups: v}}
	case *raftv1.SetNodeRouting:
		return &raftv1.Operation{Op: &raftv1.Operation_SetNodeRouting{SetNodeRouting: v}}
	case *raftv1.SetNodeRelay:
		return &raftv1.Operation{Op: &raftv1.Operation_SetNodeRelay{SetNodeRelay: v}}
	case *raftv1.PutRoute:
		return &raftv1.Operation{Op: &raftv1.Operation_PutRoute{PutRoute: v}}
	case *raftv1.PutExitNode:
		return &raftv1.Operation{Op: &raftv1.Operation_PutExitNode{PutExitNode: v}}
	case *raftv1.RenameDevice:
		return &raftv1.Operation{Op: &raftv1.Operation_RenameDevice{RenameDevice: v}}
	case *raftv1.SetReplicaStaleness:
		return &raftv1.Operation{Op: &raftv1.Operation_SetReplicaStaleness{SetReplicaStaleness: v}}
	case *raftv1.SetDeviceGroups:
		return &raftv1.Operation{Op: &raftv1.Operation_SetDeviceGroups{SetDeviceGroups: v}}
	case *raftv1.SetPolicy:
		return &raftv1.Operation{Op: &raftv1.Operation_SetPolicy{SetPolicy: v}}
	case *raftv1.PutProfile:
		return &raftv1.Operation{Op: &raftv1.Operation_PutProfile{PutProfile: v}}
	case *raftv1.CreateToken:
		return &raftv1.Operation{Op: &raftv1.Operation_CreateToken{CreateToken: v}}
	case *raftv1.ApproveDevice:
		return &raftv1.Operation{Op: &raftv1.Operation_ApproveDevice{ApproveDevice: v}}
	case *raftv1.SetDeviceState:
		return &raftv1.Operation{Op: &raftv1.Operation_SetDeviceState{SetDeviceState: v}}
	case *raftv1.PutDNSRecord:
		return &raftv1.Operation{Op: &raftv1.Operation_PutDnsRecord{PutDnsRecord: v}}
	case *raftv1.ConfirmOidcDevice:
		return &raftv1.Operation{Op: &raftv1.Operation_ConfirmOidcDevice{ConfirmOidcDevice: v}}
	case *raftv1.SetUserRoles:
		return &raftv1.Operation{Op: &raftv1.Operation_SetUserRoles{SetUserRoles: v}}
	case *raftv1.SetPathReports:
		return &raftv1.Operation{Op: &raftv1.Operation_SetPathReports{SetPathReports: v}}
	case *raftv1.SetBackupKeyHolder:
		return &raftv1.Operation{Op: &raftv1.Operation_SetBackupKeyHolder{SetBackupKeyHolder: v}}
	case *raftv1.AttestBackupKey:
		return &raftv1.Operation{Op: &raftv1.Operation_AttestBackupKey{AttestBackupKey: v}}
	case *raftv1.PutDocument:
		return &raftv1.Operation{Op: &raftv1.Operation_PutDocument{PutDocument: v}}
	case *raftv1.PutK8SCluster:
		return &raftv1.Operation{Op: &raftv1.Operation_PutK8SCluster{PutK8SCluster: v}}
	case *raftv1.PublishService:
		return &raftv1.Operation{Op: &raftv1.Operation_PublishService{PublishService: v}}
	case *raftv1.SetDeviceServices:
		return &raftv1.Operation{Op: &raftv1.Operation_SetDeviceServices{SetDeviceServices: v}}
	case *raftv1.PutService:
		return &raftv1.Operation{Op: &raftv1.Operation_PutService{PutService: v}}
	case *raftv1.RemoveService:
		return &raftv1.Operation{Op: &raftv1.Operation_RemoveService{RemoveService: v}}
	case *raftv1.PutServiceOffer:
		return &raftv1.Operation{Op: &raftv1.Operation_PutServiceOffer{PutServiceOffer: v}}
	case *raftv1.ApproveService:
		return &raftv1.Operation{Op: &raftv1.Operation_ApproveService{ApproveService: v}}
	case *raftv1.SetServiceReporting:
		return &raftv1.Operation{Op: &raftv1.Operation_SetServiceReporting{SetServiceReporting: v}}
	case *raftv1.SetGroupMembers:
		return &raftv1.Operation{Op: &raftv1.Operation_SetGroupMembers{SetGroupMembers: v}}
	case *raftv1.PutWorkloadClass:
		return &raftv1.Operation{Op: &raftv1.Operation_PutWorkloadClass{PutWorkloadClass: v}}
	case *raftv1.CreateWorkloadToken:
		return &raftv1.Operation{Op: &raftv1.Operation_CreateWorkloadToken{CreateWorkloadToken: v}}
	case *raftv1.SetWorkloadClassState:
		return &raftv1.Operation{Op: &raftv1.Operation_SetWorkloadClassState{SetWorkloadClassState: v}}
	}
	panic("operation")
}

func mustID(prefix string) string {
	id, err := ids.New(prefix, time.Now())
	if err != nil {
		panic(err)
	}
	return id
}

// TestRateLimits: the limits of plans/02 on enrollment and renewal. (Login: internal/admin TestCredentialsAndSessions.)
func TestRateLimits(t *testing.T) {
	ctx := context.Background()
	lim := func(edit func(*Limits)) *limiters {
		l := DefaultLimits()
		l.EnrollBurst, l.EnrollEvery, l.TokenBurst, l.TokenEvery = 100, time.Hour, 100, time.Hour
		l.EnrollFree, l.EnrollBase, l.EnrollMax = 100, time.Hour, time.Hour
		edit(&l)
		return newLimiters(l)
	}
	bad := func(e *env) error {
		req, _, _ := e.enrollRequest(e.net.OwnerToken, "laptop", func(b *apiv1.EnrollBody) { b.DeviceName = "Bad Name" })
		_, err := e.enrollClient().Enroll(ctx, connect.NewRequest(req))
		return err
	}
	t.Run("enrollment for each source", func(t *testing.T) {
		e := newEnv(t, time.Second)
		e.srv.limits = lim(func(l *Limits) { l.EnrollBurst = 2 })
		_ = bad(e)
		_ = bad(e)
		err := bad(e)
		var ce *connect.Error
		if connect.CodeOf(err) != connect.CodeResourceExhausted || !errors.As(err, &ce) || ce.Meta().Get("Retry-After") == "" {
			t.Errorf("third request: %v, want a rate limit with Retry-After", err)
		}
	})
	t.Run("delay after failed enrollments", func(t *testing.T) {
		e := newEnv(t, time.Second)
		e.srv.limits = lim(func(l *Limits) { l.EnrollFree = 2 })
		for i := 0; i < 3; i++ { // two free failures, and the third
			if err := bad(e); connect.CodeOf(err) != connect.CodeInvalidArgument {
				t.Fatalf("bad request %d: %v", i, err)
			}
		}
		req, _, _ := e.enrollRequest(e.net.OwnerToken, "laptop", nil)
		if _, err := e.enrollClient().Enroll(ctx, connect.NewRequest(req)); connect.CodeOf(err) != connect.CodeResourceExhausted {
			t.Errorf("valid request after three failures: %v, want a delay", err)
		}
	})
	t.Run("unknown token not in the raft log", func(t *testing.T) {
		e := newEnv(t, time.Second)
		before := e.node.AppliedIndex()
		req, _, _ := e.enrollRequest("mgj_unknown", "laptop", nil)
		if _, err := e.enrollClient().Enroll(ctx, connect.NewRequest(req)); connect.CodeOf(err) != connect.CodeFailedPrecondition {
			t.Errorf("unknown token: %v", err)
		}
		if after := e.node.AppliedIndex(); after != before {
			t.Errorf("raft index %d -> %d: the unknown token went into the log", before, after)
		}
	})
	t.Run("each token", func(t *testing.T) {
		e := newEnv(t, time.Second)
		e.srv.limits = lim(func(l *Limits) { l.TokenBurst = 1 })
		e.enroll(e.net.OwnerToken, "laptop")
		req, _, _ := e.enrollRequest(e.net.OwnerToken, "phone", nil)
		if _, err := e.enrollClient().Enroll(ctx, connect.NewRequest(req)); connect.CodeOf(err) != connect.CodeResourceExhausted {
			t.Errorf("second use of the token: %v, want the token rate limit", err)
		}
	})
	t.Run("renewal for each device", func(t *testing.T) {
		e := newEnv(t, time.Second)
		e.srv.limits = lim(func(l *Limits) { l.RenewBurst, l.RenewEvery = 2, time.Hour })
		a := e.enroll(e.net.OwnerToken, "laptop")
		for i := 0; i < 2; i++ {
			if _, err := a.client.Renew(ctx, connect.NewRequest(&apiv1.RenewRequest{Bootstrap: true})); err != nil {
				t.Fatalf("renewal %d: %v", i, err)
			}
		}
		if _, err := a.client.Renew(ctx, connect.NewRequest(&apiv1.RenewRequest{Bootstrap: true})); connect.CodeOf(err) != connect.CodeResourceExhausted {
			t.Errorf("third renewal: %v", err)
		}
	})
}

// TestMetricsAndHealth: the metrics of plans/12 and the health endpoints on the API port.
func TestMetricsAndHealth(t *testing.T) {
	e := newEnv(t, time.Second)
	ctx := context.Background()
	if err := e.reg.Register(e.node.Collector()); err != nil {
		t.Fatal(err)
	}
	// S-597: without authentication, the answer has no reason (here: the version of the binary); the log has it.
	resp, err := apiclient.New([][]byte{e.net.TLSPin}, nil, "").Get(e.url + "/readyz")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable || string(body) != "not ready: the log of the node has the reason\n" {
		t.Errorf("/readyz of a node that is not ready: %d %q", resp.StatusCode, body)
	}
	if err := e.srv.ReportVersion(ctx, nil); err != nil { // /readyz needs it
		t.Fatal(err)
	}
	a := e.enroll(e.net.OwnerToken, "laptop")
	if _, err := a.client.Renew(ctx, connect.NewRequest(&apiv1.RenewRequest{Bootstrap: true})); err != nil {
		t.Fatal(err)
	}
	req, _, _ := e.enrollRequest("mgj_unknown", "phone", nil)
	_, _ = e.enrollClient().Enroll(ctx, connect.NewRequest(req))
	h := apiclient.New([][]byte{e.net.TLSPin}, nil, "")
	for _, p := range []string{"/healthz", "/readyz", "/magrathea.api.v1.AgentService/NoSuchMethod"} {
		resp, err := h.Get(e.url + p)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if want := p != "/magrathea.api.v1.AgentService/NoSuchMethod"; (resp.StatusCode == http.StatusOK) != want {
			t.Errorf("%s: %d", p, resp.StatusCode)
		}
	}
	if _, err := e.srv.ReplicateIssueLogOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	text, err := telemetry.Text(e.reg)
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range []string{
		// The metrics of the alert rules (plans/12, step 0.6h2): B 24 h, operational lifetime 4/3 (B + M).
		`magrathea_fleet_min_validity_budget_ratio 1.`,
		`magrathea_ip_lease_free 0`,
		`magrathea_change_set_oldest_proposal_seconds 0`,
		`magrathea_enrollments_total{result="ok"} 1`,
		`magrathea_enrollments_total{result="failed_precondition"} 1`,
		`magrathea_certs_issued_total{kind="bootstrap",result="ok"} 2`,
		`magrathea_certs_issued_total{kind="operational",result="ok"} 1`,
		`magrathea_renewals_total{result="ok"} 1`,
		`magrathea_devices{state="active"} 1`,
		`magrathea_devices{state="pending"} 0`,
		`magrathea_api_requests_total{code="200",procedure="/magrathea.api.v1.EnrollService/Enroll"} 1`,
		`magrathea_api_requests_total{code="401",procedure="other"} 1`, // unknown procedure, no signature
		`magrathea_issue_log_unreplicated `,                            // 2 or 3: a renewal in the same second gives the same certificate
		`magrathea_revision 0`,
		`magrathea_ca_expiry_seconds`,
		`magrathea_raft_leader 1`,
		`magrathea_raft_quorum 1`,
		`magrathea_raft_voters 1`,
		`magrathea_fsm_stopped 0`,
	} {
		if !strings.Contains(text, w) {
			t.Errorf("metrics: no %s", w)
		}
	}
	if strings.Contains(text, "laptop") || strings.Contains(text, "alice") {
		t.Error("names in the metrics (plans/12: IDs only)")
	}
	if t.Failed() {
		t.Logf("metrics:\n%s", text)
	}
}

// TestIssueLogReplication: the local issue log goes to the replicated state (RecordIssuedCerts, plans/02).
func TestIssueLogReplication(t *testing.T) {
	e := newEnv(t, time.Second)
	ctx := context.Background()
	a := e.enroll(e.net.OwnerToken, "laptop") // a bootstrap and an operational certificate
	count := func(db *sql.DB, q string) int {
		var n int
		if err := db.QueryRow(q).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n, err := e.srv.ReplicateIssueLogOnce(ctx); err != nil || n != 2 {
		t.Fatalf("replicated %d: %v", n, err)
	}
	if n := count(e.state, `SELECT count(*) FROM issued_certs WHERE device_id IS NOT NULL`); n != 2 {
		t.Errorf("%d certificates in the replicated state", n)
	}
	if n := count(e.local, `SELECT count(*) FROM local_issued_certs WHERE replicated_ms IS NULL`); n != 0 {
		t.Errorf("%d unreplicated entries", n)
	}
	if n, err := e.srv.ReplicateIssueLogOnce(ctx); err != nil || n != 0 {
		t.Errorf("second pass: %d %v", n, err)
	}

	// An entry that the FSM rejects does not stop the others.
	bad, _ := proto.Marshal(&raftv1.IssuedCert{Fingerprint: bytes.Repeat([]byte{7}, 32), DeviceId: "dev_unknown",
		NodeId: e.net.NodeID, Kind: "operational", NotBeforeMs: 1, NotAfterMs: 2})
	if _, err := e.local.Exec(`INSERT INTO local_issued_certs VALUES (?, ?, 0, NULL)`, bytes.Repeat([]byte{7}, 32), bad); err != nil {
		t.Fatal(err)
	}
	time.Sleep(1100 * time.Millisecond) // a new certificate, not the one of the same second
	if _, err := a.client.Renew(ctx, connect.NewRequest(&apiv1.RenewRequest{Bootstrap: true})); err != nil {
		t.Fatal(err)
	}
	if n, err := e.srv.ReplicateIssueLogOnce(ctx); err != nil || n != 2 {
		t.Fatalf("replicated %d: %v", n, err)
	}
	if n := count(e.state, `SELECT count(*) FROM issued_certs WHERE device_id IS NOT NULL`); n != 3 {
		t.Errorf("%d certificates in the replicated state, want 3", n)
	}
	if !strings.Contains(e.logBuf.String(), "issue log entry rejected") {
		t.Error("no log of the rejected entry")
	}

	// After the local entries are gone, the blocklist of a revoked device comes from the replicated state.
	if _, err := e.local.Exec(`DELETE FROM local_issued_certs`); err != nil {
		t.Fatal(err)
	}
	if res := e.changeSet(a, op(&raftv1.SetDeviceState{DeviceId: a.id, State: "revoked"})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	bl, err := e.srv.blocklist(ctx)
	if err != nil || len(bl) != 3 {
		t.Errorf("blocklist: %d entries, %v", len(bl), err)
	}
	text, _ := telemetry.Text(e.reg)
	for _, w := range []string{`magrathea_issue_log_replicated_total{result="ok"} 3`,
		`magrathea_issue_log_replicated_total{result="rejected"} 1`} {
		if !strings.Contains(text, w) {
			t.Errorf("metrics: no %s", w)
		}
	}
}

// TestAuditLog: the local audit log, its replication (a rejected entry does not stop the others), and the list
// with pages (plans/11).
func TestAuditLog(t *testing.T) {
	e := newEnv(t, time.Second)
	ctx := context.Background()
	a := e.enroll(e.net.OwnerToken, "laptop")
	bad, _ := proto.Marshal(&raftv1.AuditEvent{Id: mustID(ids.AuditEvent), TimeMs: 1, NodeId: "nod_other", Action: "x"})
	if _, err := e.local.Exec(`INSERT INTO local_audit_events VALUES (?, 1, ?, NULL)`, mustID(ids.AuditEvent), bad); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		e.srv.audit(ctx, "usr_x", "test.event", fmt.Sprint(i), map[string]any{"i": i, "long": strings.Repeat("é", 3000)})
	}
	if n, err := e.srv.ReplicateAuditLogOnce(ctx); err != nil || n != 7 {
		t.Fatalf("replicated %d: %v", n, err)
	}
	if n, err := e.srv.ReplicateAuditLogOnce(ctx); err != nil || n != 0 {
		t.Errorf("second pass: %d %v", n, err)
	}
	if !strings.Contains(e.logBuf.String(), "audit log entry rejected") {
		t.Error("no log of the rejected entry")
	}

	var user string
	if err := e.state.QueryRow(`SELECT owner_user_id FROM devices WHERE id = ?`, a.id).Scan(&user); err != nil {
		t.Fatal(err)
	}
	sctx := context.WithValue(ctx, sessionKey{}, &signv1.Session{UserId: user, ExpiresMs: time.Now().Add(time.Hour).UnixMilli()})
	admin := &adminService{e.srv}
	var got []*apiv1.AuditEvent
	page := ""
	for i := 0; i < 10; i++ {
		resp, err := admin.ListAuditEvents(sctx, connect.NewRequest(&apiv1.ListAuditEventsRequest{PageSize: 2, PageToken: page}))
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, resp.Msg.GetEvents()...)
		if page = resp.Msg.GetNextPageToken(); page == "" {
			break
		}
	}
	var actions []string
	for _, ev := range got {
		actions = append(actions, ev.GetAction()+":"+ev.GetTarget())
	}
	slices.Sort(actions[1:]) // events of the same millisecond have no order
	want := "device.enrolled:" + a.id + " test.event:0 test.event:1 test.event:2 test.event:3 test.event:4"
	if strings.Join(actions, " ") != want {
		t.Errorf("events %v, want %s", actions, want)
	}
	if d := got[1].GetDetailsJson(); !strings.Contains(d, `"truncated":true`) {
		t.Errorf("details of a long event: %s", d)
	}
	resp, err := admin.ListAuditEvents(sctx, connect.NewRequest(&apiv1.ListAuditEventsRequest{SinceMs: got[3].GetTimeMs() + 1}))
	if err != nil || len(resp.Msg.GetEvents()) >= len(got) {
		t.Errorf("since: %d events, %v", len(resp.Msg.GetEvents()), err)
	}
	if _, err := admin.ListAuditEvents(ctx, connect.NewRequest(&apiv1.ListAuditEventsRequest{})); err == nil {
		t.Error("list without a session")
	}
	text, _ := telemetry.Text(e.reg)
	for _, w := range []string{`magrathea_audit_log_replicated_total{result="ok"} 6`,
		`magrathea_audit_log_replicated_total{result="rejected"} 1`, `magrathea_audit_log_unreplicated 0`,
		`magrathea_audit_events_total{result="ok"} 6`} {
		if !strings.Contains(text, w) {
			t.Errorf("metrics: no %s", w)
		}
	}
}

// TestInactiveDeviceOnlyAgentService: a pending or quarantined device (only the bootstrap certificate) can call
// only the agent service and the enrollment status (ADR-0027 item 4); not the auth, admin and change services.
func TestInactiveDeviceOnlyAgentService(t *testing.T) {
	e := newEnv(t, 300*time.Millisecond)
	ctx := context.Background()
	owner := e.enroll(e.net.OwnerToken, "laptop")
	var user string
	if err := e.state.QueryRow(`SELECT owner_user_id FROM devices WHERE id = ?`, owner.id).Scan(&user); err != nil {
		t.Fatal(err)
	}
	phone := e.enroll(e.makeUserToken(owner, user, "holding"), "phone")
	if phone.resp.GetState() == apiv1.DeviceState_DEVICE_STATE_ACTIVE {
		t.Fatal("the phone is active")
	}
	hc := apiclient.New([][]byte{e.net.TLSPin}, phone.signer, e.net.NodeID)
	auth := apiv1connect.NewAuthServiceClient(hc, e.url)
	admin := apiv1connect.NewAdminServiceClient(hc, e.url)
	change := apiv1connect.NewChangeServiceClient(hc, e.url)
	for name, call := range map[string]func() error{
		"GetCredentialKey": func() error {
			_, err := auth.GetCredentialKey(ctx, connect.NewRequest(&apiv1.GetCredentialKeyRequest{}))
			return err
		},
		"WhoAmI": func() error { _, err := auth.WhoAmI(ctx, connect.NewRequest(&apiv1.WhoAmIRequest{})); return err },
		"ListDevices": func() error {
			_, err := admin.ListDevices(ctx, connect.NewRequest(&apiv1.ListDevicesRequest{}))
			return err
		},
		"PreviewChangeSet": func() error {
			_, err := change.PreviewChangeSet(ctx, connect.NewRequest(&apiv1.PreviewChangeSetRequest{}))
			return err
		},
	} {
		if err := call(); connect.CodeOf(err) != connect.CodePermissionDenied {
			t.Errorf("%s from a pending device: %v, want PermissionDenied", name, err)
		}
	}
	if _, err := phone.client.GetManifests(ctx, connect.NewRequest(&apiv1.GetManifestsRequest{})); err != nil {
		t.Errorf("agent service of a pending device: %v", err)
	}
	if _, err := apiv1connect.NewEnrollServiceClient(hc, e.url).GetEnrollmentStatus(ctx,
		connect.NewRequest(&apiv1.GetEnrollmentStatusRequest{})); err != nil {
		t.Errorf("enrollment status of a pending device: %v", err)
	}
	// The active device of the owner can call the auth service.
	oc := apiclient.New([][]byte{e.net.TLSPin}, owner.signer, e.net.NodeID)
	if _, err := apiv1connect.NewAuthServiceClient(oc, e.url).WhoAmI(ctx, connect.NewRequest(&apiv1.WhoAmIRequest{})); err != nil {
		t.Errorf("WhoAmI of an active device: %v", err)
	}
}

// makeUserToken makes a token for a new device of user and returns its value.
func (e *env) makeUserToken(owner *agent, user, mode string) string {
	e.t.Helper()
	value, _ := NewToken(rand.Reader)
	h := sha256.Sum256([]byte(value))
	if res := e.changeSet(owner, op(&raftv1.CreateToken{Id: mustID(ids.Token), Hash: h[:], Kind: "user", UserId: user,
		ApprovalMode: mode, ExpiresMs: time.Now().Add(time.Hour).UnixMilli(), ProofPubkey: e.proofKey(value)})); res.Rejected() {
		e.t.Fatal(res.Reason)
	}
	return value
}

// TestLighthouseInterval: a device reports to the lighthouses each 10 s. A lighthouse forgets a host when it
// closes the tunnel (for example, the old certificate of a key rotation is on the blocklist, or the lighthouse
// restarted); with Nebula's default of 60 s, new tunnels to that host failed for up to 60 s (VM test e2e-basic).
func TestLighthouseInterval(t *testing.T) {
	e := newEnv(t, time.Second)
	a := e.enroll(e.net.OwnerToken, "laptop")
	w, err := a.client.WatchConfig(context.Background(), connect.NewRequest(&apiv1.WatchConfigRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		Lighthouse struct {
			Interval int `yaml:"interval"`
		} `yaml:"lighthouse"`
	}
	if err := yaml.Unmarshal(w.Msg.GetConfig().GetNebulaConfig(), &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.Lighthouse.Interval != lighthouseInterval || lighthouseInterval > 10 {
		t.Errorf("lighthouse.interval %d, want %d (at most 10)", cfg.Lighthouse.Interval, lighthouseInterval)
	}
}

// TestListDevicesPendingFirst: devices that wait for an approval come first (question 80, plan 19).
func TestListDevicesPendingFirst(t *testing.T) {
	e := newEnv(t, time.Second)
	ctx := context.Background()
	owner := e.enroll(e.net.OwnerToken, "zz-laptop")
	var user string
	if err := e.state.QueryRow(`SELECT owner_user_id FROM devices WHERE id = ?`, owner.id).Scan(&user); err != nil {
		t.Fatal(err)
	}
	e.enroll(e.makeUserToken(owner, user, "approval"), "phone")
	e.enroll(e.makeUserToken(owner, user, "auto"), "aa-desktop")
	sctx := context.WithValue(ctx, sessionKey{}, &signv1.Session{UserId: user, ExpiresMs: time.Now().Add(time.Hour).UnixMilli()})
	resp, err := (&adminService{e.srv}).ListDevices(sctx, connect.NewRequest(&apiv1.ListDevicesRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, d := range resp.Msg.GetDevices() {
		names = append(names, d.GetName())
	}
	if strings.Join(names, " ") != "phone aa-desktop zz-laptop" {
		t.Errorf("order %v, want the pending device first, then by name", names)
	}
}

// TestZoneView: the zone view of each host in its configuration (plans/21, question 43): the own names and the
// node, the names of the hosts that it can reach under the policy, and all admin records; an admin record hides an
// automatic name with the same name.
func TestZoneView(t *testing.T) {
	e := newEnv(t, time.Second)
	ctx := context.Background()
	laptop := e.enroll(e.net.OwnerToken, "laptop")
	var user string
	if err := e.state.QueryRow(`SELECT owner_user_id FROM devices WHERE id = ?`, laptop.id).Scan(&user); err != nil {
		t.Fatal(err)
	}
	phone := e.enroll(e.makeUserToken(laptop, user, "auto"), "phone")
	view := func(a *agent) string {
		t.Helper()
		snap, err := e.srv.config(ctx)
		if err != nil {
			t.Fatal(err)
		}
		v := snap.bundles[a.id].GetDns()
		var out []string
		for _, r := range v.GetRecords() {
			if r.GetType() == "A" {
				out = append(out, r.GetName()+"="+r.GetValue())
			}
		}
		return v.GetZone() + ": " + strings.Join(out, " ")
	}
	ip := func(a *agent) string {
		var ip4 string
		if err := e.state.QueryRow(`SELECT ip4 FROM devices WHERE id = ?`, a.id).Scan(&ip4); err != nil {
			t.Fatal(err)
		}
		return ip4
	}
	node := "n1.home.internal=10.87.0.1"
	if got, want := view(laptop), "home.internal: laptop.alice.home.internal="+ip(laptop)+" "+node; got != want {
		t.Errorf("laptop without a policy: %q, want %q", got, want)
	}
	// The phone admits the laptop: the laptop sees the phone; the phone does not see the laptop.
	if res := e.changeSet(laptop, op(&raftv1.SetPolicy{Text: "allow from device:laptop to device:phone icmp\n"})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	if got, want := view(laptop), "home.internal: laptop.alice.home.internal="+ip(laptop)+" "+node+
		" phone.alice.home.internal="+ip(phone); got != want {
		t.Errorf("laptop with the policy: %q, want %q", got, want)
	}
	if got, want := view(phone), "home.internal: "+node+" phone.alice.home.internal="+ip(phone); got != want {
		t.Errorf("phone: %q, want %q", got, want)
	}
	// Admin records: in all views; one hides the automatic name of the phone.
	if res := e.changeSet(laptop,
		op(&raftv1.PutDNSRecord{Id: mustID(ids.DNSRecord), Name: "gitlab", Type: "A", Value: "10.87.0.99", TtlS: 300}),
		op(&raftv1.PutDNSRecord{Id: mustID(ids.DNSRecord), Name: "phone.alice", Type: "A", Value: "10.87.0.98", TtlS: 300}),
	); res.Rejected() {
		t.Fatal(res.Reason)
	}
	if got, want := view(phone), "home.internal: gitlab.home.internal=10.87.0.99 "+node+" phone.alice.home.internal=10.87.0.98"; got != want {
		t.Errorf("phone with admin records: %q, want %q", got, want)
	}
	sctx := context.WithValue(ctx, sessionKey{}, &signv1.Session{UserId: user, ExpiresMs: time.Now().Add(time.Hour).UnixMilli()})
	resp, err := (&adminService{e.srv}).ListDNSRecords(sctx, connect.NewRequest(&apiv1.ListDNSRecordsRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	var hides []string
	for _, r := range resp.Msg.GetRecords() {
		hides = append(hides, r.GetName()+":"+r.GetHides())
	}
	if got := strings.Join(hides, " "); resp.Msg.GetZone() != "home.internal" || got != "gitlab: phone.alice:phone.alice.home.internal" {
		t.Errorf("ListDNSRecords: zone %q, %q", resp.Msg.GetZone(), got)
	}
	// Plan 59 §4: a wildcard only in the view of a host whose agent reports the capability dns-wildcard.
	if _, err := e.state.Exec(`INSERT INTO enabled_features VALUES ('dns/wildcard')`); err != nil {
		t.Fatal(err)
	}
	if res := e.changeSet(laptop,
		op(&raftv1.PutDNSRecord{Id: mustID(ids.DNSRecord), Name: "*.lab", Type: "A", Value: "10.87.0.97", TtlS: 300}),
	); res.Rejected() {
		t.Fatal(res.Reason)
	}
	if got := view(phone); strings.Contains(got, "*.lab") {
		t.Errorf("a wildcard for an agent without the capability: %q", got)
	}
	posture, _ := proto.Marshal(&apiv1.Posture{Features: []string{devfeature.DNSWildcard}})
	if _, err := phone.client.ReportStatus(ctx, connect.NewRequest(&apiv1.ReportStatusRequest{AppliedConfigVersion: 1,
		Posture: posture, AgentVersion: Version})); err != nil {
		t.Fatal(err)
	}
	if _, err := e.srv.replicate(ctx, e.srv.postureLog()); err != nil {
		t.Fatal(err)
	}
	if got := view(phone); !strings.Contains(got, "*.lab.home.internal=10.87.0.97") {
		t.Errorf("no wildcard for an agent with the capability: %q", got)
	}
	if got := view(laptop); strings.Contains(got, "*.lab") {
		t.Errorf("a wildcard for the laptop: %q", got)
	}
	// The frontends show the devices that do not get it: the laptop.
	resp, err = (&adminService{e.srv}).ListDNSRecords(sctx, connect.NewRequest(&apiv1.ListDNSRecordsRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range resp.Msg.GetRecords() {
		if (r.GetName() == "*.lab") != (r.GetWithoutWildcard() == 1) {
			t.Errorf("the devices without the wildcard of %s: %d", r.GetName(), r.GetWithoutWildcard())
		}
	}
}

// TestExplainReachability: the reachability with the rules and the policy lines (plans/22).
func TestExplainReachability(t *testing.T) {
	e := newEnv(t, time.Second)
	ctx := context.Background()
	laptop := e.enroll(e.net.OwnerToken, "laptop")
	var user string
	if err := e.state.QueryRow(`SELECT owner_user_id FROM devices WHERE id = ?`, laptop.id).Scan(&user); err != nil {
		t.Fatal(err)
	}
	e.enroll(e.makeUserToken(laptop, user, "auto"), "phone")
	if res := e.changeSet(laptop, op(&raftv1.SetPolicy{Text: "# phones\nallow from device:laptop to device:phone tcp/22\n"})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	sctx := context.WithValue(ctx, sessionKey{}, &signv1.Session{UserId: user, ExpiresMs: time.Now().Add(time.Hour).UnixMilli()})
	explain := func(from, to, proto string, port uint32) (*apiv1.ExplainReachabilityResponse, error) {
		resp, err := (&adminService{e.srv}).ExplainReachability(sctx, connect.NewRequest(&apiv1.ExplainReachabilityRequest{
			From: from, To: to, Proto: proto, Port: port}))
		if err != nil {
			return nil, err
		}
		return resp.Msg, nil
	}
	r, err := explain("laptop", "phone", "TCP", 22)
	if err != nil || !r.GetAllowed() || len(r.GetPolicyLines()) != 1 || r.GetPolicyLines()[0].GetLine() != 2 ||
		r.GetPolicyLines()[0].GetText() != "allow from device:laptop to device:phone tcp/22" ||
		strings.Join(r.GetInboundRules(), ",") != "host:laptop.alice.home.internal tcp/22" {
		t.Errorf("laptop -> phone tcp/22: %+v %v", r, err)
	}
	if r, err := explain("phone", "laptop", "tcp", 22); err != nil || r.GetAllowed() || !strings.Contains(r.GetReason(), "default deny") {
		t.Errorf("phone -> laptop: %+v %v", r, err)
	}
	if r, err := explain("laptop", "n1", "tcp", 4242); err != nil || !r.GetAllowed() || len(r.GetPolicyLines()) != 0 {
		t.Errorf("laptop -> n1 (invariant): %+v %v", r, err)
	}
	if _, err := explain("laptop", "nas", "tcp", 22); connect.CodeOf(err) != connect.CodeNotFound {
		t.Errorf("unknown host: %v", err)
	}
	if _, err := explain("laptop", "phone", "sctp", 22); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Errorf("bad proto: %v", err)
	}
}

// TestStaleNodeRefusesRenewal (plans/08 G3): a node whose state was not confirmed for longer than
// max_replica_staleness refuses device certificates (Unavailable: the agent tries another node). Default: the
// outage budget of the profile (24 h without a profile); -1: off.
func TestStaleNodeRefusesRenewal(t *testing.T) {
	e := newEnv(t, 300*time.Millisecond)
	owner := e.enroll(e.net.OwnerToken, "laptop")
	ctx := context.Background()
	var fresh atomic.Int64
	fresh.Store(time.Now().UnixMilli())
	e.srv.cfg.Fresh = func() time.Time { return time.UnixMilli(fresh.Load()) }
	renew := func() error {
		_, err := owner.client.Renew(ctx, connect.NewRequest(&apiv1.RenewRequest{Operational: true}))
		return err
	}
	if err := renew(); err != nil {
		t.Fatalf("fresh: %v", err)
	}
	fresh.Store(time.Now().Add(-25 * time.Hour).UnixMilli())
	if err := renew(); connect.CodeOf(err) != connect.CodeUnavailable || !strings.Contains(err.Error(), "stale") {
		t.Fatalf("stale (25 h, budget 24 h): %v", err)
	}
	// The setting: off.
	if res := e.changeSet(owner, op(&raftv1.SetReplicaStaleness{MaxStalenessMs: -1})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	if err := renew(); err != nil {
		t.Fatalf("staleness off: %v", err)
	}
	// A fixed time of 48 h.
	if res := e.changeSet(owner, op(&raftv1.SetReplicaStaleness{MaxStalenessMs: 48 * 3600_000})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	if err := renew(); err != nil {
		t.Fatalf("staleness 48 h: %v", err)
	}
	if res := e.changeSet(owner, op(&raftv1.SetReplicaStaleness{MaxStalenessMs: 60_000})); !res.Rejected() {
		t.Error("a staleness of one minute accepted")
	}
}

// noQuorum is a Raft that accepts no write (the cluster has no quorum).
type noQuorum struct{ Raft }

func (noQuorum) Apply(context.Context, []byte) (fsm.Result, error) {
	return fsm.Result{}, errors.New("raft: no quorum")
}

// TestEnrollWithoutQuorum (plans/07, plans/08 G3, question 100): without quorum, a profile token enrolls from the
// IP pool lease into the local queue; the node knows the device (renewal, configuration); a user token needs
// quorum; the replay puts the device into the state.
func TestEnrollWithoutQuorum(t *testing.T) {
	e := newEnv(t, 300*time.Millisecond)
	owner := e.enroll(e.net.OwnerToken, "laptop")
	ctx := context.Background()
	prf := mustID(ids.Profile)
	tokenValue, _ := NewToken(rand.Reader)
	h := sha256.Sum256([]byte(tokenValue))
	if res := e.changeSet(owner,
		op(&raftv1.PutProfile{Id: prf, Name: "fleet", OutageBudgetMs: 24 * 3600_000, BootstrapLifetimeMs: 90 * 24 * 3600_000,
			ApprovalMode: "auto"}),
		op(&raftv1.CreateToken{Id: mustID(ids.Token), Hash: h[:], Kind: "profile", ProfileId: prf, ApprovalMode: "auto",
			ExpiresMs: time.Now().Add(time.Hour).UnixMilli(), ProofPubkey: e.proofKey(tokenValue)})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	if err := e.srv.KeepLease(ctx, 4); err != nil {
		t.Fatal(err)
	}
	real := e.srv.cfg.Raft
	e.srv.cfg.Raft = noQuorum{real}

	// A user token needs quorum.
	req, _, _ := e.enrollRequest(e.net.OwnerToken, "phone", nil)
	if _, err := e.enrollClient().Enroll(ctx, connect.NewRequest(req)); connect.CodeOf(err) != connect.CodeUnavailable {
		t.Fatalf("user token without quorum: %v", err)
	}
	// A profile token: enrolled with an address of the lease (from the top of the /16), active.
	web := e.enroll(tokenValue, "web1")
	if web.resp.GetState() != apiv1.DeviceState_DEVICE_STATE_ACTIVE || web.resp.GetConfig() == nil {
		t.Fatalf("queued enrollment: %v, config %v", web.resp.GetState(), web.resp.GetConfig() != nil)
	}
	opCert := parseCert(t, web.resp.GetCerts().GetOperationalCert())
	if ip := opCert.Networks()[0].Addr().String(); ip != "10.87.255.254" {
		t.Errorf("address %s, want the top of the lease", ip)
	}
	boot := parseCert(t, web.resp.GetCerts().GetBootstrapCert())
	if life := boot.NotAfter().Sub(boot.NotBefore()); life > 40*time.Hour {
		t.Errorf("bootstrap lifetime of a queued device: %v", life)
	}
	// The node knows the device: a renewal.
	if _, err := web.client.Renew(ctx, connect.NewRequest(&apiv1.RenewRequest{Operational: true})); err != nil {
		t.Fatalf("renewal of a queued device: %v", err)
	}
	var n int
	_ = e.state.QueryRow(`SELECT count(*) FROM devices WHERE id = ?`, web.id).Scan(&n)
	if n != 0 {
		t.Fatal("the queued device is in the state before the replay")
	}

	// Quorum again: the replay.
	e.srv.cfg.Raft = real
	if done, err := e.srv.replayQueue(ctx); err != nil || !done {
		t.Fatalf("replay: %v %v", done, err)
	}
	var state, ip4 string
	if err := e.state.QueryRow(`SELECT state, ip4 FROM devices WHERE id = ?`, web.id).Scan(&state, &ip4); err != nil ||
		state != "active" || ip4 != "10.87.255.254" {
		t.Fatalf("after the replay: %s %s %v", state, ip4, err)
	}
	if view, err := e.srv.view(ctx); err != nil || view != e.state {
		t.Errorf("the overlay stays after the replay: %v", err)
	}

	// A conflict: the name is taken in the cluster before the replay. The replay records the error.
	e.srv.cfg.Raft = noQuorum{real}
	queued := e.enroll(tokenValue, "web2")
	e.srv.cfg.Raft = real
	e.enroll(tokenValue, "web2") // with quorum, in the cluster (as on the other side of a partition)
	if done, err := e.srv.replayQueue(ctx); err != nil || !done {
		t.Fatalf("replay: %v %v", done, err)
	}
	var reason sql.NullString
	if err := e.local.QueryRow(`SELECT error FROM local_queue ORDER BY seq DESC LIMIT 1`).Scan(&reason); err != nil ||
		!strings.Contains(reason.String, "in use") {
		t.Errorf("the rejected replay: %q %v", reason.String, err)
	}
	_ = e.state.QueryRow(`SELECT count(*) FROM devices WHERE id = ?`, queued.id).Scan(&n)
	if n != 0 {
		t.Error("the rejected device is in the state")
	}
}

// TestStagedRolloutDelivery (plans/08 G7): during the canary phase, a held host gets its configuration from before
// the rollout, but a new blocklist at once; a canary report and the end give it the new configuration.
func TestStagedRolloutDelivery(t *testing.T) {
	old := rolloutWait
	rolloutWait = 0
	t.Cleanup(func() { rolloutWait = old })
	e := newEnv(t, 300*time.Millisecond)
	owner := e.enroll(e.net.OwnerToken, "laptop")
	ctx := context.Background()
	prf := mustID(ids.Profile)
	tokenValue, _ := NewToken(rand.Reader)
	h := sha256.Sum256([]byte(tokenValue))
	if res := e.changeSet(owner, op(&raftv1.PutProfile{Id: prf, Name: "srv", OutageBudgetMs: 24 * 3600_000,
		BootstrapLifetimeMs: 90 * 24 * 3600_000, ApprovalMode: "auto"}),
		op(&raftv1.CreateToken{Id: mustID(ids.Token), Hash: h[:], Kind: "profile", ProfileId: prf, ApprovalMode: "auto",
			ExpiresMs: time.Now().Add(time.Hour).UnixMilli(), ProofPubkey: e.proofKey(tokenValue)})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	db := e.enroll(tokenValue, "db")
	victim := e.enroll(tokenValue, "victim")
	before, err := e.srv.config(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if res := e.changeSet(owner, op(&raftv1.SetPolicy{Text: "allow from any to any tcp/22\n"})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	var index uint64
	_ = e.state.QueryRow(`SELECT applied_index FROM fsm_state`).Scan(&index)
	if _, err := e.state.Exec(`INSERT INTO rollouts VALUES (?, ?, 9, ?, ?, ?, 'canary', '')`, e.net.NetworkID, index,
		time.Now().UnixMilli(), owner.id, db.id); err != nil {
		t.Fatal(err)
	}
	snap, err := e.srv.config(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got := e.srv.bundleFor(snap, db.id); !bytes.Equal(got.GetConfigHash(), before.bundles[db.id].GetConfigHash()) {
		t.Fatal("the held host got the new configuration in the canary phase")
	}
	if got := e.srv.bundleFor(snap, owner.id); !bytes.Equal(got.GetConfigHash(), snap.bundles[owner.id].GetConfigHash()) {
		t.Fatal("the canary did not get the new configuration")
	}
	// A revocation is not held.
	if res := e.changeSet(owner, op(&raftv1.SetDeviceState{DeviceId: victim.id, State: "revoked"})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	snap, _ = e.srv.config(ctx)
	if got := e.srv.bundleFor(snap, db.id); !bytes.Equal(got.GetConfigHash(), snap.bundles[db.id].GetConfigHash()) {
		t.Fatal("the held host did not get the new blocklist")
	}
	// The canary reports, the leader ends the canary phase.
	e.srv.canaryReport(ctx, owner.id, index, false, "")
	if err := e.srv.AdvanceRollout(ctx); err != nil {
		t.Fatal(err)
	}
	var state string
	_ = e.state.QueryRow(`SELECT state FROM rollouts`).Scan(&state)
	if state != "done" {
		t.Fatalf("rollout %s after the canary report", state)
	}
}

// TestRoutes (plans/24): the networks of a route in the certificate of its gateway, the gateway routes in its
// bundle, the unsafe routes in the configuration of a device that the policy lets use the route, and ListRoutes.
func TestRoutes(t *testing.T) {
	e := newEnv(t, time.Second)
	ctx := context.Background()
	if err := e.srv.ReportVersion(ctx, nil); err != nil {
		t.Fatal(err)
	}
	laptop := e.enroll(e.net.OwnerToken, "laptop")
	var user string
	if err := e.state.QueryRow(`SELECT owner_user_id FROM devices WHERE id = ?`, laptop.id).Scan(&user); err != nil {
		t.Fatal(err)
	}
	gw := e.enroll(e.makeUserToken(laptop, user, "auto"), "gw")
	route := &raftv1.PutRoute{Id: mustID(ids.Route), Name: "office", Cidrs: []string{"192.168.10.0/24"},
		Gateways: []*raftv1.RouteGateway{{DeviceId: gw.id, Weight: 2}}}
	if res := e.changeSet(laptop, &raftv1.Operation{Op: &raftv1.Operation_PutRoute{PutRoute: route}},
		op(&raftv1.SetPolicy{Text: "allow from device:laptop to route:office tcp/443\n"})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	// Plan 47 §6.2: a new network requires the carrier grant; before the acceptance of gw, no offer and no role.
	if snap, err := e.srv.config(ctx); err != nil {
		t.Fatal(err)
	} else if len(snap.bundles[gw.id].GetGatewayRoutes()) != 0 || !snap.bundles[gw.id].GetCarrierRequired() ||
		strings.Contains(string(snap.bundles[laptop.id].GetNebulaConfig()), "192.168.10.0/24") {
		t.Fatalf("before the acceptance: %v", snap.bundles[gw.id].GetGatewayRoutes())
	}
	if r, err := gw.client.Renew(ctx, connect.NewRequest(&apiv1.RenewRequest{Operational: true})); err != nil {
		t.Fatal(err)
	} else if c := parseCert(t, r.Msg.GetCerts().GetOperationalCert()); len(c.UnsafeNetworks()) != 0 {
		t.Fatalf("unsafe networks before the acceptance: %v", c.UnsafeNetworks())
	}
	e.acceptCarrier(gw)
	r, err := gw.client.Renew(ctx, connect.NewRequest(&apiv1.RenewRequest{Operational: true}))
	if err != nil {
		t.Fatal(err)
	}
	c := parseCert(t, r.Msg.GetCerts().GetOperationalCert())
	if got := fmt.Sprint(c.UnsafeNetworks()); got != "[192.168.10.0/24]" {
		t.Errorf("unsafe networks of the gateway: %s", got)
	}
	snap, err := e.srv.config(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if g := snap.bundles[gw.id].GetGatewayRoutes(); len(g) != 1 || g[0].GetName() != "office" || g[0].GetRouted() {
		t.Errorf("gateway routes: %v", g)
	}
	if g := snap.bundles[laptop.id].GetGatewayRoutes(); len(g) != 0 {
		t.Errorf("laptop has gateway routes: %v", g)
	}
	var ip4 string
	if err := e.state.QueryRow(`SELECT ip4 FROM devices WHERE id = ?`, gw.id).Scan(&ip4); err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]string{laptop.id: "route: 192.168.10.0/24", gw.id: "local_cidr: 192.168.10.0/24"} {
		yml := string(snap.bundles[id].GetNebulaConfig())
		if !strings.Contains(yml, want) {
			t.Errorf("%s: no %q in\n%s", id, want, yml)
		}
	}
	if yml := string(snap.bundles[laptop.id].GetNebulaConfig()); !strings.Contains(yml, "gateway: "+ip4) {
		t.Errorf("laptop: no gateway %s in\n%s", ip4, yml)
	}
	sctx := context.WithValue(ctx, sessionKey{}, &signv1.Session{UserId: user, ExpiresMs: time.Now().Add(time.Hour).UnixMilli()})
	resp, err := (&adminService{e.srv}).ListRoutes(sctx, connect.NewRequest(&apiv1.ListRoutesRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	if rs := resp.Msg.GetRoutes(); len(rs) != 1 || len(rs[0].GetGateways()) != 1 || rs[0].GetGateways()[0].GetDeviceName() != "gw" ||
		rs[0].GetGateways()[0].GetOwner() != "alice" || rs[0].GetGateways()[0].GetWeight() != 2 {
		t.Errorf("ListRoutes: %v", rs)
	}
}

// TestExitOffer (plans/24): the exit node gets 0.0.0.0/0 and ::/0 in its certificate and exit_node in its bundle;
// a device of the offered group gets the offer with the exit nodes that the policy lets it use.
func TestExitOffer(t *testing.T) {
	e := newEnv(t, time.Second)
	ctx := context.Background()
	if err := e.srv.ReportVersion(ctx, nil); err != nil {
		t.Fatal(err)
	}
	laptop := e.enroll(e.net.OwnerToken, "laptop")
	var user string
	if err := e.state.QueryRow(`SELECT owner_user_id FROM devices WHERE id = ?`, laptop.id).Scan(&user); err != nil {
		t.Fatal(err)
	}
	exit := e.enroll(e.makeUserToken(laptop, user, "auto"), "exit")
	gid, xid := mustID(ids.Group), mustID(ids.ExitNode)
	wrap := func(o *raftv1.Operation) *raftv1.Operation { return o }
	if res := e.changeSet(laptop, op(&raftv1.CreateGroup{Id: gid, Name: "remote"}),
		wrap(&raftv1.Operation{Op: &raftv1.Operation_SetGroupMembers{SetGroupMembers: &raftv1.SetGroupMembers{GroupId: gid,
			DeviceIds: []string{laptop.id}}}}),
		wrap(&raftv1.Operation{Op: &raftv1.Operation_PutExitNode{PutExitNode: &raftv1.PutExitNode{Id: xid, Name: "eu-1",
			DeviceId: exit.id}}}),
		wrap(&raftv1.Operation{Op: &raftv1.Operation_SetExitOffer{SetExitOffer: &raftv1.SetExitOffer{TargetKind: "group",
			TargetId: gid, Mode: "required", KillSwitch: "default", ExitNodeIds: []string{xid}}}}),
	); res.Rejected() {
		t.Fatal(res.Reason)
	}
	e.acceptCarrier(exit) // plan 47 §6.2
	snap, err := e.srv.config(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// Without a policy rule: no usable exit node.
	if o := snap.bundles[laptop.id].GetExitOffer(); o.GetMode() != "off" || o.GetReason() == "" {
		t.Errorf("offer without the policy: %v", o)
	}
	if res := e.changeSet(laptop, op(&raftv1.SetPolicy{Text: "allow from group:remote to exit:eu-1 any\n"})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	if snap, err = e.srv.config(ctx); err != nil {
		t.Fatal(err)
	}
	o := snap.bundles[laptop.id].GetExitOffer()
	if o.GetMode() != "required" || !o.GetKillSwitch() || len(o.GetExitNodes()) != 1 || o.GetExitNodes()[0].GetName() != "eu-1" ||
		o.GetExitNodes()[0].GetIp4() == "" || o.GetExitNodes()[0].GetIp6() == "" {
		t.Errorf("offer: %v", o)
	}
	// The groups of the operational certificate (plans/01): the agent renews at once for a new group.
	if g := snap.bundles[laptop.id].GetCertGroups(); !slices.Contains(g, "remote") || !slices.IsSorted(g) {
		t.Errorf("cert groups of the laptop: %v", g)
	}
	if !snap.bundles[exit.id].GetExitNode() || snap.bundles[laptop.id].GetExitNode() {
		t.Error("exit_node flag")
	}
	if o := snap.bundles[exit.id].GetExitOffer(); o != nil {
		t.Errorf("the exit node has an offer: %v", o)
	}
	// Without the gate of question 496 (a network with a node of an older release): 0.0.0.0/0 and ::/0.
	if _, err := e.state.Exec(`DELETE FROM enabled_features WHERE feature = ?`, statemodel.FeatureExitPublicRanges); err != nil {
		t.Fatal(err)
	}
	r, err := exit.client.Renew(ctx, connect.NewRequest(&apiv1.RenewRequest{Operational: true}))
	if err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprint(parseCert(t, r.Msg.GetCerts().GetOperationalCert()).UnsafeNetworks()); got != "[0.0.0.0/0 ::/0]" {
		t.Errorf("unsafe networks of the exit node: %s", got)
	}
	// Question 496 (ADR-0090): with the gate, the certificate of an exit node has only the public ranges. Else root on
	// an exit node could send as a WireGuard peer (a cidr rule matches only the source address).
	if _, err := e.state.Exec(`INSERT INTO enabled_features VALUES (?)`, statemodel.FeatureExitPublicRanges); err != nil {
		t.Fatal(err)
	}
	if r, err = exit.client.Renew(ctx, connect.NewRequest(&apiv1.RenewRequest{Operational: true})); err != nil {
		t.Fatal(err)
	}
	if got, want := fmt.Sprint(parseCert(t, r.Msg.GetCerts().GetOperationalCert()).UnsafeNetworks()),
		fmt.Sprint(policy.PublicRanges()); got != want {
		t.Errorf("unsafe networks of the exit node with the gate: %s, want %s", got, want)
	}
	sctx := context.WithValue(ctx, sessionKey{}, &signv1.Session{UserId: user, ExpiresMs: time.Now().Add(time.Hour).UnixMilli()})
	resp, err := (&adminService{e.srv}).ListExitNodes(sctx, connect.NewRequest(&apiv1.ListExitNodesRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Msg.GetExitNodes()) != 1 || len(resp.Msg.GetOffers()) != 1 || resp.Msg.GetOffers()[0].GetTargetName() != "remote" ||
		resp.Msg.GetOffers()[0].GetExitNodes()[0] != "eu-1" {
		t.Errorf("ListExitNodes: %v", resp.Msg)
	}
}

// TestSettings (plans/24): the bundle has the settings that differ from the catalogue; ListSettings shows the
// sources; of two exit offers, the higher priority wins (question 107).
func TestSettings(t *testing.T) {
	e := newEnv(t, time.Second)
	ctx := context.Background()
	if err := e.srv.ReportVersion(ctx, nil); err != nil {
		t.Fatal(err)
	}
	laptop := e.enroll(e.net.OwnerToken, "laptop")
	var user string
	if err := e.state.QueryRow(`SELECT owner_user_id FROM devices WHERE id = ?`, laptop.id).Scan(&user); err != nil {
		t.Fatal(err)
	}
	snap, err := e.srv.config(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if s := snap.bundles[laptop.id].GetSettings(); len(s) != 0 {
		t.Errorf("settings without entries: %v", s)
	}
	exit := e.enroll(e.makeUserToken(laptop, user, "auto"), "exit")
	ga, gb, xa, xb := mustID(ids.Group), mustID(ids.Group), mustID(ids.ExitNode), mustID(ids.ExitNode)
	o := func(m *raftv1.Operation) *raftv1.Operation { return m }
	if res := e.changeSet(laptop, op(&raftv1.CreateGroup{Id: ga, Name: "a"}), op(&raftv1.CreateGroup{Id: gb, Name: "b"}),
		op(&raftv1.SetDeviceGroups{DeviceId: laptop.id, GroupIds: []string{ga, gb}}),
		o(&raftv1.Operation{Op: &raftv1.Operation_PutExitNode{PutExitNode: &raftv1.PutExitNode{Id: xa, Name: "eu", DeviceId: exit.id}}}),
		o(&raftv1.Operation{Op: &raftv1.Operation_PutExitNode{PutExitNode: &raftv1.PutExitNode{Id: xb, Name: "us", DeviceId: exit.id}}}),
		o(&raftv1.Operation{Op: &raftv1.Operation_SetExitOffer{SetExitOffer: &raftv1.SetExitOffer{TargetKind: "group", TargetId: ga,
			Mode: "required", KillSwitch: "default", ExitNodeIds: []string{xa}}}}),
		o(&raftv1.Operation{Op: &raftv1.Operation_SetExitOffer{SetExitOffer: &raftv1.SetExitOffer{TargetKind: "group", TargetId: gb,
			Mode: "optional", KillSwitch: "default", ExitNodeIds: []string{xb}, Priority: 1}}}),
		o(&raftv1.Operation{Op: &raftv1.Operation_SetSetting{SetSetting: &raftv1.SetSetting{Layer: "group", TargetId: ga,
			Key: "tun.mtu", Value: "1400", Rule: "locked"}}}),
		op(&raftv1.SetPolicy{Text: "allow from group:a to exit:eu any\nallow from group:b to exit:us any\n"}),
	); res.Rejected() {
		t.Fatal(res.Reason)
	}
	e.acceptCarrier(exit) // plan 47 §6.2
	if snap, err = e.srv.config(ctx); err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, s := range snap.bundles[laptop.id].GetSettings() {
		got[s.GetKey()] = s.GetValue() + " " + s.GetRule() + " " + s.GetSource()
	}
	if got["tun.mtu"] != "1400 locked group:a" || got["exit.mode"] != `"optional" locked group:b` || got["log.level"] != "" {
		t.Errorf("settings of the bundle: %v", got)
	}
	if off := snap.bundles[laptop.id].GetExitOffer(); off.GetMode() != "optional" || len(off.GetExitNodes()) != 1 ||
		off.GetExitNodes()[0].GetName() != "us" {
		t.Errorf("offer (group b has the higher priority): %v", off)
	}
	sctx := context.WithValue(ctx, sessionKey{}, &signv1.Session{UserId: user, ExpiresMs: time.Now().Add(time.Hour).UnixMilli()})
	resp, err := (&adminService{e.srv}).ListSettings(sctx, connect.NewRequest(&apiv1.ListSettingsRequest{Device: "laptop"}))
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Msg.GetEntries()) != 1 || resp.Msg.GetEntries()[0].GetTargetName() != "a" || len(resp.Msg.GetEffective()) < 10 {
		t.Errorf("ListSettings: %v", resp.Msg)
	}
}

// TestPostureReport (question 109): the report of the agent goes into the local log, the replicator sends it, and
// the device list shows the custom settings; release 0.19 (plan 33): the version of the status report goes with the
// posture, into the device list and the versions of ListFeatures.
func TestPostureReport(t *testing.T) {
	e := newEnv(t, time.Second)
	ctx := context.Background()
	if err := e.srv.ReportVersion(ctx, nil); err != nil {
		t.Fatal(err)
	}
	laptop := e.enroll(e.net.OwnerToken, "laptop")
	var user string
	if err := e.state.QueryRow(`SELECT owner_user_id FROM devices WHERE id = ?`, laptop.id).Scan(&user); err != nil {
		t.Fatal(err)
	}
	posture, _ := proto.Marshal(&apiv1.Posture{Overrides: []*apiv1.Setting{{Key: "tun.mtu", Value: "1400", Source: "user"}},
		AndroidVpn: &apiv1.AndroidVpn{AlwaysOn: true},
		// Release 0.41 (plan 54): only the known mode and codes reach the view (the device can report anything).
		HostFirewall: &apiv1.HostFirewall{Mode: "protect", Warnings: []string{"forwarding-off", "<script>", "other-drop-forward"}},
		// Release 0.52 (questions 534, 535): only valid routes and known paths, without a local network.
		RouteOverlaps: []*apiv1.RouteOverlap{{Route: "192.168.0.0/16", Path: "underlay", Network: "192.168.1.0/24"},
			{Route: "<b>", Path: "tunnel"}}})
	if _, err := laptop.client.ReportStatus(ctx, connect.NewRequest(&apiv1.ReportStatusRequest{AppliedConfigVersion: 1,
		Posture: posture, AgentVersion: "0.18.0"})); err != nil {
		t.Fatal(err)
	}
	if n, err := e.srv.replicate(ctx, e.srv.postureLog()); err != nil || n != 1 {
		t.Fatalf("replicated %d: %v", n, err)
	}
	sctx := context.WithValue(ctx, sessionKey{}, &signv1.Session{UserId: user, ExpiresMs: time.Now().Add(time.Hour).UnixMilli()})
	resp, err := (&adminService{e.srv}).ListDevices(sctx, connect.NewRequest(&apiv1.ListDevicesRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	if d := resp.Msg.GetDevices()[0]; !d.GetCustomSettings() || d.GetPostureReportedMs() == 0 || d.GetAgentVersion() != "0.18.0" ||
		!d.GetAndroidVpn().GetAlwaysOn() || d.GetAndroidVpn().GetLockdown() { // release 0.35: the kill switch of Android
		t.Errorf("device: %v", d)
	}
	if hf := resp.Msg.GetDevices()[0].GetHostFirewall(); hf.GetMode() != "protect" ||
		!slices.Equal(hf.GetWarnings(), []string{"forwarding-off", "other-drop-forward"}) {
		t.Errorf("the host firewall: %v", hf)
	}
	if o := resp.Msg.GetDevices()[0].GetRouteOverlaps(); len(o) != 1 || o[0].GetRoute() != "192.168.0.0/16" ||
		o[0].GetPath() != "underlay" || o[0].GetNetwork() != "" {
		t.Errorf("the route overlaps: %v", o)
	}
	f, err := (&adminService{e.srv}).ListFeatures(sctx, connect.NewRequest(&apiv1.ListFeaturesRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	if a := f.Msg.GetAgentVersions(); len(a) != 1 || a[0].GetVersion() != "0.18.0" || a[0].GetCount() != 1 {
		t.Errorf("agent versions: %v", a)
	}
	if n := f.Msg.GetNodeVersions(); len(n) != 1 || n[0].GetVersion() != Version {
		t.Errorf("node versions: %v", n)
	}
}

// TestPostureTexts (S-383): the version of the agent and the key protection are texts of the device; only a version in
// the form of a version and a known key protection reach the admin (no escape sequences in a terminal, no free text in
// MCP); else "invalid" and "unknown", also for the posture of an older agent without the version of the status report.
func TestPostureTexts(t *testing.T) {
	e := newEnv(t, time.Second)
	ctx := context.Background()
	if err := e.srv.ReportVersion(ctx, nil); err != nil {
		t.Fatal(err)
	}
	laptop := e.enroll(e.net.OwnerToken, "laptop")
	var user string
	if err := e.state.QueryRow(`SELECT owner_user_id FROM devices WHERE id = ?`, laptop.id).Scan(&user); err != nil {
		t.Fatal(err)
	}
	posture, _ := proto.Marshal(&apiv1.Posture{AgentVersion: "0.49.0\x1b[2Jlaptop  active  keys: tpm",
		KeyProtection: "tpm\x1b[1A"})
	if _, err := laptop.client.ReportStatus(ctx, connect.NewRequest(&apiv1.ReportStatusRequest{AppliedConfigVersion: 1,
		Posture: posture})); err != nil {
		t.Fatal(err)
	}
	if _, err := e.srv.replicate(ctx, e.srv.postureLog()); err != nil {
		t.Fatal(err)
	}
	sctx := context.WithValue(ctx, sessionKey{}, &signv1.Session{UserId: user, ExpiresMs: time.Now().Add(time.Hour).UnixMilli()})
	resp, err := (&adminService{e.srv}).ListDevices(sctx, connect.NewRequest(&apiv1.ListDevicesRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	if d := resp.Msg.GetDevices()[0]; d.GetAgentVersion() != "invalid" || d.GetKeyProtection() != "unknown" {
		t.Errorf("version %q, key protection %q", d.GetAgentVersion(), d.GetKeyProtection())
	}
	f, err := (&adminService{e.srv}).ListFeatures(sctx, connect.NewRequest(&apiv1.ListFeaturesRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	if a := f.Msg.GetAgentVersions(); len(a) != 1 || a[0].GetVersion() != "invalid" {
		t.Errorf("agent versions: %v", a)
	}
	for _, v := range []string{"0.49.0", "0.49.0-dev", "dev", "1.2.3+build.4"} {
		if validAgentVersion(v) != v {
			t.Errorf("%q is not taken", v)
		}
	}
	for _, k := range []string{"tpm", "keychain", "dpapi", "host", "none", "keystore", ""} {
		if knownKeyProtection(k) != k {
			t.Errorf("%q is not known", k)
		}
	}
}

// TestUnmanagedCertificate (plans/25): the node issues the certificate of an unmanaged device only in the window of
// an authorization, for its public key, with the lifetime of the authorization, and returns the parts of the
// configuration.
func TestUnmanagedCertificate(t *testing.T) {
	e := newEnv(t, time.Second)
	ctx := context.Background()
	if err := e.srv.ReportVersion(ctx, nil); err != nil {
		t.Fatal(err)
	}
	laptop := e.enroll(e.net.OwnerToken, "laptop")
	var user string
	if err := e.state.QueryRow(`SELECT owner_user_id FROM devices WHERE id = ?`, laptop.id).Scan(&user); err != nil {
		t.Fatal(err)
	}
	pub, _, err := pki.NewNebulaKey()
	if err != nil {
		t.Fatal(err)
	}
	day := int64(24 * time.Hour / time.Millisecond)
	id := mustID(ids.Device)
	o := func(m *raftv1.Operation) *raftv1.Operation { return m }
	if res := e.changeSet(laptop,
		o(&raftv1.Operation{Op: &raftv1.Operation_SetUnmanagedClients{SetUnmanagedClients: &raftv1.SetUnmanagedClients{MaxLifetimeMs: 90 * day}}}),
		o(&raftv1.Operation{Op: &raftv1.Operation_AddUnmanagedDevice{AddUnmanagedDevice: &raftv1.AddUnmanagedDevice{DeviceId: id,
			Name: "simon", OwnerUserId: user, NebulaPubkey: pub, LifetimeMs: 30 * day}}}),
		op(&raftv1.SetPolicy{Text: "allow from device:laptop to device:simon icmp\n"}),
	); res.Rejected() {
		t.Fatal(res.Reason)
	}
	sctx := context.WithValue(ctx, sessionKey{}, &signv1.Session{UserId: user, ExpiresMs: time.Now().Add(time.Hour).UnixMilli()})
	svc := &adminService{e.srv}
	if _, err := svc.IssueUnmanagedCertificate(sctx, connect.NewRequest(&apiv1.IssueUnmanagedCertificateRequest{Device: "simon"})); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("without an authorization: %v", err)
	}
	if res := e.changeSet(laptop, o(&raftv1.Operation{Op: &raftv1.Operation_AuthorizeUnmanagedCertificate{
		AuthorizeUnmanagedCertificate: &raftv1.AuthorizeUnmanagedCertificate{DeviceId: id, LifetimeMs: 30 * day}}})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	resp, err := svc.IssueUnmanagedCertificate(sctx, connect.NewRequest(&apiv1.IssueUnmanagedCertificateRequest{Device: "simon"}))
	if err != nil {
		t.Fatal(err)
	}
	r := resp.Msg
	c := parseCert(t, r.GetCertificate())
	life := c.NotAfter().Sub(c.NotBefore())
	if !bytes.Equal(c.PublicKey(), pub) || c.Name() != "simon.alice.home.internal" || life < 29*24*time.Hour || life > 31*24*time.Hour {
		t.Errorf("certificate: %s, %v, key %v", c.Name(), life, bytes.Equal(c.PublicKey(), pub))
	}
	if len(r.GetCaBundle()) == 0 || len(r.GetLighthouses()) != 1 || r.GetLighthouses()[0].GetIp4() != "10.87.0.1" ||
		len(r.GetLighthouses()[0].GetEndpoints()) == 0 || !strings.Contains(string(r.GetFirewall()), "laptop.alice.home.internal") {
		t.Errorf("configuration: lighthouses %v, firewall\n%s", r.GetLighthouses(), r.GetFirewall())
	}
	// Each rule has a port: Nebula before 1.12 refuses an ICMP rule without one (the VM test unmanaged found it).
	var fw struct{ Firewall policy.Firewall }
	if err := yaml.Unmarshal(r.GetFirewall(), &fw); err != nil {
		t.Fatal(err)
	}
	for _, rule := range append(fw.Firewall.Inbound, fw.Firewall.Outbound...) {
		if rule.Port == "" {
			t.Errorf("a rule without a port: %+v", rule)
		}
	}
	var n int
	if err := e.local.QueryRow(`SELECT count(*) FROM local_issued_certs`).Scan(&n); err != nil || n == 0 {
		t.Errorf("issue log: %d %v", n, err)
	}
	// A device with an agent is not unmanaged.
	if _, err := svc.IssueUnmanagedCertificate(sctx, connect.NewRequest(&apiv1.IssueUnmanagedCertificateRequest{Device: "laptop"})); connect.CodeOf(err) != connect.CodeNotFound {
		t.Errorf("managed device: %v", err)
	}
}

// TestDeviceListExpiry: the device list has the end of the newest operational certificate of each device, from the
// replicated issue log (the TUI view Certificates and MCP list_certificate_expiry use it).
func TestDeviceListExpiry(t *testing.T) {
	e := newEnv(t, time.Second)
	ctx := context.Background()
	laptop := e.enroll(e.net.OwnerToken, "laptop")
	var user string
	if err := e.state.QueryRow(`SELECT owner_user_id FROM devices WHERE id = ?`, laptop.id).Scan(&user); err != nil {
		t.Fatal(err)
	}
	if _, err := e.srv.ReplicateIssueLogOnce(ctx); err != nil {
		t.Fatal(err)
	}
	var want int64
	if err := e.state.QueryRow(`SELECT max(not_after_ms) FROM issued_certs WHERE device_id = ? AND kind = 'operational'`,
		laptop.id).Scan(&want); err != nil || want == 0 {
		t.Fatalf("issue log: %d %v", want, err)
	}
	sctx := context.WithValue(ctx, sessionKey{}, &signv1.Session{UserId: user, ExpiresMs: time.Now().Add(time.Hour).UnixMilli()})
	resp, err := (&adminService{e.srv}).ListDevices(sctx, connect.NewRequest(&apiv1.ListDevicesRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	if got := resp.Msg.GetDevices()[0].GetOperationalNotAfterMs(); got != want {
		t.Errorf("operational_not_after_ms = %d, want %d", got, want)
	}
}

// TestNodeCertificateGroups (plan 26, ADR-0037): the certificate of a server node has its groups.
func TestNodeCertificateGroups(t *testing.T) {
	e := newEnv(t, time.Second)
	ctx := context.Background()
	if err := e.srv.ReportVersion(ctx, nil); err != nil {
		t.Fatal(err)
	}
	laptop := e.enroll(e.net.OwnerToken, "laptop")
	gid := mustID(ids.Group)
	if res := e.changeSet(laptop, op(&raftv1.CreateGroup{Id: gid, Name: "services"}),
		op(&raftv1.SetNodeGroups{NodeId: e.srv.cfg.NodeID, GroupIds: []string{gid}})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	pub, _, err := pki.NewNebulaKey()
	if err != nil {
		t.Fatal(err)
	}
	pemBytes, err := e.srv.NodeCertificate(ctx, pub)
	if err != nil {
		t.Fatal(err)
	}
	if c := parseCert(t, pemBytes); !slices.Equal(c.Groups(), []string{"mg:member", "services"}) {
		t.Errorf("groups of the node certificate: %v", c.Groups())
	}
}

// TestNodeRoutingBundle (plan 27, ADR-0038): a server node as a gateway and an exit node: its bundle has the routes
// and the exit node (routing.json), and its certificate the networks.
func TestNodeRoutingBundle(t *testing.T) {
	e := newEnv(t, time.Second)
	ctx := context.Background()
	if err := e.srv.ReportVersion(ctx, nil); err != nil {
		t.Fatal(err)
	}
	laptop := e.enroll(e.net.OwnerToken, "laptop")
	node := e.srv.cfg.NodeID
	if res := e.changeSet(laptop, op(&raftv1.SetNodeRouting{Enabled: true}),
		op(&raftv1.PutRoute{Id: mustID(ids.Route), Name: "office", Cidrs: []string{"192.168.2.0/24"},
			Gateways: []*raftv1.RouteGateway{{NodeId: node, Weight: 1}}}),
		op(&raftv1.PutExitNode{Id: mustID(ids.ExitNode), Name: "eu-1", NodeId: node})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	b, err := e.srv.NodeConfig(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(b.GetGatewayRoutes()) != 1 || b.GetGatewayRoutes()[0].GetName() != "office" || !b.GetExitNode() {
		t.Errorf("bundle of the node: routes %v, exit %v", b.GetGatewayRoutes(), b.GetExitNode())
	}
	pub, _, err := pki.NewNebulaKey()
	if err != nil {
		t.Fatal(err)
	}
	pemBytes, err := e.srv.NodeCertificate(ctx, pub)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, p := range parseCert(t, pemBytes).UnsafeNetworks() {
		got = append(got, p.String())
	}
	// With the gate of question 496: the public ranges, not 0.0.0.0/0 (ADR-0090).
	want := statemodel.SortPrefixes(append(policy.PublicRanges(), netip.MustParsePrefix("192.168.2.0/24")))
	if strings.Join(got, ",") != strings.Trim(strings.ReplaceAll(fmt.Sprint(want), " ", ","), "[]") {
		t.Errorf("unsafe networks of the node certificate: %v", got)
	}
}

// TestNewNetworkOwnerAny (F19): the login any is reserved; the InitNetwork command has no feature gate, thus the
// init refuses it.
func TestNewNetworkOwnerAny(t *testing.T) {
	if _, err := NewNetwork(NetworkParams{Name: "home", NodeName: "n1", OwnerLogin: "any"}); err == nil ||
		!strings.Contains(err.Error(), "reserved") {
		t.Fatalf("err %v", err)
	}
}

// TestUnmanagedBlocklist (F42 of the security review of 0.11.0): a certificate of an unmanaged device has the groups
// of its issue for up to 90 days. A certificate with a group that the device no longer has goes on the blocklist,
// and so does each older certificate of the device after a newer one.
func TestUnmanagedBlocklist(t *testing.T) {
	e := newEnv(t, time.Second)
	ctx := context.Background()
	if err := e.srv.ReportVersion(ctx, nil); err != nil {
		t.Fatal(err)
	}
	laptop := e.enroll(e.net.OwnerToken, "laptop")
	var user string
	if err := e.state.QueryRow(`SELECT owner_user_id FROM devices WHERE id = ?`, laptop.id).Scan(&user); err != nil {
		t.Fatal(err)
	}
	pub, _, err := pki.NewNebulaKey()
	if err != nil {
		t.Fatal(err)
	}
	day := int64(24 * time.Hour / time.Millisecond)
	id, eng := mustID(ids.Device), mustID(ids.Group)
	if res := e.changeSet(laptop,
		&raftv1.Operation{Op: &raftv1.Operation_SetUnmanagedClients{SetUnmanagedClients: &raftv1.SetUnmanagedClients{MaxLifetimeMs: 90 * day}}},
		&raftv1.Operation{Op: &raftv1.Operation_AddUnmanagedDevice{AddUnmanagedDevice: &raftv1.AddUnmanagedDevice{DeviceId: id,
			Name: "simon", OwnerUserId: user, NebulaPubkey: pub, LifetimeMs: 30 * day}}},
		op(&raftv1.CreateGroup{Id: eng, Name: "eng"}),
		op(&raftv1.SetDeviceGroups{DeviceId: id, GroupIds: []string{eng}}),
	); res.Rejected() {
		t.Fatal(res.Reason)
	}
	sctx := context.WithValue(ctx, sessionKey{}, &signv1.Session{UserId: user, ExpiresMs: time.Now().Add(time.Hour).UnixMilli()})
	svc := &adminService{e.srv}
	issue := func() []byte {
		t.Helper()
		if res := e.changeSet(laptop, &raftv1.Operation{Op: &raftv1.Operation_AuthorizeUnmanagedCertificate{
			AuthorizeUnmanagedCertificate: &raftv1.AuthorizeUnmanagedCertificate{DeviceId: id, LifetimeMs: 30 * day}}}); res.Rejected() {
			t.Fatal(res.Reason)
		}
		resp, err := svc.IssueUnmanagedCertificate(sctx, connect.NewRequest(&apiv1.IssueUnmanagedCertificateRequest{Device: "simon"}))
		if err != nil {
			t.Fatal(err)
		}
		fp, err := parseCert(t, resp.Msg.GetCertificate()).Fingerprint()
		if err != nil {
			t.Fatal(err)
		}
		b, _ := hex.DecodeString(fp)
		return b
	}
	blocked := func(fp []byte) bool {
		t.Helper()
		list, err := e.srv.blocklist(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, b := range list {
			if bytes.Equal(b, fp) {
				return true
			}
		}
		return false
	}
	first := issue()
	if blocked(first) {
		t.Fatal("a valid certificate is blocked")
	}
	if _, err := e.srv.ReplicateIssueLogOnce(ctx); err != nil { // also from the replicated issue log
		t.Fatal(err)
	}
	// A newer certificate blocks the older one.
	time.Sleep(1100 * time.Millisecond) // a later NotBefore (seconds)
	second := issue()
	if !blocked(first) || blocked(second) {
		t.Fatalf("after a new certificate: first %v, second %v", blocked(first), blocked(second))
	}
	// The device loses the group eng: its certificate has a group too many.
	if res := e.changeSet(laptop, op(&raftv1.SetDeviceGroups{DeviceId: id})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	if !blocked(second) {
		t.Fatal("a certificate with a removed group is not blocked")
	}
}

// TestRelayConfig (ADR-0051, question 166): a server node that the admin selects is a relay (am_relay); the devices
// use it (relays, use_relays) and accept it (a lighthouse). Without a relay, the configurations have no relay
// section.
func TestRelayConfig(t *testing.T) {
	e := newEnv(t, time.Second)
	ctx := context.Background()
	if err := e.srv.ReportVersion(ctx, nil); err != nil {
		t.Fatal(err)
	}
	laptop := e.enroll(e.net.OwnerToken, "laptop")
	node := e.srv.cfg.NodeID
	configs := func() (*nebulacfg.Config, *nebulacfg.Config) {
		t.Helper()
		snap, err := e.srv.config(ctx)
		if err != nil {
			t.Fatal(err)
		}
		n, err := nebulacfg.Parse(snap.bundles[node].GetNebulaConfig())
		if err != nil {
			t.Fatal(err)
		}
		d, err := nebulacfg.Parse(snap.bundles[laptop.id].GetNebulaConfig())
		if err != nil {
			t.Fatal(err)
		}
		if err := d.CheckDevice(); err != nil {
			t.Fatalf("the device refuses its configuration: %v", err)
		}
		return n, d
	}
	if n, d := configs(); n.Relay != nil || d.Relay != nil {
		t.Fatalf("relay sections without a relay: %+v %+v", n.Relay, d.Relay)
	}
	if res := e.changeSet(laptop, op(&raftv1.SetNodeRelay{NodeId: node, Relay: true})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	n, d := configs()
	if n.Relay == nil || !n.Relay.AmRelay || len(n.Relay.Relays) != 0 {
		t.Errorf("node: %+v", n.Relay)
	}
	if d.Relay == nil || !d.Relay.UseRelays || d.Relay.AmRelay || len(d.Relay.Relays) != 1 ||
		d.Relay.Relays[0] != d.Lighthouse.Hosts[0] {
		t.Errorf("device: %+v (lighthouses %v)", d.Relay, d.Lighthouse.Hosts)
	}
}

// TestEnrollTokenAddress (plan 31, question 168): the device of a token with a fixed address gets that address.
func TestEnrollTokenAddress(t *testing.T) {
	e := newEnv(t, time.Second)
	ctx := context.Background()
	if err := e.srv.ReportVersion(ctx, nil); err != nil {
		t.Fatal(err)
	}
	laptop := e.enroll(e.net.OwnerToken, "laptop")
	prf := mustID(ids.Profile)
	value, _ := NewToken(rand.Reader)
	h := sha256.Sum256([]byte(value))
	if res := e.changeSet(laptop, op(&raftv1.PutProfile{Id: prf, Name: "servers", OutageBudgetMs: 24 * 3600_000,
		BootstrapLifetimeMs: 30 * 24 * 3600_000, ApprovalMode: "auto"}),
		op(&raftv1.CreateToken{Id: mustID(ids.Token), Hash: h[:], Kind: "profile", ProfileId: prf, ApprovalMode: "auto",
			MaxUses: 1, ExpiresMs: time.Now().Add(time.Hour).UnixMilli(), ProofPubkey: e.proofKey(value),
			Ip4: "10.87.0.200"})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	// Another device in between gets the next free address, not the reserved one.
	var user string
	if err := e.state.QueryRow(`SELECT owner_user_id FROM devices WHERE id = ?`, laptop.id).Scan(&user); err != nil {
		t.Fatal(err)
	}
	e.enroll(e.makeUserToken(laptop, user, "auto"), "phone")
	db := e.enroll(value, "db")
	op := parseCert(t, db.resp.GetCerts().GetOperationalCert())
	if got := op.Networks(); len(got) == 0 || got[0].Addr().String() != "10.87.0.200" {
		t.Errorf("networks %v", got)
	}
}

// TestRetiredEndpoints (plan 31, question 172): an old endpoint of a node stays in the static host map of the hosts
// until the end of its overlap (the time of the state: the newest seal), then it goes.
func TestRetiredEndpoints(t *testing.T) {
	e := newEnv(t, time.Second)
	ctx := context.Background()
	if err := e.srv.ReportVersion(ctx, nil); err != nil {
		t.Fatal(err)
	}
	laptop := e.enroll(e.net.OwnerToken, "laptop")
	node := e.srv.cfg.NodeID
	bumps := 0
	bump := func() {
		t.Helper()
		bumps++
		if res := e.changeSet(laptop, op(&raftv1.CreateGroup{Id: mustID(ids.Group), Name: fmt.Sprintf("bump%d", bumps)})); res.Rejected() {
			t.Fatal(res.Reason)
		}
	}
	hostMap := func() string {
		t.Helper()
		snap, err := e.srv.config(ctx)
		if err != nil {
			t.Fatal(err)
		}
		c, err := nebulacfg.Parse(snap.bundles[laptop.id].GetNebulaConfig())
		if err != nil {
			t.Fatal(err)
		}
		var all []string
		for _, eps := range c.StaticHostMap {
			all = append(all, eps...)
		}
		return strings.Join(all, " ")
	}
	future := time.Now().Add(time.Hour).UnixMilli()
	if _, err := e.state.Exec(`INSERT INTO node_endpoints (node_id, endpoint, retired_until_ms) VALUES (?, '203.0.113.9:4242', ?)`,
		node, future); err != nil {
		t.Fatal(err)
	}
	bump()
	if got := hostMap(); !strings.Contains(got, "203.0.113.9:4242") {
		t.Errorf("the old endpoint is missing in the overlap: %s", got)
	}
	if _, err := e.state.Exec(`UPDATE node_endpoints SET retired_until_ms = 1 WHERE endpoint = '203.0.113.9:4242'`); err != nil {
		t.Fatal(err)
	}
	bump()
	if got := hostMap(); strings.Contains(got, "203.0.113.9:4242") {
		t.Errorf("the old endpoint after the overlap: %s", got)
	}
}

// TestAgentServiceWithoutOSUser (S-70, SR-2026-12-03): a call of the AgentService with an operating-system user in
// the request signature (a frontend through the agent socket, not the agent itself) is refused: a local user can not
// report a status, renew or read the configuration as the device.
func TestAgentServiceWithoutOSUser(t *testing.T) {
	e := newEnv(t, time.Second)
	a := e.enroll(e.net.OwnerToken, "laptop")
	proc := apiv1connect.AgentServiceGetManifestsProcedure
	msg := &apiv1.GetManifestsRequest{}
	body, _ := proto.Marshal(msg)
	header, err := sign.SignRequest(a.signer, http.MethodPost, proc, e.net.NodeID, "bob", body, time.Now(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if code := e.post(proc, msg, header); code != http.StatusForbidden {
		t.Fatalf("an AgentService call with the OS user bob: %d", code)
	}
	header, _ = sign.SignRequest(a.signer, http.MethodPost, proc, e.net.NodeID, "", body, time.Now(), nil)
	if code := e.post(proc, msg, header); code != http.StatusOK {
		t.Fatalf("the agent itself: %d", code)
	}
}

// acceptCarrier accepts the carrier grant of the device as its agent does (plan 47 §6.2): ListGrants, the version of
// the device, the acceptance signed with the device key, RecordGrant. A new network requires the grant (question 339).
func (e *env) acceptCarrier(a *agent) {
	e.t.Helper()
	ctx := context.Background()
	r, err := a.client.ListGrants(ctx, connect.NewRequest(&apiv1.ListGrantsRequest{}))
	if err != nil {
		e.t.Fatal(err)
	}
	for _, g := range r.Msg.GetGrants() {
		d := g.GetDocument()
		if d.GetType() != consent.TypeCarrier || len(d.GetHash()) == 0 {
			continue
		}
		if err := consent.CheckDeviceGrant(d, a.id); err != nil {
			e.t.Fatal(err)
		}
		acc := &signv1.Acceptance{Version: 1, NetworkId: e.net.NetworkID, DocumentId: d.GetId(), Hash: d.GetHash(),
			UserId: r.Msg.GetUserId(), DeviceId: a.id, TimeMs: e.srv.cfg.Now().UnixMilli(), Action: "accept",
			Accepter: consent.AccepterDevice}
		signed, err := sign.SignMessage(sign.PurposeConsent, acc, a.signer)
		if err != nil {
			e.t.Fatal(err)
		}
		if _, err := a.client.RecordGrant(ctx, connect.NewRequest(&apiv1.RecordGrantRequest{Acceptance: signed})); err != nil {
			e.t.Fatal(err)
		}
		return
	}
	e.t.Fatalf("device %s has no version of the carrier grant", a.id)
}

// TestBackupKeyChallenge (plan 47 §7.4): the leader encrypts a code to each recipient whose attestation is due, and
// the holder decrypts it with the key and attests through the API.
func TestBackupKeyChallenge(t *testing.T) {
	e := newEnv(t, time.Second)
	ctx := context.Background()
	if err := e.srv.ReportVersion(ctx, nil); err != nil {
		t.Fatal(err)
	}
	laptop := e.enroll(e.net.OwnerToken, "laptop")
	var user string
	if err := e.state.QueryRow(`SELECT owner_user_id FROM devices WHERE id = ?`, laptop.id).Scan(&user); err != nil {
		t.Fatal(err)
	}
	key, _ := age.GenerateHybridIdentity()
	r := key.Recipient().String()
	if res := e.changeSet(laptop, op(&raftv1.SetBackupRecipients{Recipients: []string{r}}),
		op(&raftv1.SetBackupKeyHolder{Recipient: r, UserId: user}),
		op(&raftv1.PutDocument{DocumentId: mustID(ids.Document), Type: consent.TypeBackupKey, Title: "Backup keys",
			Text: "I keep the key offline.", Target: "network", Required: true})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	if err := e.srv.BackupKeyChallenges(ctx); err != nil {
		t.Fatal(err)
	}
	st, err := BackupStatus(ctx, e.state, e.net.NetworkID)
	if err != nil || len(st.GetKeys()) != 1 || len(st.GetKeys()[0].GetChallenge()) == 0 || !st.GetKeys()[0].GetDue() {
		t.Fatalf("the status: %v %v", st.GetKeys(), err)
	}
	dr, err := age.Decrypt(armor.NewReader(bytes.NewReader(st.GetKeys()[0].GetChallenge())), key)
	if err != nil {
		t.Fatal(err)
	}
	code, _ := io.ReadAll(dr)
	if res := e.changeSet(laptop, op(&raftv1.AttestBackupKey{Recipient: r, Code: strings.TrimSpace(string(code))})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	if st, _ := BackupStatus(ctx, e.state, e.net.NetworkID); st.GetKeys()[0].GetDue() || len(st.GetWarnings()) != 0 {
		t.Fatalf("after the attestation: %v %v", st.GetKeys(), st.GetWarnings())
	}
}

// TestProposerPlanPrivacy (S-230, SR-2026-12-09b): the plan of a proposer has the lines of its types and the risk, but
// no names of devices and no logins: no changed hosts, no new certificates, no reachability, no warnings of the review,
// and no authors in the drift.
func TestProposerPlanPrivacy(t *testing.T) {
	e := newEnv(t, time.Second)
	ctx := context.Background()
	if err := e.srv.ReportVersion(ctx, nil); err != nil {
		t.Fatal(err)
	}
	laptop := e.enroll(e.net.OwnerToken, "laptop")
	// A document of the type groups, then a change without a document: drift with the login of the owner.
	tx, err := e.state.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	cur, err := fsm.ExportDocument(ctx, tx, []string{"groups"})
	_ = tx.Rollback()
	if err != nil {
		t.Fatal(err)
	}
	section, err := netdoc.Write(cur)
	if err != nil {
		t.Fatal(err)
	}
	var rev uint64
	if err := e.state.QueryRow(`SELECT max(number) FROM revisions`).Scan(&rev); err != nil {
		t.Fatal(err)
	}
	if _, err := e.state.Exec(`INSERT INTO config_documents VALUES (?, 'groups', ?, ?, 'test', ?)`, e.net.NetworkID,
		rev, make([]byte, 32), section); err != nil {
		t.Fatal(err)
	}
	pid := mustID(ids.Proposer)
	pub := make([]byte, 32)
	pub[0] = 1
	if res := e.changeSet(laptop, op(&raftv1.CreateGroup{Id: mustID(ids.Group), Name: "web"}),
		&raftv1.Operation{Op: &raftv1.Operation_CreateProposer{CreateProposer: &raftv1.CreateProposer{Id: pid, Name: "ci",
			PublicKey: pub, Types: []string{"groups"}, ExpiresMs: time.Now().Add(time.Hour).UnixMilli()}}}); res.Rejected() {
		t.Fatal(res.Reason)
	}
	doc := strings.Replace(string(section), "groups:", "groups:\n  db:\n    description: the databases", 1)
	if !strings.Contains(doc, "db:") {
		doc += "groups:\n  db:\n    description: the databases\n"
	}
	pctx := context.WithValue(ctx, proposerKey{}, &proposerCaller{id: pid, name: "ci", types: []string{"groups"}})
	r, err := (&configService{e.srv}).Plan(pctx, connect.NewRequest(&apiv1.PlanRequest{Document: []byte(doc)}))
	if err != nil {
		t.Fatal(err)
	}
	p := r.Msg
	if len(p.GetOperations()) == 0 || p.GetEffects().GetRiskClass() == apiv1.RiskClass_RISK_CLASS_UNSPECIFIED {
		t.Fatalf("the plan: %v", p)
	}
	if ef := p.GetEffects(); len(ef.GetChangedHosts())+len(ef.GetNewCertificates())+len(ef.GetReachabilityDiff())+
		len(ef.GetWarnings()) > 0 {
		t.Errorf("the effects for a proposer: %v", ef)
	}
	revs := 0
	for _, ts := range p.GetDrift() {
		for _, dr := range ts.GetRevisions() {
			revs++
			if dr.GetAuthor() != "" {
				t.Errorf("a login in the drift for a proposer: %v", dr)
			}
		}
	}
	if revs == 0 {
		t.Errorf("no drift: %v", p.GetDrift())
	}
}

// TestProposerPollLimit (S-234, SR-2026-12-09b): the polls of the state of a proposal have their own bucket: a CI job
// that waits does not use up the limit of the other calls of the proposer. The polls have a limit too.
func TestProposerPollLimit(t *testing.T) {
	e := newEnv(t, time.Second)
	ctx := context.Background()
	if err := e.srv.ReportVersion(ctx, nil); err != nil {
		t.Fatal(err)
	}
	pctx := context.WithValue(ctx, proposerKey{}, &proposerCaller{id: mustID(ids.Proposer), name: "ci",
		types: []string{"groups"}})
	c := &configService{e.srv}
	limited := false
	for i := 0; i < 200 && !limited; i++ {
		_, err := c.GetProposal(pctx, connect.NewRequest(&apiv1.GetProposalRequest{ChangeSetId: mustID(ids.ChangeSet)}))
		limited = connect.CodeOf(err) == connect.CodeResourceExhausted
	}
	if !limited {
		t.Error("the polls have no limit")
	}
	if _, err := c.Export(pctx, connect.NewRequest(&apiv1.ExportRequest{Types: []string{"groups"}})); err != nil {
		t.Errorf("an export after the polls: %v", err)
	}
}

// TestProposerLimitsAndExpiry (S-242, SR-2026-12-09b; plan 43 §6.5): a proposer has 60 calls in an hour on a node, of
// which 12 proposals; an expired or revoked proposer is not found for a signed request.
func TestProposerLimitsAndExpiry(t *testing.T) {
	e := newEnv(t, time.Second)
	ctx := context.Background()
	if err := e.srv.ReportVersion(ctx, nil); err != nil {
		t.Fatal(err)
	}
	laptop := e.enroll(e.net.OwnerToken, "laptop")
	key, _, _ := sign.GenerateEd25519()
	pub := key.Public().Key
	pid := mustID(ids.Proposer)
	if res := e.changeSet(laptop, &raftv1.Operation{Op: &raftv1.Operation_CreateProposer{CreateProposer: &raftv1.CreateProposer{
		Id: pid, Name: "ci", PublicKey: pub, Types: []string{"groups"},
		ExpiresMs: time.Now().Add(time.Hour).UnixMilli()}}}); res.Rejected() {
		t.Fatal(res.Reason)
	}
	kid := sign.DeviceKey(pub).ID()
	if p, _, err := e.srv.lookupProposer(ctx, kid); err != nil || p.id != pid {
		t.Fatalf("the active proposer: %v %v", p, err)
	}

	// The proposals: 12, then the limit; the other calls: 60 in all.
	p := &proposerCaller{id: pid, name: "ci", types: []string{"groups"}}
	for i := 0; i < 12; i++ {
		if err := e.srv.limitProposer(p, true); err != nil {
			t.Fatalf("proposal %d: %v", i+1, err)
		}
	}
	if err := e.srv.limitProposer(p, true); connect.CodeOf(err) != connect.CodeResourceExhausted {
		t.Errorf("the 13th proposal: %v", err)
	}
	for i := 13; i < 60; i++ {
		if err := e.srv.limitProposer(p, false); err != nil {
			t.Fatalf("call %d: %v", i+1, err)
		}
	}
	if err := e.srv.limitProposer(p, false); connect.CodeOf(err) != connect.CodeResourceExhausted {
		t.Errorf("the 61st call: %v", err)
	}

	// Expired, then revoked: not found.
	if _, err := e.state.Exec(`UPDATE proposers SET expires_ms = ? WHERE id = ?`, time.Now().Add(-time.Minute).UnixMilli(),
		pid); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.srv.lookupProposer(ctx, kid); !errors.Is(err, sql.ErrNoRows) {
		t.Errorf("an expired proposer: %v", err)
	}
	if _, err := e.state.Exec(`UPDATE proposers SET expires_ms = ?, revoked_ms = ? WHERE id = ?`,
		time.Now().Add(time.Hour).UnixMilli(), time.Now().UnixMilli(), pid); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.srv.lookupProposer(ctx, kid); !errors.Is(err, sql.ErrNoRows) {
		t.Errorf("a revoked proposer: %v", err)
	}
}
