package gui

import (
	"bytes"
	"context"
	"net/url"
	"strings"
	"testing"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/admin"
	"github.com/scm2342/magrathea/internal/ids"
)

var fakeProposerID = func() string {
	id, err := ids.New(ids.Proposer, time.Unix(1_800_000_000, 0))
	if err != nil {
		panic(err)
	}
	return id
}()

func (f *fake) ConfigStatus(context.Context) (*apiv1.StatusResponse, error) {
	f.record("config-status")
	return &apiv1.StatusResponse{Managed: f.managed, Types: []*apiv1.TypeStatus{{Type: "dns", Revision: 12,
		DocumentHash: bytes.Repeat([]byte{0xcd}, 32), Origin: "ci: pipeline 6", Drifted: true,
		Lines:     []string{"DNS: the record wiki changed"},
		Revisions: []*apiv1.DriftRevision{{Number: 14, Author: "alice", TimeMs: f.now().UnixMilli()}}}}}, nil
}

func (f *fake) Proposers(context.Context) ([]*apiv1.Proposer, error) {
	return []*apiv1.Proposer{{Id: fakeProposerID, Name: "ci-dns", Types: []string{"dns", "routes"}, CreatedBy: "alice",
		ExpiresMs: f.now().Add(24 * time.Hour).UnixMilli()}}, nil
}

func (f *fake) ProposerTargets(context.Context) ([]byte, []*apiv1.ProposerTarget, error) {
	return bytes.Repeat([]byte{1}, 32), []*apiv1.ProposerTarget{{NodeId: "node-1", Base: "https://192.0.2.1:7443",
		Pins: [][]byte{bytes.Repeat([]byte{2}, 32)}}}, nil
}

func (f *fake) NetworkID() string { return "net_test" }

// TestConfigPage (plan 43 §9): the managed scopes, the last document with its drift, the proposers; a change of the
// managed scopes with -only by the name of a proposer; the note "managed by a file" on the page of the type.
func TestConfigPage(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	e.f.managed = []*raftv1.ManagedScope{{Type: "dns", ProposerIds: []string{fakeProposerID}}}
	body := e.req("GET", "/config", nil, nil).Body.String()
	for _, want := range []string{`href="/config"`, `name="managed_dns" checked`, `name="only_dns" value="ci-dns"`,
		"revision 12", "cdcdcdcdcdcdcdcd", "drifted", "the record wiki changed", "revision 14 by alice", "ci-dns",
		"active until", "/config/proposers/" + fakeProposerID + "/revoke", `name="managed_routes">`} {
		if !strings.Contains(body, want) {
			t.Errorf("the page has no %q", want)
		}
	}
	if b := e.req("GET", "/dns", nil, nil).Body.String(); !strings.Contains(b, "Managed by a file: dns") {
		t.Error("the DNS page without the note of the managed type")
	}
	if b := e.req("GET", "/routes", nil, nil).Body.String(); strings.Contains(b, "Managed by a file") {
		t.Error("the routes page with the note, but routes is not managed")
	}
	w := e.req("POST", "/config/managed", url.Values{"managed_routes": {"on"}, "managed_dns": {"on"},
		"only_dns": {"ci-dns"}}, nil)
	// S-232: the review names the proposers of -only.
	if b := e.req("GET", w.Header().Get("Location"), nil, nil).Body.String(); !strings.Contains(b, "dns (only ci-dns)") {
		t.Errorf("the review of the scopes without the proposers of -only:\n%s", b)
	}
	e.apply(w)
	sc := e.f.lastOp().GetSetManagedScopes().GetScopes()
	if len(sc) != 2 || sc[0].GetType() != "dns" || sc[0].GetProposerIds()[0] != fakeProposerID || sc[1].GetType() != "routes" ||
		len(sc[1].GetProposerIds()) != 0 {
		t.Fatalf("managed scopes: %v", e.f.lastOp())
	}
	w = e.req("POST", "/config/managed", url.Values{"managed_dns": {"on"}, "only_dns": {"nobody"}}, nil)
	if !strings.Contains(w.Header().Get("Location"), urlQuery(`no active proposer "nobody"`)) {
		t.Errorf("an unknown proposer: %s", w.Header().Get("Location"))
	}
	e.apply(e.req("POST", "/config/proposers/"+fakeProposerID+"/revoke", url.Values{}, nil))
	if e.f.lastOp().GetRevokeProposer().GetProposerId() != fakeProposerID {
		t.Fatalf("revoke: %v", e.f.lastOp())
	}
}

// TestConfigProposerCreate: the operation of a new proposer, and the token one time in the result (its key is the
// key of the operation).
func TestConfigProposerCreate(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	w := e.req("POST", "/config/proposers", url.Values{"name": {"ci-net"}, "types": {"routes", "dns"}, "days": {"30"}}, nil)
	loc := w.Header().Get("Location")
	// S-232: the review names the object types and the end.
	if b := e.req("GET", loc, nil, nil).Body.String(); !strings.Contains(b, "object types dns, routes") ||
		!strings.Contains(b, "until "+e.f.now().Add(30*24*time.Hour).Format(time.DateOnly)) {
		t.Errorf("the review of a new proposer without its types and end:\n%s", b)
	}
	e.apply(w)
	op := e.f.lastOp().GetCreateProposer()
	if op.GetName() != "ci-net" || strings.Join(op.GetTypes(), ",") != "dns,routes" ||
		time.UnixMilli(op.GetExpiresMs()).Sub(e.f.now()) != 30*24*time.Hour {
		t.Fatalf("create: %v", e.f.lastOp())
	}
	done := e.req("GET", loc, nil, nil).Body.String()
	if !strings.Contains(done, "Download proposer-ci-net.token") || !strings.Contains(done, admin.EnvProposerTokenFile) {
		t.Fatalf("the result: %s", done)
	}
	f := e.req("GET", loc+"/file/proposer-ci-net.token", nil, nil)
	tok, err := admin.ParseProposerToken(f.Body.String())
	if err != nil {
		t.Fatal(err)
	}
	if tok.GetProposerId() != op.GetId() || tok.GetNetworkId() != "net_test" || tok.GetTargets()[0].GetBase() != "https://192.0.2.1:7443" {
		t.Fatalf("token: %v", tok)
	}
	for _, bad := range []url.Values{{"name": {"x"}, "days": {"30"}}, {"name": {"x"}, "types": {"dns"}, "days": {"400"}},
		{"name": {"x"}, "types": {"bogus"}, "days": {"3"}}} {
		if w := e.req("POST", "/config/proposers", bad, nil); !strings.Contains(w.Header().Get("Location"), "nothing+changed") {
			t.Errorf("bad %v: %s", bad, w.Header().Get("Location"))
		}
	}
}

// TestChangesByProposer (plan 43 §9): a document of a proposer in the list and in the review: the proposer with its
// maker, the document hash and its object types.
func TestChangesByProposer(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	e.f.byProposer = true
	b := e.req("GET", "/changes", nil, nil).Body.String()
	for _, want := range []string{"the proposer ci-dns (" + fakeProposerID + ", made by alice)",
		"network document abababababababab…, object types dns", "ci: pipeline 7"} {
		if !strings.Contains(b, want) {
			t.Errorf("changes without %q", want)
		}
	}
	w := e.req("POST", "/changes/chg_1/approve", url.Values{}, nil)
	rv := e.req("GET", w.Header().Get("Location"), nil, nil).Body.String()
	if !strings.Contains(rv, "by the proposer ci-dns") || !strings.Contains(rv, "network document abababababababab") {
		t.Errorf("the review: %s", rv)
	}
}

// TestApproveGuarded (the VM test config): the approval of a change set in a managed scope is recorded, but the
// notice says that it does not apply (not "it waits for more approvals").
func TestApproveGuarded(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	e.f.guarded = true
	notice := e.apply(e.req("POST", "/changes/chg_1/approve", url.Values{}, nil))
	if !strings.Contains(notice, "does not apply") || !strings.Contains(notice, "managed by a file") ||
		strings.Contains(notice, "more approvals") {
		t.Fatalf("notice: %q", notice)
	}
}

func (f *fake) ApprovalAttestation(context.Context) (*apiv1.Document, error) {
	if !f.approvalCode {
		return nil, nil
	}
	return &apiv1.Document{Id: "doc_a", Type: "device-approval", Title: "Approvals", Text: "I compared the code.",
		Hash: []byte{0xaa}}, nil
}

// TestApproveWithCode (plan 47 §7.5): with a required attestation device-approval, the approval of a device needs the
// code that the approver typed; the operation has it and the hash of the attestation.
func TestApproveWithCode(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	e.f.approvalCode = true
	if w := e.req("POST", "/devices/dev_phone/approve", url.Values{}, nil); !strings.Contains(w.Header().Get("Location"),
		"nothing+changed") {
		t.Fatalf("without the code: %s", w.Header().Get("Location"))
	}
	// S-237: the normal form of the code (upper case, the dash).
	e.apply(e.req("POST", "/devices/dev_phone/approve", url.Values{"code": {"7k3m q2xa"}}, nil))
	op := e.f.lastOp().GetApproveDevice()
	if op.GetDeviceId() != "dev_phone" || op.GetVerificationCode() != "7K3M-Q2XA" || string(op.GetAttestationHash()) != "\xaa" {
		t.Fatalf("the operation: %v", e.f.lastOp())
	}
}
