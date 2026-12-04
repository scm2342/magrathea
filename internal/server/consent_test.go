package server

import (
	"context"
	"encoding/hex"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/slackhq/nebula/cert"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/pki"
)

// TestBundleDocuments (plan 47 §4.3): after a PutDocument, the configuration bundle of each device of a user names the
// document that waits (without its text); the bundle of the node does not.
func TestBundleDocuments(t *testing.T) {
	e := newEnv(t, time.Second)
	ctx := context.Background()
	if err := e.srv.ReportVersion(ctx, nil); err != nil {
		t.Fatal(err)
	}
	laptop := e.enroll(e.net.OwnerToken, "laptop")
	snap, err := e.srv.config(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if d := snap.bundles[laptop.id].GetDocuments(); len(d) != 0 {
		t.Fatalf("documents before the first one: %v", d)
	}
	id, _ := ids.New(ids.Document, time.Now())
	if res := e.changeSet(laptop, &raftv1.Operation{Op: &raftv1.Operation_PutDocument{PutDocument: &raftv1.PutDocument{
		DocumentId: id, Type: "terms", Title: "Terms", Text: "Rules.", Target: "network"}}}); res.Reason != "" {
		t.Fatal(res.Reason)
	}
	if snap, err = e.srv.config(ctx); err != nil {
		t.Fatal(err)
	}
	d := snap.bundles[laptop.id].GetDocuments()
	if len(d) != 1 || d[0].GetDocumentId() != id || d[0].GetTitle() != "Terms" || len(d[0].GetHash()) != 32 {
		t.Fatalf("the documents of the laptop: %v", d)
	}
	if n := snap.bundles[e.net.NodeID].GetDocuments(); len(n) != 0 {
		t.Errorf("the documents of the node: %v", n)
	}
}

// TestRestrictedBlocklist (S-111, SR-2026-12-04b): the step of the gate has the time of the hour of the freshness
// statement, and the leader applies it later. A certificate with all groups that the device renewed in between is on
// the blocklist too; the new certificate with only mg:restricted is not.
func TestRestrictedBlocklist(t *testing.T) {
	e := newEnv(t, time.Second)
	ctx := context.Background()
	if err := e.srv.ReportVersion(ctx, nil); err != nil {
		t.Fatal(err)
	}
	laptop := e.enroll(e.net.OwnerToken, "laptop")
	if _, err := laptop.client.Renew(ctx, connect.NewRequest(&apiv1.RenewRequest{Operational: true})); err != nil {
		t.Fatal(err)
	}
	if _, err := e.srv.replicate(ctx, e.srv.issueLog()); err != nil {
		t.Fatal(err)
	}
	// The restriction "began" just before the newest certificate: the hour of the step, applied after the renewal.
	if _, err := e.state.Exec(`UPDATE devices SET consent_restricted_ms = (SELECT max(not_before_ms) FROM issued_certs
		WHERE device_id = ?) + ? - 1000 WHERE id = ?`, laptop.id, pki.ClockTolerance.Milliseconds(), laptop.id); err != nil {
		t.Fatal(err)
	}
	full, err := column(ctx, e.state, `SELECT hex(fingerprint) FROM issued_certs WHERE device_id = ? AND kind = 'operational'`, laptop.id)
	if err != nil || len(full) == 0 {
		t.Fatalf("operational certificates: %v %v", full, err)
	}
	blocked := func() []string {
		bl, err := e.srv.blocklist(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, fp := range bl {
			out = append(out, strings.ToUpper(hex.EncodeToString(fp)))
		}
		return out
	}
	for _, fp := range full {
		if !slices.Contains(blocked(), fp) {
			t.Errorf("the certificate %s with all groups of a restricted device is not on the blocklist", fp)
		}
	}
	r, err := laptop.client.Renew(ctx, connect.NewRequest(&apiv1.RenewRequest{Operational: true}))
	if err != nil {
		t.Fatal(err)
	}
	c, _, err := cert.UnmarshalCertificateFromPEM(r.Msg.GetCerts().GetOperationalCert())
	if err != nil || !slices.Equal(c.Groups(), []string{"mg:restricted"}) {
		t.Fatalf("the certificate of the restricted device: %v %v", c, err)
	}
	fp, _ := c.Fingerprint()
	if slices.Contains(blocked(), strings.ToUpper(fp)) {
		t.Error("the certificate with only mg:restricted is on the blocklist")
	}
}

// TestGetDocumentAccess (S-124, SR-2026-12-04b): a user without a reading role gets only the documents of the own
// device (a document of another group: not found); a reading role gets each document.
func TestGetDocumentAccess(t *testing.T) {
	e := newEnv(t, time.Second)
	ctx := context.Background()
	if err := e.srv.ReportVersion(ctx, nil); err != nil {
		t.Fatal(err)
	}
	laptop := e.enroll(e.net.OwnerToken, "laptop")
	gid, _ := ids.New(ids.Group, time.Now())
	bob, _ := ids.New(ids.User, time.Now())
	doc, _ := ids.New(ids.Document, time.Now())
	if res := e.changeSet(laptop, &raftv1.Operation{Op: &raftv1.Operation_CreateGroup{CreateGroup: &raftv1.CreateGroup{Id: gid,
		Name: "staff"}}}, &raftv1.Operation{Op: &raftv1.Operation_CreateUser{CreateUser: &raftv1.CreateUser{Id: bob, Login: "bob",
		DisplayName: "bob"}}}, &raftv1.Operation{Op: &raftv1.Operation_PutDocument{PutDocument: &raftv1.PutDocument{
		DocumentId: doc, Type: "terms", Title: "Staff rules", Text: "Rules.", Target: "group:staff"}}}); res.Reason != "" {
		t.Fatal(res.Reason)
	}
	var owner string
	if err := e.state.QueryRow(`SELECT owner_user_id FROM devices WHERE id = ?`, laptop.id).Scan(&owner); err != nil {
		t.Fatal(err)
	}
	as := func(user string) context.Context {
		return context.WithValue(context.WithValue(ctx, deviceKey{}, &device{id: laptop.id}), sessionKey{},
			&signv1.Session{UserId: user, DeviceId: laptop.id, ExpiresMs: time.Now().Add(time.Hour).UnixMilli()})
	}
	a := &adminService{e.srv}
	if _, err := a.GetDocument(as(bob), connect.NewRequest(&apiv1.GetDocumentRequest{DocumentId: doc})); connect.CodeOf(err) != connect.CodeNotFound {
		t.Errorf("a user without a role and outside the group: %v", err)
	}
	if r, err := a.GetDocument(as(owner), connect.NewRequest(&apiv1.GetDocumentRequest{DocumentId: doc})); err != nil ||
		r.Msg.GetDocument().GetTitle() != "Staff rules" {
		t.Errorf("the owner: %v %v", r, err)
	}
	// S-130: the view of the admins needs a reading role.
	if _, err := a.ListDocuments(as(bob), connect.NewRequest(&apiv1.ListDocumentsRequest{})); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("ListDocuments without a role: %v", err)
	}
	if _, err := a.GetDocumentStatus(as(bob), connect.NewRequest(&apiv1.GetDocumentStatusRequest{DocumentId: doc})); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("GetDocumentStatus without a role: %v", err)
	}
}
