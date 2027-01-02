package server

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/fsm"
)

// TestNodeKeyProtection (plan 57 step i): the version report carries how the signer of the node keeps the wrapping
// key of its keys (Config.KeyProtection), a change is reported again, and the list of the nodes shows it and warns
// for a wrapping key in a file (OpenBSD and FreeBSD: root and a copy of the disk have the keys) and for plain key
// files.
func TestNodeKeyProtection(t *testing.T) {
	e := newEnv(t, 300*time.Millisecond)
	ctx := context.Background()
	laptop := e.enroll(e.net.OwnerToken, "laptop")
	var user string
	if err := e.state.QueryRow(`SELECT owner_user_id FROM devices WHERE id = ?`, laptop.id).Scan(&user); err != nil {
		t.Fatal(err)
	}
	sctx := context.WithValue(ctx, sessionKey{}, &signv1.Session{UserId: user, ExpiresMs: time.Now().Add(time.Hour).UnixMilli()})
	list := func() *apiv1.ListNodesResponse {
		t.Helper()
		r, err := (&adminService{e.srv}).ListNodes(sctx, connect.NewRequest(&apiv1.ListNodesRequest{}))
		if err != nil {
			t.Fatal(err)
		}
		return r.Msg
	}
	for _, c := range []struct{ protection, warning string }{
		// Plan 69 §3.6: the texts name the keys of the node (the signer and the server process), not only the signer.
		{"file", "the keys of n1 have their wrapping keys in files"},
		{"none", "the keys of n1 are plain files"},
		{"credential", ""},
		{"host", "the wrapping keys of the keys of n1 are sealed only with the host key"}, // S-366
	} {
		e.srv.cfg.KeyProtection = func(context.Context) (string, error) { return c.protection, nil }
		if err := e.srv.ReportVersion(ctx, nil); err != nil {
			t.Fatal(err)
		}
		r := list()
		if len(r.GetNodes()) != 1 || r.GetNodes()[0].GetKeyProtection() != c.protection {
			t.Fatalf("%s: the nodes %v", c.protection, r.GetNodes())
		}
		w := strings.Join(r.GetWarnings(), "\n")
		switch {
		case c.warning == "" && (strings.Contains(w, "wrapping key") || strings.Contains(w, "plain files")):
			t.Errorf("%s: a warning: %q", c.protection, w)
		case c.warning != "" && !strings.Contains(w, c.warning):
			t.Errorf("%s: no warning %q in %q", c.protection, c.warning, w)
		}
	}
}

// heldRaft holds the first entry until release is closed.
type heldRaft struct {
	Raft
	n             atomic.Int32
	held, release chan struct{}
}

func (r *heldRaft) Apply(ctx context.Context, entry []byte) (fsm.Result, error) {
	if r.n.Add(1) == 1 {
		close(r.held)
		<-r.release
	}
	return r.Raft.Apply(ctx, entry)
}

// TestReportVersionOrder: the report of SignEntitlements (S-692) and the report loop run in two goroutines. A report
// that read its values before the key protection changed does not replace the newer report (the level B test of OpenBSD
// for release 0.60: the node was without its key protection until the next report, 5 minutes later).
func TestReportVersionOrder(t *testing.T) {
	e := newEnv(t, 0)
	ctx := context.Background()
	if err := e.srv.ReportVersion(ctx, nil); err != nil {
		t.Fatal(err)
	}
	var protection atomic.Value
	protection.Store("none")
	e.srv.cfg.KeyProtection = func(context.Context) (string, error) { return protection.Load().(string), nil }
	held := &heldRaft{Raft: e.srv.cfg.Raft, held: make(chan struct{}), release: make(chan struct{})}
	e.srv.cfg.Raft = held
	older, newer := make(chan error, 1), make(chan error, 1)
	go func() {
		_, err := e.srv.reportVersion(ctx, nil, true)
		older <- err
	}()
	<-held.held
	protection.Store("file")
	go func() { newer <- e.srv.ReportVersion(ctx, nil) }()
	select {
	case err := <-newer: // the newer report did not wait for the older one
		newer <- err
	case <-time.After(300 * time.Millisecond):
	}
	close(held.release)
	for _, c := range []chan error{older, newer} {
		if err := <-c; err != nil {
			t.Fatal(err)
		}
	}
	var got string
	if err := e.state.QueryRow(`SELECT key_protection FROM node_versions`).Scan(&got); err != nil || got != "file" {
		t.Errorf("the key protection in the state: %q %v, want file", got, err)
	}
}
