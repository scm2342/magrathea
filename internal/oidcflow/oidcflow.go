// Package oidcflow runs the frontend part of an OIDC login or enrollment (release 0.21, plan 32 §3): the loopback
// flow (a listener on 127.0.0.1 with a random port gets the redirect of the browser) or the device grant (the user
// types a code on another device; the frontend asks the node until the user confirmed it). The node does the rest.
package oidcflow

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"html"
	"net"
	"net/http"
	"net/url"
	"sync"
	"time"

	"connectrpc.com/connect"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
)

// CallbackPath is the path of the loopback redirect (plan 32 §3).
const CallbackPath = "/oidc/callback"

// Options are the options of a flow.
type Options struct {
	Device bool // the device grant; else the loopback flow
	// Web: the redirect URI of the edge (release 0.22): Open gets the link (for a browser on any device), and the
	// frontend asks the node until the browser came back.
	Web bool
	// Open opens the authorization URL in a browser (the loopback flow); it can only print it.
	Open func(url string) error
	// Show shows the user code of the device grant.
	Show func(userCode, uri, uriComplete string)
	// OnSuccess runs after the completion in the handler of the redirect, before the answer to the browser;
	// Redirect, when set, is the page of the answer (a redirect).
	OnSuccess func() error
	Redirect  string
}

// Begin asks the node for the login with the flow (loopback, device or web); port is the port of the loopback listener.
type Begin func(ctx context.Context, flow string, port uint32) (*apiv1.BeginOidcLoginResponse, error)

// Complete gives the node the redirect (state, code, error), or asks for the device grant (all empty). pending: the
// user did not confirm the code yet.
type Complete func(ctx context.Context, challenge *apiv1.BeginOidcLoginResponse, state, code, errText string) (pending bool, err error)

// transient reports whether a failed poll of the device or web flow did not reach the node (no connection, a
// timeout), while the caller's context is still valid: the flow asks again until the login expires.
func transient(ctx context.Context, err error) bool {
	if ctx.Err() != nil {
		return false
	}
	switch connect.CodeOf(err) {
	case connect.CodeUnavailable, connect.CodeDeadlineExceeded:
		return true
	}
	return false
}

// Run runs the flow.
func Run(ctx context.Context, o Options, begin Begin, complete Complete) error {
	if o.Device || o.Web {
		flow := map[bool]string{true: "web", false: "device"}[o.Web]
		b, err := begin(ctx, flow, 0)
		if err != nil {
			return err
		}
		if o.Web && o.Open != nil {
			if err := o.Open(b.GetAuthorizationUrl()); err != nil {
				return err
			}
		}
		if o.Device && o.Show != nil {
			o.Show(b.GetUserCode(), b.GetVerificationUri(), b.GetVerificationUriComplete())
		}
		interval := time.Duration(max(b.GetIntervalMs(), 1000)) * time.Millisecond
		for {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(interval):
			}
			if time.Now().UnixMilli() > b.GetExpiresMs() {
				return errors.New("the user code expired; start again")
			}
			pending, err := complete(ctx, b, "", "", "")
			if err != nil && transient(ctx, err) {
				// The poll did not reach the node (an app in the background while the browser shows the IdP: Android
				// freezes it or cuts its network, the dial times out). The login is still valid: ask again.
				continue
			}
			if err != nil || !pending {
				return err
			}
		}
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer l.Close()
	b, err := begin(ctx, "loopback", uint32(l.Addr().(*net.TCPAddr).Port))
	if err != nil {
		return err
	}
	// The handler completes the login and shows the result in the browser; only the first redirect with the state of
	// this login counts (S-60: a local process that sends a request first does not use the login up).
	want := ""
	if u, err := url.Parse(b.GetAuthorizationUrl()); err == nil {
		want = u.Query().Get("state")
	}
	done := make(chan error, 1)
	var once sync.Once
	srv := &http.Server{ReadHeaderTimeout: 10 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != CallbackPath {
			http.NotFound(w, r)
			return
		}
		if want != "" && subtle.ConstantTimeCompare([]byte(r.URL.Query().Get("state")), []byte(want)) != 1 {
			http.NotFound(w, r) // S-137 (SR-2026-12-05): no sign of Magrathea for another app of the device
			return
		}
		first := false
		once.Do(func() { first = true })
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if !first {
			fmt.Fprint(w, "<p>Magrathea: this login is used already. You can close this page.</p>")
			return
		}
		q := r.URL.Query()
		_, err := complete(ctx, b, q.Get("state"), q.Get("code"), q.Get("error"))
		if err == nil && o.OnSuccess != nil {
			err = o.OnSuccess()
		}
		switch {
		case err == nil && o.Redirect != "":
			http.Redirect(w, r, o.Redirect, http.StatusSeeOther)
		case err == nil:
			fmt.Fprint(w, "<p>Magrathea: the login is complete. You can close this page.</p>")
		default:
			fmt.Fprintf(w, "<p>Magrathea: the login failed: %s</p>", html.EscapeString(err.Error()))
			if o.Redirect != "" {
				fmt.Fprintf(w, `<p><a href="%s">Back to Magrathea</a></p>`, html.EscapeString(o.Redirect))
			}
		}
		done <- err
	})}
	go func() { _ = srv.Serve(l) }()
	defer srv.Close()
	if o.Open != nil {
		if err := o.Open(b.GetAuthorizationUrl()); err != nil {
			return err
		}
	}
	wait, cancel := context.WithDeadline(ctx, time.UnixMilli(b.GetExpiresMs()))
	defer cancel()
	select {
	case <-wait.Done():
		return errors.New("no answer of the browser; start again")
	case err := <-done:
		return err
	}
}
