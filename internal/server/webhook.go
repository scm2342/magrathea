package server

// The sender of the webhook (release 0.33, plan 41 §2.3, ADR-0068, ADR-0070 P-05, P-06, P-10). One credential node at a
// time (the lease of WebhookStep) opens the secret with the credential key and sends the waiting events of the
// state: the events of one kind in one post with a count (P-05), signed with HMAC-SHA-256 of the secret. A post that
// fails is sent again with a backoff; after 1 hour its events are "failed" (a log entry and a metric). The receiver
// address is checked at each connection: no loopback, link-local, unspecified, multicast or own address; no
// redirect, no proxy, the web PKI only, 10 s, at most 4 KiB of the answer, which is never shown (P-10).

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/credential"
	"github.com/scm2342/magrathea/internal/fsm"
)

const (
	webhookEvery       = 5 * time.Second
	webhookGiveUp      = time.Hour
	webhookLeaseRenew  = 2 * time.Minute
	webhookMaxBackoff  = 10 * time.Minute
	webhookTimeout     = 10 * time.Second
	webhookMaxAnswer   = 4 << 10
	webhookBatch       = 200
	webhookAlertRepeat = time.Hour // a node-local alert of one kind and object at most once in this time
	// WebhookSignatureHeader has "sha256=" and the HMAC-SHA-256 of the body with the secret (hex).
	WebhookSignatureHeader = "Magrathea-Signature"
)

// webhookState is the memory of the sender on this node.
type webhookState struct {
	mu      sync.Mutex
	last    time.Time
	retry   map[string]time.Time     // kind: the next try after a failure
	backoff map[string]time.Duration // kind: the current backoff
	alerts  map[string]time.Time     // kind and object: the last RecordAlert of this node
	// Only for the tests: the roots of the TLS of the receiver, and loopback receivers.
	roots         *x509.CertPool
	allowLoopback bool
	dialTo        string // the address of the receiver instead of the address of its name
}

// webhookBody is the JSON of one post (ADR-0068).
type webhookBody struct {
	ID      string              `json:"id"`     // the ID of the first event
	Events  []string            `json:"events"` // all event IDs of the post (a receiver removes the duplicates)
	Kind    string              `json:"kind"`
	Count   int                 `json:"count"`
	Time    string              `json:"time"` // RFC 3339, the newest event
	Network string              `json:"network"`
	Node    string              `json:"node"` // the sender, or the node that saw the alert
	Objects []fsm.WebhookObject `json:"objects"`
	Text    string              `json:"text"` // one line for a chat: fixed words and IDs (P-05)
}

// webhookText is the line for a chat: fixed words and the count; the network name cleaned (P-05).
func webhookText(network, kind string, count int) string {
	n := cleanChatName(network)
	plural := count != 1
	one := func(s, p string) string {
		if plural {
			return fmt.Sprintf("%d %s", count, p)
		}
		return "1 " + s
	}
	var what string
	switch kind {
	case fsm.EventDevicePending:
		what = one("device waits", "devices wait") + " for an approval"
	case fsm.EventChangeProposed:
		what = one("change set waits", "change sets wait") + " for an approval"
	case fsm.EventAccessRequested:
		what = one("access request waits", "access requests wait")
	case fsm.EventScimHeld:
		what = "the SCIM brake holds " + one("deactivation", "deactivations")
	case fsm.EventUnloggedCert:
		what = "alert: " + one("certificate", "certificates") + " not in an issue log"
	case fsm.EventLogDiverged:
		what = "alert: a server node refuses a log that differs"
	case fsm.EventOldVoter:
		what = "alert: a server node is an old voter"
	case fsm.EventSignerRefused:
		what = "alert: a signer refuses to sign"
	case fsm.EventConfigRollback:
		what = "alert: " + one("device", "devices") + " rolled back the configuration"
	default:
		what = one("event", "events")
	}
	return "Magrathea " + n + ": " + what
}

// cleanChatName keeps letters, digits and . _ - of a name, at most 32 characters: no markup of a chat, no link.
func cleanChatName(s string) string {
	var b strings.Builder
	for _, r := range s {
		if b.Len() >= 32 {
			break
		}
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '_', r == '-':
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return "-"
	}
	return b.String()
}

// WebhookSignature is the value of WebhookSignatureHeader for a body.
func WebhookSignature(secret, body []byte) string {
	m := hmac.New(sha256.New, secret)
	m.Write(body)
	return "sha256=" + hex.EncodeToString(m.Sum(nil))
}

// webhookClient is the HTTP client of the sender (P-10).
func (s *Server) webhookClient() *http.Client {
	st := &s.webhook
	st.mu.Lock()
	roots, loopback, dialTo := st.roots, st.allowLoopback, st.dialTo
	st.mu.Unlock()
	d := &net.Dialer{Timeout: webhookTimeout, Control: func(_, address string, _ syscall.RawConn) error {
		ap, err := netip.ParseAddrPort(address)
		if err != nil {
			return err
		}
		a := ap.Addr().Unmap()
		if loopback && a.IsLoopback() {
			return nil
		}
		if !fsm.WebhookAddrPermitted(a) || ownAddr(a) {
			return fmt.Errorf("webhook: the receiver address %s is not permitted (loopback, link-local, multicast, "+
				"unspecified or an address of this node)", a)
		}
		return nil
	}}
	dial := d.DialContext
	if dialTo != "" {
		dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
			return d.DialContext(ctx, network, dialTo)
		}
	}
	tr := &http.Transport{Proxy: nil, DialContext: dial, TLSHandshakeTimeout: webhookTimeout,
		ResponseHeaderTimeout: webhookTimeout, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots},
		ForceAttemptHTTP2: true, MaxIdleConns: 1}
	return &http.Client{Transport: tr, Timeout: webhookTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// ownAddr reports whether a is an address of this host.
func ownAddr(a netip.Addr) bool {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return true // without the list: refuse
	}
	for _, x := range addrs {
		if p, err := netip.ParsePrefix(x.String()); err == nil && p.Addr().Unmap() == a {
			return true
		}
	}
	return false
}

// WebhookStep is one step of the sender (servernode calls it often; it acts once in webhookEvery). leader: this node
// is the Raft leader; a credential node that is not the leader takes the lease only after it was free for a lease.
func (s *Server) WebhookStep(ctx context.Context, leader bool) error {
	pub, priv := s.credentialKey()
	if pub == nil || priv == nil {
		return nil
	}
	now := s.cfg.Now()
	st := &s.webhook
	st.mu.Lock()
	if now.Sub(st.last) < webhookEvery {
		st.mu.Unlock()
		return nil
	}
	st.last = now
	if st.retry == nil {
		st.retry, st.backoff = map[string]time.Time{}, map[string]time.Duration{}
	}
	st.mu.Unlock()
	n, err := s.network(ctx)
	if err != nil {
		return err
	}
	w, ok, err := fsm.LoadWebhook(ctx, s.cfg.State, n.id)
	if err != nil || !ok {
		return err
	}
	events, err := fsm.WaitingWebhookEvents(ctx, s.cfg.State, n.id, webhookBatch)
	if err != nil || len(events) == 0 {
		return err
	}
	holder, until, err := fsm.WebhookHolder(ctx, s.cfg.State, n.id)
	if err != nil {
		return err
	}
	nowMs := now.UnixMilli()
	switch {
	case holder == s.cfg.NodeID && until-nowMs > webhookLeaseRenew.Milliseconds():
	case holder == s.cfg.NodeID, holder == "" && leader, until < nowMs && leader, until < nowMs-fsm.WebhookLease:
		if err := s.webhookCommit(ctx, now, nil, nil); err != nil {
			return err // another node has the lease, or no quorum
		}
	default:
		return nil
	}
	secret, err := credential.OpenBytes(pub, priv, w.SealedSecret)
	if err != nil {
		s.metrics.webhooks.WithLabelValues("secret").Inc()
		return fmt.Errorf("webhook: the secret does not open with the credential key (set the webhook again): %w", err)
	}
	target, err := openWebhookURL(pub, priv, w)
	if err != nil {
		s.metrics.webhooks.WithLabelValues("secret").Inc()
		return err
	}
	byKind := map[string][]fsm.WebhookEventRow{}
	var kinds []string
	for _, e := range events {
		if _, ok := byKind[e.Kind]; !ok {
			kinds = append(kinds, e.Kind)
		}
		byKind[e.Kind] = append(byKind[e.Kind], e)
	}
	sort.Strings(kinds)
	var delivered, failed []string
	client := s.webhookClient()
	defer client.CloseIdleConnections()
	// S-83: the kinds are posted at the same time, so that a slow receiver delays the step (in the main loop of the
	// node) by about one post, not by one post for each kind.
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, kind := range kinds {
		group := byKind[kind]
		st.mu.Lock()
		wait := now.Before(st.retry[kind])
		st.mu.Unlock()
		giveUp := func() {
			mu.Lock()
			defer mu.Unlock()
			for _, e := range group {
				if nowMs-e.TimeMs > webhookGiveUp.Milliseconds() {
					failed = append(failed, e.ID)
				}
			}
		}
		if wait {
			giveUp()
			continue
		}
		wg.Go(func() {
			err := s.postWebhook(ctx, client, target, secret, n.name, kind, group)
			st.mu.Lock()
			if err == nil {
				delete(st.retry, kind)
				delete(st.backoff, kind)
			} else {
				b := min(max(2*st.backoff[kind], 10*time.Second), webhookMaxBackoff)
				st.backoff[kind], st.retry[kind] = b, now.Add(b)
			}
			st.mu.Unlock()
			if err == nil {
				s.metrics.webhooks.WithLabelValues("ok").Inc()
				mu.Lock()
				for _, e := range group {
					delivered = append(delivered, e.ID)
				}
				mu.Unlock()
				return
			}
			s.metrics.webhooks.WithLabelValues("error").Inc()
			s.log.Warn("webhook: the post failed; it is sent again", "kind", kind, "events", len(group), "error", err)
			giveUp()
		})
	}
	wg.Wait()
	if len(failed) > 0 {
		s.metrics.webhooks.WithLabelValues("failed").Add(float64(len(failed)))
		s.log.Error("webhook: no delivery in 1 hour; the events are failed", "events", len(failed))
	}
	if len(delivered)+len(failed) == 0 {
		return nil
	}
	return s.webhookCommit(ctx, s.cfg.Now(), delivered, failed)
}

// webhookCommit takes or renews the lease and records the deliveries.
func (s *Server) webhookCommit(ctx context.Context, now time.Time, delivered, failed []string) error {
	entry, err := nodeCommand(s.signer, s.cfg.NodeID, raftv1.CommandType_COMMAND_TYPE_WEBHOOK_STEP,
		&raftv1.WebhookStep{TimeMs: now.UnixMilli(), UntilMs: now.UnixMilli() + fsm.WebhookLease,
			Delivered: delivered, Failed: failed})
	if err != nil {
		return err
	}
	return s.apply(ctx, entry)
}

// openWebhookURL opens the sealed full URL (S-72) and checks that it is HTTPS with the origin of the state (the address
// rule of the state machine checked that origin).
func openWebhookURL(pub, priv *[32]byte, w *fsm.Webhook) (string, error) {
	raw, err := credential.OpenBytes(pub, priv, w.SealedURL)
	if err != nil {
		return "", fmt.Errorf("webhook: the URL does not open with the credential key (set the webhook again): %w", err)
	}
	u, err := url.Parse(string(raw))
	if err != nil || u.Scheme != "https" || u.User != nil || !strings.EqualFold(u.Scheme+"://"+u.Host, w.URL) {
		return "", errors.New("webhook: the sealed URL does not have the origin of the state (set the webhook again)")
	}
	return u.String(), nil
}

// postWebhook sends one post for the events of one kind.
func (s *Server) postWebhook(ctx context.Context, client *http.Client, target string, secret []byte, network, kind string,
	group []fsm.WebhookEventRow) error {
	b := webhookBody{ID: group[0].ID, Kind: kind, Count: len(group), Network: cleanChatName(network),
		Node: s.cfg.NodeID, Text: webhookText(network, kind, len(group)), Objects: []fsm.WebhookObject{}}
	newest := int64(0)
	for _, e := range group {
		b.Events = append(b.Events, e.ID)
		newest = max(newest, e.TimeMs)
		if e.NodeID != "" {
			b.Node = e.NodeID
		}
		if len(b.Objects) < 20 {
			b.Objects = append(b.Objects, e.Objects...)
		}
	}
	b.Time = time.UnixMilli(newest).UTC().Format(time.RFC3339)
	body, err := json.Marshal(b)
	if err != nil {
		return err
	}
	cctx, cancel := context.WithTimeout(ctx, webhookTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(cctx, http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(WebhookSignatureHeader, WebhookSignature(secret, body))
	req.Header.Set("Magrathea-Event", kind)
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, webhookMaxAnswer)) // never shown (P-10)
	_ = resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("the receiver answered %d", resp.StatusCode)
	}
	return nil
}

// RecordAlert sends an alert that this node saw to the state (a webhook event; RecordAlert of the state machine): at
// most once an hour for one kind and object; best effort (no quorum: no event).
func (s *Server) RecordAlert(ctx context.Context, kind, objectID string) {
	now := s.cfg.Now()
	st := &s.webhook
	key := kind + "\x00" + objectID
	st.mu.Lock()
	if st.alerts == nil {
		st.alerts = map[string]time.Time{}
	}
	if t, ok := st.alerts[key]; ok && now.Sub(t) < webhookAlertRepeat {
		st.mu.Unlock()
		return
	}
	st.alerts[key] = now
	st.mu.Unlock()
	entry, err := nodeCommand(s.signer, s.cfg.NodeID, raftv1.CommandType_COMMAND_TYPE_RECORD_ALERT,
		&raftv1.RecordAlert{Kind: kind, TimeMs: now.UnixMilli(), ObjectId: objectID})
	if err == nil {
		err = s.apply(ctx, entry)
	}
	if err != nil {
		s.log.Warn("webhook: the alert did not reach the state", "kind", kind, "error", err)
	}
}

// GetWebhook shows the webhook of the network (never the secret) and its waiting events.
func (a *adminService) GetWebhook(ctx context.Context, _ *connect.Request[apiv1.GetWebhookRequest]) (*connect.Response[apiv1.GetWebhookResponse], error) {
	s := a.s
	if _, err := s.caller(ctx, adminRoles); err != nil {
		return nil, err
	}
	n, err := s.network(ctx)
	if err != nil {
		return nil, err
	}
	resp := &apiv1.GetWebhookResponse{}
	w, ok, err := fsm.LoadWebhook(ctx, s.cfg.State, n.id)
	if err != nil {
		return nil, err
	}
	if !ok {
		return connect.NewResponse(resp), nil
	}
	resp.Url, resp.Events, resp.SetMs = w.URL, w.Events, w.SetMs
	var last *int64
	if err := s.cfg.State.QueryRowContext(ctx, `SELECT
			(SELECT count(*) FROM webhook_events WHERE network_id = ?1 AND state = 'waiting'),
			(SELECT count(*) FROM webhook_events WHERE network_id = ?1 AND state = 'failed'),
			(SELECT max(done_ms) FROM webhook_events WHERE network_id = ?1 AND state = 'delivered')`, n.id).
		Scan(&resp.Waiting, &resp.Failed, &last); err != nil {
		return nil, err
	}
	if last != nil {
		resp.LastDeliveredMs = *last
	}
	if holder, until, err := fsm.WebhookHolder(ctx, s.cfg.State, n.id); err != nil {
		return nil, err
	} else if until >= s.cfg.Now().UnixMilli() {
		resp.Sender = holder
	}
	return connect.NewResponse(resp), nil
}
