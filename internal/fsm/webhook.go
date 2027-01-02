package fsm

// The webhook of the network (release 0.33, plan 41 §2.3, ADR-0068, ADR-0070 P-05, P-06, P-10). An owner sets it
// (operation 77, high): an HTTPS URL, the kinds of the events, and a secret that the frontend sealed to the
// credential key. The state machine makes an event row for each event of a subscribed kind, in the same entry as the
// event; one credential node at a time (the lease of WebhookStep) sends them and records their delivery. The IDs
// come from the index of the entry, so that each node has the same rows.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"slices"
	"strings"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/egress"
	"github.com/scm2342/magrathea/internal/hookevent"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/textsafe"
	"google.golang.org/protobuf/proto"
)

// The kinds of the webhook events (internal/hookevent).
const (
	EventDevicePending   = hookevent.DevicePending
	EventChangeProposed  = hookevent.ChangeProposed
	EventAccessRequested = hookevent.AccessRequested
	EventScimHeld        = hookevent.ScimHeld
	EventUnloggedCert    = hookevent.UnloggedCert
	EventLogDiverged     = hookevent.LogDiverged
	EventOldVoter        = hookevent.OldVoter
	EventSignerRefused   = hookevent.SignerRefused
	EventReportsMissing  = hookevent.ReportsMissing
	EventConfigRollback  = hookevent.ConfigRollback
	// EventConsentRestricted: the gate of the documents restricted devices (S-116).
	EventConsentRestricted = hookevent.ConsentRestricted
	EventRoleLapsed        = hookevent.RoleLapsed
	// S-567: the network access limit (plan 68).
	EventLimitLonger = hookevent.LimitLonger
	EventIdpAuthTime = hookevent.IdpAuthTime
	// EventIdentityLimit: the identity of the caller waits for the limit (ADR-0104 item 9).
	EventIdentityLimit = hookevent.IdentityLimit
)

const (
	WebhookLease            = 5 * 60 * 1000       // ms: the longest lease of the sender
	webhookKeepMs           = 24 * 60 * 60 * 1000 // delivered and failed events stay one day
	webhookKeepWaitingMs    = 7 * webhookKeepMs   // waiting events without a sender stay one week
	maxWebhookURL           = 2048
	maxWebhookSecret        = 1024
	maxWebhookStepIDs       = 1000
	maxWebhookObjectName    = 64
	maxWebhookObjects       = 20
	maxRecordAlertObjectLen = 64
)

// WebhookKinds are all kinds, sorted.
var WebhookKinds = hookevent.Kinds

// webhookKindGate is the gate of each kind that came after release 0.33 (the operation SetWebhook): a new kind needs a
// new entry (S-145).
var webhookKindGate = map[string]string{EventConsentRestricted: FeatureFixes035,
	EventBackupTargetPending: featureBackupEvents, EventBackupTargetActive: featureBackupEvents,
	EventBackupTargetCancelled: featureBackupEvents, EventBackupDisabled: featureBackupEvents,
	EventBackupFailed: featureBackupEvents, EventBackupStale: featureBackupEvents, EventBackupMissing: featureBackupEvents,
	EventApprovalsLoweringPending: featureApprovals, EventApprovalsLoweringActive: featureApprovals,
	EventApprovalsLoweringCancelled: featureApprovals, EventRoleLapsed: featureRoleAttestation,
	EventReportsMissing: FeatureReportRead, EventLimitLonger: featureSessionLimit, EventIdpAuthTime: featureSessionLimit,
	EventIdentityLimit: FeatureFixes060, EventGatekeeperEnded: featureGatekeeper,
	EventGatekeeperRestricted: featureGatekeeper, EventGatekeeperReleased: featureGatekeeper,
	EventGatekeeperBrake: featureGatekeeper, EventGatekeeperExpiring: featureGatekeeper,
	EventGatekeeperPaused: featureGatekeeper, EventGatekeeperExemptionRepeated: featureGatekeeper}

// alertKinds are the kinds of RecordAlert.
var alertKinds = []string{EventConfigRollback, EventLogDiverged, EventOldVoter, EventSignerRefused, EventBackupStale,
	EventReportsMissing, EventLimitLonger, EventIdpAuthTime, EventIdentityLimit}

// WebhookObject is an object of an event: its type, ID and name. A name that a person chose without a check (the
// claimed name of an access request) has Verified false (P-05).
type WebhookObject struct {
	Type     string `json:"type"`
	ID       string `json:"id"`
	Name     string `json:"name,omitempty"`
	Verified bool   `json:"verified"`
}

// checkWebhookURL checks the URL in the state: HTTPS, a host, no user information, no fragment; a literal address
// must not be loopback, link-local, unspecified or multicast. (The sender checks the address of each connection
// again, after DNS: P-10.)
func checkWebhookURL(raw string) error {
	if len(raw) > maxWebhookURL {
		return reject("webhook URL: longer than %d bytes", maxWebhookURL)
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" || u.Opaque != "" ||
		(u.Path != "" && u.Path != "/") || u.RawQuery != "" {
		return reject("webhook URL %q: the origin https://host[:port], without a path, user information and fragment "+
			"(the full URL is sealed, S-72)", raw)
	}
	if a, err := netip.ParseAddr(strings.Trim(u.Hostname(), "[]")); err == nil && !WebhookAddrPermitted(a) {
		return reject("webhook URL: the address %s is loopback, link-local, unspecified or multicast", a)
	}
	return nil
}

// WebhookAddrPermitted is the rule of the receiver address (ADR-0068, P-10): not loopback, link-local (unicast or
// multicast), unspecified or multicast, also as an IPv4 address in IPv6. Private ranges are permitted (question 292).
func WebhookAddrPermitted(a netip.Addr) bool { return egress.AddrPermitted(a) }

// setWebhook is operation 77 (high, an owner).
func (c *changeSet) setWebhook(ctx context.Context, o *raftv1.SetWebhook) error {
	if err := c.require(rolesRBAC, "SetWebhook"); err != nil {
		return err
	}
	if o.GetRemove() {
		if o.GetUrl() != "" || len(o.GetEvents()) > 0 || len(o.GetSealedSecret()) > 0 || len(o.GetSealedUrl()) > 0 {
			return reject("SetWebhook: remove has no URL, events or secret")
		}
		if err := c.exec(ctx, `DELETE FROM webhook_events WHERE network_id = ? AND state = 'waiting'`, c.net.id); err != nil {
			return err
		}
		return c.exec(ctx, `DELETE FROM webhooks WHERE network_id = ?`, c.net.id)
	}
	if err := checkWebhookURL(o.GetUrl()); err != nil {
		return err
	}
	if !slices.IsSorted(o.GetEvents()) || len(slices.Compact(slices.Clone(o.GetEvents()))) != len(o.GetEvents()) {
		return reject("SetWebhook: the events sorted, each once")
	}
	for _, e := range o.GetEvents() {
		if !slices.Contains(WebhookKinds, e) {
			return reject("SetWebhook: unknown event %q", e)
		}
		// S-145 (2026-12-05): a kind of a later release needs its gate, else a node of an older release refuses it
		// and the replicas differ.
		if gate := webhookKindGate[e]; gate != "" {
			if on, err := gateOpen(ctx, c.apply, gate); err != nil {
				return err
			} else if !on {
				return reject("SetWebhook: the event %q needs %s on all server nodes", e, gate)
			}
		}
	}
	if n := len(o.GetSealedSecret()); n < 48 || n > maxWebhookSecret {
		return reject("SetWebhook: the sealed secret has %d bytes", n)
	}
	if n := len(o.GetSealedUrl()); n < 48 || n > maxWebhookURL+maxWebhookSecret {
		return reject("SetWebhook: the sealed URL has %d bytes", n)
	}
	return c.exec(ctx, `INSERT INTO webhooks (network_id, url, events, sealed_secret, set_ms, sealed_url)
		VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT (network_id) DO UPDATE SET url = excluded.url, events = excluded.events,
		sealed_secret = excluded.sealed_secret, set_ms = excluded.set_ms, sealed_url = excluded.sealed_url`,
		c.net.id, strings.TrimSuffix(o.GetUrl(), "/"), strings.Join(o.GetEvents(), ","), o.GetSealedSecret(), c.now,
		o.GetSealedUrl())
}

// Webhook is the setting of the network; ok false: none.
type Webhook struct {
	URL          string
	Events       []string
	SealedSecret []byte
	SealedURL    []byte // the full URL, sealed to the credential key (S-72)
	SetMs        int64
}

// LoadWebhook reads the webhook of the network.
func LoadWebhook(ctx context.Context, q querier, networkID string) (*Webhook, bool, error) {
	w := &Webhook{}
	var events string
	err := q.QueryRowContext(ctx, `SELECT url, events, sealed_secret, set_ms, sealed_url FROM webhooks WHERE network_id = ?`,
		networkID).Scan(&w.URL, &events, &w.SealedSecret, &w.SetMs, &w.SealedURL)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if events != "" {
		w.Events = strings.Split(events, ",")
	}
	return w, true, nil
}

// webhookEvent makes an event row when the network has a webhook for the kind. The ID is the index of the entry and
// a number in the entry, the same on each node.
func webhookEvent(ctx context.Context, a *apply, networkID, kind string, now int64, nodeID string, objects ...WebhookObject) error {
	var events string
	err := a.tx.QueryRowContext(ctx, `SELECT events FROM webhooks WHERE network_id = ?`, networkID).Scan(&events)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if events != "" && !slices.Contains(strings.Split(events, ","), kind) {
		return nil
	}
	if len(objects) > maxWebhookObjects {
		objects = objects[:maxWebhookObjects]
	}
	for i := range objects {
		objects[i].Name = clip64(textsafe.Clean(objects[i].Name))
		objects[i].ID = clip64(textsafe.Clean(objects[i].ID))
	}
	b, err := json.Marshal(objects)
	if err != nil {
		return err
	}
	a.events++
	id := fmt.Sprintf("whe_%016x_%02d", a.index, a.events)
	_, err = a.tx.ExecContext(ctx, `INSERT INTO webhook_events (id, network_id, kind, time_ms, objects, node_id)
		VALUES (?, ?, ?, ?, ?, ?)`, id, networkID, kind, now, string(b), nodeID)
	return err
}

// clip64 cuts a text to maxWebhookObjectName bytes (at a rune boundary).
func clip64(s string) string {
	if len(s) <= maxWebhookObjectName {
		return s
	}
	n := 0
	for i := range s { // the start of each rune
		if i > maxWebhookObjectName {
			break
		}
		n = i
	}
	return s[:n]
}

// applyWebhookStep takes or renews the lease of the sender and records the delivered and the failed events (P-06):
// only an active credential node, only the holder of the lease (or the next one after its end).
func applyWebhookStep(ctx context.Context, a *apply) error {
	net, err := loadNetwork(ctx, a)
	if err != nil {
		return err
	}
	if err := verifyNodeSigner(ctx, a, net.id); err != nil {
		return err
	}
	p := &raftv1.WebhookStep{}
	if err := proto.Unmarshal(a.env.GetPayload(), p); err != nil {
		return reject("malformed WebhookStep")
	}
	now := p.GetTimeMs()
	switch {
	case now <= 0 || p.GetUntilMs() <= now || p.GetUntilMs()-now > WebhookLease:
		return reject("WebhookStep: until 0 to 5 minutes after the time")
	case len(p.GetDelivered())+len(p.GetFailed()) > maxWebhookStepIDs:
		return reject("WebhookStep: more than %d events", maxWebhookStepIDs)
	}
	if err := a.fresh(now); err != nil {
		return err
	}
	if err := a.notAhead(now); err != nil { // S-69
		return err
	}
	var cred bool
	if err := a.tx.QueryRowContext(ctx, `SELECT credentials = 1 FROM nodes WHERE id = ?`, a.env.GetSigner()).Scan(&cred); err != nil || !cred {
		return reject("WebhookStep: %s is not a credential node", a.env.GetSigner())
	}
	holder, until, err := WebhookHolder(ctx, a.tx, net.id)
	if err != nil {
		return err
	}
	if holder != "" && holder != a.env.GetSigner() && until >= now {
		// S-69: the lease of a node that is not an active credential node (removed, or without the role) is free.
		if active, err := activeCredentialNode(ctx, a, holder); err != nil {
			return err
		} else if active {
			return reject("WebhookStep: node %s has the lease until %d", holder, until)
		}
	}
	if _, err := a.tx.ExecContext(ctx, `INSERT INTO webhook_lease VALUES (?, ?, ?) ON CONFLICT (network_id) DO UPDATE
		SET node_id = excluded.node_id, until_ms = excluded.until_ms`, net.id, a.env.GetSigner(), p.GetUntilMs()); err != nil {
		return err
	}
	for state, ids := range map[string][]string{"delivered": p.GetDelivered(), "failed": p.GetFailed()} {
		for _, id := range ids {
			if _, err := a.tx.ExecContext(ctx, `UPDATE webhook_events SET state = ?, done_ms = ? WHERE id = ? AND
				network_id = ? AND state = 'waiting'`, state, now, id, net.id); err != nil {
				return err
			}
		}
	}
	_, err = a.tx.ExecContext(ctx, `DELETE FROM webhook_events WHERE network_id = ? AND
		((state <> 'waiting' AND done_ms < ?) OR (state = 'waiting' AND time_ms < ?))`,
		net.id, now-webhookKeepMs, now-webhookKeepWaitingMs)
	return err
}

// WebhookHolder returns the node with the lease of the sender and its end ("" when none).
func WebhookHolder(ctx context.Context, q querier, networkID string) (string, int64, error) {
	var node string
	var until int64
	err := q.QueryRowContext(ctx, `SELECT node_id, until_ms FROM webhook_lease WHERE network_id = ?`, networkID).
		Scan(&node, &until)
	if errors.Is(err, sql.ErrNoRows) {
		return "", 0, nil
	}
	return node, until, err
}

// applyRecordAlert makes a webhook event of an alert that one node saw (node-signed).
func applyRecordAlert(ctx context.Context, a *apply) error {
	net, err := loadNetwork(ctx, a)
	if err != nil {
		return err
	}
	if err := verifyNodeSigner(ctx, a, net.id); err != nil {
		return err
	}
	p := &raftv1.RecordAlert{}
	if err := proto.Unmarshal(a.env.GetPayload(), p); err != nil {
		return reject("malformed RecordAlert")
	}
	switch {
	case !slices.Contains(alertKinds, p.GetKind()):
		return reject("RecordAlert: unknown kind %q", p.GetKind())
	case p.GetTimeMs() <= 0:
		return reject("RecordAlert: no time")
	case len(p.GetObjectId()) > maxRecordAlertObjectLen:
		return reject("RecordAlert: the object ID is longer than %d bytes", maxRecordAlertObjectLen)
	}
	if gate := webhookKindGate[p.GetKind()]; gate != "" { // plan 44 §3.8: a kind of a later release needs its gate
		if on, err := gateOpen(ctx, a, gate); err != nil {
			return err
		} else if !on {
			return reject("RecordAlert: the kind %q needs %s on all server nodes", p.GetKind(), gate)
		}
	}
	if err := a.fresh(p.GetTimeMs()); err != nil {
		return err
	}
	obj := WebhookObject{Type: "node", ID: a.env.GetSigner(), Verified: true}
	objects := []WebhookObject{obj}
	if p.GetKind() == EventIdentityLimit { // behind the gate of the kind
		o, err := identityLimitObject(ctx, a, net.id, p.GetObjectId())
		if err != nil {
			return err
		}
		return webhookEvent(ctx, a, net.id, p.GetKind(), p.GetTimeMs(), a.env.GetSigner(), obj, o)
	}
	if id := p.GetObjectId(); id != "" {
		t := "device"
		switch {
		case strings.HasPrefix(id, "nod_"):
			t = "node"
		case p.GetKind() == EventIdpAuthTime: // S-567 (behind the gate of the kind)
			t = "idp"
		case strings.HasPrefix(id, "bkt_"):
			// S-151: the type of release 0.37 only with its gate (a node of 0.36 writes device).
			if on, err := gateOpen(ctx, a, featureBackupEvents); err != nil {
				return err
			} else if on {
				t = pendingTarget // backup_target (plan 44 §3.5)
			}
		}
		objects = append(objects, WebhookObject{Type: t, ID: id, Verified: true})
	}
	return webhookEvent(ctx, a, net.id, p.GetKind(), p.GetTimeMs(), a.env.GetSigner(), objects...)
}

// identityLimitObject is the object of the event alert.identity_limit (ADR-0104 item 9): a service identity, a
// Kubernetes publication or a workload class of the network, with its name from the state.
func identityLimitObject(ctx context.Context, a *apply, networkID, id string) (WebhookObject, error) {
	var t, q string
	switch {
	case strings.HasPrefix(id, ids.ServiceIdentity+"_"):
		t, q = "service_identity", `SELECT name FROM service_identities WHERE id = ? AND network_id = ?`
	case strings.HasPrefix(id, ids.Publication+"_"):
		t, q = "k8s_publication", `SELECT c.name || '/' || p.namespace || '/' || p.service FROM k8s_publications p
			JOIN k8s_clusters c ON c.id = p.cluster_id WHERE p.id = ? AND c.network_id = ?`
	case strings.HasPrefix(id, ids.WorkloadClass+"_"):
		t, q = "workload_class", `SELECT name FROM workload_classes WHERE id = ? AND network_id = ?`
	default:
		return WebhookObject{}, reject("RecordAlert: %s needs a service identity, a publication or a workload class",
			EventIdentityLimit)
	}
	var name string
	err := a.tx.QueryRowContext(ctx, q, id, networkID).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return WebhookObject{}, reject("RecordAlert: unknown %s %q", t, id)
	}
	return WebhookObject{Type: t, ID: id, Name: name, Verified: true}, err
}

// WebhookEventRow is an event that waits for its delivery.
type WebhookEventRow struct {
	ID, Kind, NodeID string
	TimeMs           int64
	Objects          []WebhookObject
}

// WaitingWebhookEvents returns the waiting events, the oldest first (at most limit).
func WaitingWebhookEvents(ctx context.Context, q querier, networkID string, limit int) ([]WebhookEventRow, error) {
	rows, err := q.QueryContext(ctx, `SELECT id, kind, node_id, time_ms, objects FROM webhook_events
		WHERE network_id = ? AND state = 'waiting' ORDER BY time_ms, id LIMIT ?`, networkID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []WebhookEventRow
	for rows.Next() {
		var e WebhookEventRow
		var objects string
		if err := rows.Scan(&e.ID, &e.Kind, &e.NodeID, &e.TimeMs, &objects); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(objects), &e.Objects); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}
