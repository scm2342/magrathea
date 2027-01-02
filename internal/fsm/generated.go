package fsm

// The documents of release 0.40 (plan 47 step c): the guest document (with an end), the end of display of an
// announcement, and the documents that Magrathea writes: the privacy notice from the settings (§5.2) and the notice
// before the full tunnel from the exit offers with the mode required (§5.3). The state machine writes their text in
// each change set and in the step that activates the backup targets, after the operations: all nodes get the same
// text and hash. A new text is a new version: the users accept again.

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/consent"
	"google.golang.org/protobuf/proto"
)

const (
	// FeatureConsentTypes: the types guest, privacy and exit-notice, and the end of display (release 0.40). A node of an
	// older release refuses them.
	FeatureConsentTypes = "check/consent-types"
	// featurePrivacy1 and featureExitNotice1: the generators of version 1 (plan 47 §11: each later version is a new
	// feature, so that the text of the network changes only when all nodes have the new generator).
	featurePrivacy1    = "consent/privacy-1"
	featureExitNotice1 = "consent/exit-notice-1"
	// featurePrivacy2: the privacy notice of the generator version 2 names the identity of the caller (S-525,
	// SR-2026-12-25). A node of an older release writes the version 1; when the gate opens, the notice gets the new
	// text at once (recordEnabled).
	featurePrivacy2 = "consent/privacy-2"
)

// generatedTypes are the types with a generated text, with the feature of their generator.
var generatedTypes = map[string]string{consent.TypePrivacy: featurePrivacy1, consent.TypeExitNotice: featureExitNotice1,
	consent.TypeAccessReview: featureAccessReview}

// generatedKind is the kind of a generated document of the type.
func generatedKind(typ string) string {
	if typ == consent.TypeAccessReview {
		return consent.KindAttestation
	}
	return DocumentKindAcknowledgement
}

// checkNewTypes checks the parts of PutDocument of release 0.40: the gate, a guest document (required, with an end),
// the end of display (only an announcement that is not required), one generated document of each type, and the own
// text of a generated document.
func (c *changeSet) checkNewTypes(ctx context.Context, o *raftv1.PutDocument) error {
	t := o.GetType()
	_, generated := generatedTypes[t]
	if t != consent.TypeGuest && !generated && o.GetDisplayUntilMs() == 0 {
		return nil
	}
	if open, err := gateOpen(ctx, c.apply, FeatureConsentTypes); err != nil {
		return err
	} else if !open {
		return reject("PutDocument: the type %s and the end of display need release 0.40 on all server nodes", t)
	}
	if o.GetDisplayUntilMs() < 0 || (o.GetDisplayUntilMs() > 0 && (t != DocumentTypeAnnouncement || o.GetRequired())) {
		return reject("PutDocument: only an announcement that is not required has an end of display")
	}
	if t == consent.TypeGuest && (!o.GetRequired() || o.GetAcceptValidMs() == 0) {
		return reject("PutDocument: a guest document is required (-required) and has an end of the acceptance (-valid): " +
			"the access of the guest ends with it")
	}
	if !generated {
		return nil
	}
	if open, err := gateOpen(ctx, c.apply, generatedTypes[t]); err != nil {
		return err
	} else if !open {
		return reject("PutDocument: the generator of %s needs release 0.40 on all server nodes", t)
	}
	if o.GetTarget() != "network" {
		return reject("PutDocument: the target of a %s document is the network", t)
	}
	if len(o.GetText()) > consent.MaxOwnText {
		return reject("PutDocument: the own text before a generated text has at most %d bytes", consent.MaxOwnText)
	}
	var n int
	if err := c.tx.QueryRowContext(ctx, `SELECT count(*) FROM documents WHERE network_id = ? AND type = ? AND retired_ms IS NULL
		AND id <> ?`, c.net.id, t, o.GetDocumentId()).Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		return reject("PutDocument: the network has a %s document (change it, or retire it first)", t)
	}
	return nil
}

// generatedText is the text of a generated document of the type for the state now: the own text, then the text of
// the generator.
func generatedText(ctx context.Context, a *apply, networkID, typ, own string) (string, uint32, error) {
	q := a.tx
	switch typ {
	case consent.TypePrivacy:
		f, err := privacyFacts(ctx, q, networkID)
		if err != nil {
			return "", 0, err
		}
		gen := uint32(1)
		if open, err := gateOpen(ctx, a, featurePrivacy2); err != nil {
			return "", 0, err
		} else if open {
			gen = consent.PrivacyGenerator
		}
		return consent.WithOwn(own, consent.PrivacyTextVersion(f, gen)), gen, nil
	case consent.TypeExitNotice:
		offers, err := requiredOffers(ctx, q, networkID)
		if err != nil {
			return "", 0, err
		}
		return consent.WithOwn(own, consent.ExitNoticeText(offers)), consent.ExitNoticeGenerator, nil
	case consent.TypeAccessReview:
		entries, _, err := accessEntries(ctx, q, networkID)
		if err != nil {
			return "", 0, err
		}
		return consent.WithOwn(own, consent.AccessReviewText(entries)), consent.AccessReviewGenerator, nil
	}
	return "", 0, fmt.Errorf("no generator for %s", typ)
}

// privacyFacts reads the settings that the privacy notice names.
func privacyFacts(ctx context.Context, q querier, networkID string) (consent.PrivacyFacts, error) {
	var f consent.PrivacyFacts
	var otlp string
	if err := q.QueryRowContext(ctx, `SELECT presence, path_reports, path_history_ms, audit_retention_ms, debug_allowed,
		backup_enabled, otlp_endpoint FROM networks WHERE id = ?`, networkID).Scan(&f.Presence, &f.PathReports,
		&f.PathHistoryMs, &f.AuditRetentionMs, &f.DebugAllowed, &f.Backups, &otlp); err != nil {
		return f, err
	}
	f.Telemetry = otlp != ""
	var events sql.NullString
	err := q.QueryRowContext(ctx, `SELECT events FROM webhooks WHERE network_id = ?`, networkID).Scan(&events)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return f, err
	}
	if err == nil {
		f.Webhook = true
		if events.String != "" {
			f.WebhookEvents = strings.Split(events.String, ",")
		}
	}
	counts := []struct {
		dst   *int
		query string
	}{
		{&f.BackupTargets, `SELECT count(*) FROM backup_targets WHERE network_id = ? AND state = 'active'`},
		{&f.Idps, `SELECT count(*) FROM idps WHERE network_id = ?`},
		{&f.ExitOffers, `SELECT count(*) FROM exit_offers WHERE network_id = ? AND mode <> 'off'`},
		// S-525 (SR-2026-12-25): the identity of the caller. A service of a device that an offer with the option
		// permits is under its offer (the change set of the admin sets the offer).
		{&f.IdentityServices, `SELECT count(*) FROM services WHERE network_id = ? AND source = 'admin' AND identity = 1
			AND state <> 'removed'`},
		{&f.IdentityOffers, `SELECT count(*) FROM service_offers WHERE network_id = ? AND identity = 1`},
		{&f.IdentityNamespaces, `SELECT count(*) FROM k8s_namespaces n JOIN k8s_clusters k ON k.id = n.cluster_id
			WHERE k.network_id = ? AND n.identity <> ''`},
		{&f.IdentityClasses, `SELECT count(*) FROM workload_classes WHERE network_id = ? AND identity = 1`}, // S-627
	}
	for _, x := range counts {
		if err := q.QueryRowContext(ctx, x.query, networkID).Scan(x.dst); err != nil {
			return f, err
		}
	}
	var n int
	if err := q.QueryRowContext(ctx, `SELECT count(*) FROM scim_tokens t JOIN idps i ON i.id = t.idp_id WHERE i.network_id = ?`,
		networkID).Scan(&n); err != nil {
		return f, err
	}
	f.Scim = n > 0
	if err := q.QueryRowContext(ctx, `SELECT count(*) FROM documents WHERE network_id = ? AND type = ? AND retired_ms IS NULL`,
		networkID, consent.TypeDebugGrant).Scan(&n); err != nil {
		return f, err
	}
	f.DebugGrant = n > 0
	f.Backups = f.Backups && f.BackupTargets > 0
	// Plan 79 §4.9: the gatekeepers, only after the gate (a node before it has the text of 0.59).
	var gate bool
	if err := q.QueryRowContext(ctx, `SELECT count(*) > 0 FROM enabled_features WHERE feature = ?`, featureGatekeeper).
		Scan(&gate); err != nil || !gate {
		return f, err
	}
	err = q.QueryRowContext(ctx, `SELECT count(*), coalesce(sum(presence), 0) FROM gatekeepers WHERE network_id = ?
		AND revoked_ms IS NULL`, networkID).Scan(&f.Gatekeepers, &f.GatekeeperPresence)
	return f, err
}

// requiredOffers are the exit offers with the mode required, with the names of the targets and the exit nodes.
func requiredOffers(ctx context.Context, q querier, networkID string) ([]consent.ExitOffer, error) {
	rows, err := q.QueryContext(ctx, `SELECT o.target_kind, coalesce(p.name, g.name, ''), o.exit_node_ids, o.kill_switch
		FROM exit_offers o LEFT JOIN profiles p ON o.target_kind = 'profile' AND p.id = o.target_id
			LEFT JOIN groups g ON o.target_kind = 'group' AND g.id = o.target_id AND g.deleted_ms IS NULL
		WHERE o.network_id = ? AND o.mode = 'required' ORDER BY o.target_kind, o.target_id`, networkID)
	if err != nil {
		return nil, err
	}
	type raw struct{ kind, name, ids, kill string }
	var rs []raw
	for rows.Next() {
		var r raw
		if err := rows.Scan(&r.kind, &r.name, &r.ids, &r.kill); err != nil {
			rows.Close()
			return nil, err
		}
		rs = append(rs, r)
	}
	rows.Close()
	var out []consent.ExitOffer
	for _, r := range rs {
		if r.name == "" {
			continue
		}
		o := consent.ExitOffer{Target: r.kind + ":" + r.name, KillSwitch: r.kill}
		for _, id := range strings.Split(r.ids, "\n") {
			if id == "" {
				continue
			}
			var name string
			if err := q.QueryRowContext(ctx, `SELECT name FROM exit_nodes WHERE id = ?`, id).Scan(&name); err == nil {
				o.ExitNodes = append(o.ExitNodes, name)
			} else if !errors.Is(err, sql.ErrNoRows) {
				return nil, err
			}
		}
		out = append(out, o)
	}
	return out, nil
}

// refreshGenerated writes the text of each generated document for the state now: a new text is a new version. It
// returns the warnings for the review (the users that must accept again).
func refreshGenerated(ctx context.Context, a *apply, networkID string, now int64) ([]string, error) {
	tx := a.tx
	rows, err := tx.QueryContext(ctx, `SELECT d.id, d.type, d.version, coalesce(d.own_text, ''), v.title, v.text
		FROM documents d JOIN document_versions v ON v.document_id = d.id AND v.version = d.version
		WHERE d.network_id = ? AND d.retired_ms IS NULL AND d.type IN (?, ?, ?) ORDER BY d.id`, networkID,
		consent.TypePrivacy, consent.TypeExitNotice, consent.TypeAccessReview)
	if err != nil {
		return nil, err
	}
	type doc struct {
		id, typ, own, title, text string
		version                   uint32
	}
	var docs []doc
	for rows.Next() {
		var d doc
		if err := rows.Scan(&d.id, &d.typ, &d.version, &d.own, &d.title, &d.text); err != nil {
			rows.Close()
			return nil, err
		}
		docs = append(docs, d)
	}
	rows.Close()
	var warnings []string
	for _, d := range docs {
		text, gen, err := generatedText(ctx, a, networkID, d.typ, d.own)
		if err != nil {
			return nil, err
		}
		if text == d.text {
			continue
		}
		v := &raftv1.DocumentVersion{NetworkId: networkID, DocumentId: d.id, Kind: generatedKind(d.typ), Type: d.typ,
			Title: d.title, Text: text, Version: d.version + 1, Generator: gen}
		if _, err := tx.ExecContext(ctx, `UPDATE documents SET version = ? WHERE id = ?`, v.Version, d.id); err != nil {
			return nil, err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO document_versions (document_id, version, hash, title, text, published_ms,
			generator) VALUES (?, ?, ?, ?, ?, ?, ?)`, d.id, v.Version, consent.HashVersion(v), d.title, text, now, gen); err != nil {
			return nil, err
		}
		var users int
		if err := tx.QueryRowContext(ctx, `SELECT count(DISTINCT user_id) FROM consent_records WHERE document_id = ?
			AND action = 'accept'`, d.id).Scan(&users); err != nil {
			return nil, err
		}
		warnings = append(warnings, fmt.Sprintf("a new version %d of the %s document %s (its generated text changes): "+
			"the users accept again (%d accepted an earlier version)", v.Version, d.typ, d.id, users))
	}
	return warnings, nil
}

// exitApplies reports whether a required exit offer selects the device (its profile, a group of the device or of its
// user): the notice before the full tunnel applies to it. A default of release 0.40: any offer with the mode
// required, also when an offer with a higher priority has another mode (the notice then shows once too often, never
// too rarely).
const exitAppliesSQL = `EXISTS (SELECT 1 FROM exit_offers o WHERE o.network_id = d.network_id AND o.mode = 'required' AND (
	(o.target_kind = 'profile' AND o.target_id = (SELECT owner_profile_id FROM devices WHERE id = ?))
	OR (o.target_kind = 'group' AND (EXISTS (SELECT 1 FROM device_groups dg WHERE dg.group_id = o.target_id AND dg.device_id = ?)
		OR EXISTS (SELECT 1 FROM user_groups ug WHERE ug.group_id = o.target_id AND ug.user_id = ?)))))`

// newTypes are the types of release 0.40 that the frontends of the user show with the acknowledgements.
var newTypes = []string{consent.TypeGuest, consent.TypePrivacy, consent.TypeExitNotice}

// isNewType reports whether t is a type of release 0.40.
func isNewType(t string) bool { return slices.Contains(newTypes, t) }

// JoinDocuments are the documents that a new user accepts in an access request (plan 47 §5.4): the required
// acknowledgements of the target network (not the notice before the full tunnel: it depends on the device), in their
// current versions.
func JoinDocuments(ctx context.Context, q querier, networkID string) ([]*apiv1.Document, error) {
	idsList, err := column(ctx, q, `SELECT id FROM documents WHERE network_id = ? AND retired_ms IS NULL AND required
		AND kind = 'acknowledgement' AND target = 'network' AND type <> ? ORDER BY created_ms, id`, networkID, consent.TypeExitNotice)
	if err != nil {
		return nil, err
	}
	var out []*apiv1.Document
	for _, id := range idsList {
		d, err := DocumentByHash(ctx, q, id, nil)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, nil
}

// DocumentTitles returns the titles of the versions with the hashes (the view of an access request); an unknown hash
// is "unknown version <hash>".
func DocumentTitles(ctx context.Context, q querier, hashes [][]byte) ([]string, error) {
	var out []string
	for _, h := range hashes {
		var title string
		var version uint32
		err := q.QueryRowContext(ctx, `SELECT title, version FROM document_versions WHERE hash = ?`, h).Scan(&title, &version)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			out = append(out, fmt.Sprintf("unknown version %x", h[:min(8, len(h))]))
		case err != nil:
			return nil, err
		default:
			out = append(out, fmt.Sprintf("%s (version %d)", title, version))
		}
	}
	return out, nil
}

// recordJoinAcceptances records the documents that the requester accepted in the access request as the acceptances
// of the user of the new device (plan 47 §5.4): each hash of the current version of a document of JoinDocuments, at
// the time of the request, with the signed request as the proof (the accepter request).
func (c *changeSet) recordJoinAcceptances(ctx context.Context, signed []byte, userID, deviceID string, requested int64) error {
	if signed == nil {
		return nil // an agent or a node of an earlier release: the user stays in the notice of the documents
	}
	if open, err := gateOpen(ctx, c.apply, FeatureConsentTypes); err != nil || !open {
		return err
	}
	s := &signv1.Signed{}
	body := &apiv1.EnrollBody{}
	if err := proto.Unmarshal(signed, s); err != nil {
		return err
	}
	if err := proto.Unmarshal(s.GetBody(), body); err != nil {
		return err
	}
	docs, err := JoinDocuments(ctx, c.tx, c.net.id)
	if err != nil {
		return err
	}
	// S-208 (SR-2026-12-09): the time of the body is the time of the requester: at most the time of the request record.
	at := min(body.GetTimeMs(), requested)
	for _, h := range body.GetAcceptedDocuments() {
		i := slices.IndexFunc(docs, func(d *apiv1.Document) bool { return bytes.Equal(d.GetHash(), h) })
		if i < 0 {
			continue // an old version or another document: the user accepts it later
		}
		var last sql.NullInt64
		if err := c.tx.QueryRowContext(ctx, `SELECT max(time_ms) FROM consent_records WHERE user_id = ? AND document_id = ?`,
			userID, docs[i].GetId()).Scan(&last); err != nil {
			return err
		}
		if last.Valid && at <= last.Int64 {
			continue
		}
		if err := c.exec(ctx, `INSERT INTO consent_records (document_id, version, user_id, device_id, action, time_ms,
			recorded_ms, acceptance, accepter) VALUES (?, ?, ?, ?, 'accept', ?, ?, ?, 'request')`, docs[i].GetId(),
			docs[i].GetVersion(), userID, deviceID, at, c.now, signed); err != nil {
			return err
		}
	}
	return nil
}
