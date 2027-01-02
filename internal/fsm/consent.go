package fsm

// The documents (release 0.35, plan 47 §3 and §4, ADR-0077): an admin publishes a document; each user accepts the
// current version with the device key and the session; a required document that a user did not accept restricts the
// devices of the user after the grace period (the gate: the notice, then mg:restricted). Release 0.35 has the kind
// acknowledgement with the types terms and announcement; the accepter is the user.

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/consent"
	"github.com/scm2342/magrathea/internal/devfeature"
	"github.com/scm2342/magrathea/internal/freshness"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/sign"
)

const (
	// DocumentKindAcknowledgement is the kind of a text that a user accepts (plan 47 §5).
	DocumentKindAcknowledgement = "acknowledgement"
	// DocumentTypeTerms and DocumentTypeAnnouncement are the types of release 0.35 (plan 47 §5.1, §5.5).
	DocumentTypeTerms        = consent.TypeTerms
	DocumentTypeAnnouncement = consent.TypeAnnouncement
	// DeviceFeatureConsent: the agent shows the documents and records the acceptances (plan 47 §11). A document can
	// be required only when the device feature is enabled.
	DeviceFeatureConsent = "device/consent"
	// DeviceFeatureConsentGenerated (release 0.40): the frontends check the hash of a generated text; a generated
	// document can be required only when it is enabled (a frontend of an earlier release can not accept it).
	DeviceFeatureConsentGenerated = "device/consent-generated"

	// DefaultDocumentGrace is the grace period of a required document; MinDocumentGrace and MaxDocumentGrace limit it.
	DefaultDocumentGrace = consent.DefaultGrace
	MinDocumentGrace     = 24 * time.Hour
	MaxDocumentGrace     = 90 * 24 * time.Hour
	// MaxAcceptValid is the longest validity of an acceptance (plan 47 §4.5).
	MaxAcceptValid = 3 * 365 * 24 * time.Hour
	// MaxDocumentTitle and MaxDocumentText limit a document (plan 47 §3.2).
	MaxDocumentTitle = consent.MaxTitle
	MaxDocumentText  = consent.MaxText
	// maxDocuments is the number of documents of a network that are not retired.
	maxDocuments = 32
	// consentFuture is how far in the future the time of an acceptance can be.
	consentFuture = 5 * time.Minute
	// maxConsentRecords limits the records of one user for one document (S-125: the state does not grow without end).
	maxConsentRecords = 200
)

// documentTypes are the types of this release.
var documentTypes = map[string]bool{DocumentTypeTerms: true, DocumentTypeAnnouncement: true}

// CheckDocumentText is consent.CheckText as a rejection of the state machine.
func CheckDocumentText(what, s string, max int, lines bool) error {
	if err := consent.CheckText(what, s, max, lines); err != nil {
		return reject("%v", err)
	}
	return nil
}

// DocumentHash is the hash of a version of a document (consent.Hash).
var DocumentHash = consent.Hash

// documentGrace returns the grace period of an operation (0: the default) or a rejection.
func documentGrace(what string, ms int64) (int64, error) {
	if ms == 0 {
		return DefaultDocumentGrace.Milliseconds(), nil
	}
	if ms < MinDocumentGrace.Milliseconds() || ms > MaxDocumentGrace.Milliseconds() {
		return 0, reject("%s: the grace period must be 1 to 90 days", what)
	}
	return ms, nil
}

// checkDocumentTarget checks the target of a user document: network or group:<name> of an existing group.
func (c *changeSet) checkDocumentTarget(ctx context.Context, target string) error {
	if target == "network" {
		return nil
	}
	name, ok := strings.CutPrefix(target, "group:")
	if !ok {
		return reject("PutDocument: target %q (network or group:<name>)", target)
	}
	var n int
	if err := c.tx.QueryRowContext(ctx, `SELECT count(*) FROM groups WHERE network_id = ? AND name = ? AND deleted_ms IS NULL`,
		c.net.id, name).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		return reject("PutDocument: no group %q", name)
	}
	return nil
}

// requireConsentFeature refuses a required document while the device feature device/consent is not enabled: else
// an agent without it would be restricted without a notice (plan 47 §11).
func (c *changeSet) requireConsentFeature(ctx context.Context, what, typ string) error {
	features := []string{DeviceFeatureConsent}
	if _, ok := generatedTypes[typ]; ok {
		features = append(features, DeviceFeatureConsentGenerated)
	}
	for _, f := range features {
		st, err := loadDeviceFeature(ctx, c.tx, c.net.id, f)
		if err != nil {
			return err
		}
		if st.phase != "enabled" {
			return reject("%s: a required document of the type %s needs the device feature %s in the phase enabled (now %s): "+
				"magrathea admin feature enable %s", what, typ, f, st.phase, f)
		}
	}
	return nil
}

// putDocument publishes a document or its next version (operation 78): owner or admin. A new title, text or limits
// make a new version; the other fields only change the document. A debug grant (release 0.40, plan 47 §6.1): only
// owners, the kind grant, the limits, and the text of the limits after the own text of the admin.
func (c *changeSet) putDocument(ctx context.Context, o *raftv1.PutDocument) error {
	if err := c.require(rolesAdmin, "PutDocument"); err != nil {
		return err
	}
	if !ids.Valid(ids.Document, o.GetDocumentId()) {
		return reject("PutDocument: document ID %q", o.GetDocumentId())
	}
	grant := o.GetType() == consent.TypeDebugGrant
	reporting := o.GetType() == consent.TypeReporting // plan 65 §3
	deviceGrant := isDeviceGrant(o.GetType())         // plan 47 §6.2, §6.3: a version for each device
	role := o.GetType() == consent.TypeRole           // plan 47 §7.1
	review := o.GetType() == consent.TypeAccessReview // plan 47 §7.2
	_, breakGlass := networkAttestations[o.GetType()] // plan 47 §7.3, §7.4, §7.5
	if !documentTypes[o.GetType()] && !grant && !reporting && !deviceGrant && !role && !review && !breakGlass &&
		!isNewType(o.GetType()) {
		return reject("PutDocument: type %q (terms, announcement, guest, privacy, exit-notice, debug-grant, reporting, "+
			"carrier, locked-settings, role, access-review, break-glass, device-approval or backup-key)", o.GetType())
	}
	if err := c.checkNewTypes(ctx, o); err != nil {
		return err
	}
	kind, text := DocumentKindAcknowledgement, o.GetText()
	var generator uint32
	var own sql.NullString
	var limits *signv1.DebugGrant
	var reportingLimits *signv1.ReportingGrant
	if _, ok := generatedTypes[o.GetType()]; ok { // plan 47 §5.2, §5.3: the own text, then the text of Magrathea
		if text != "" {
			if err := CheckDocumentText("PutDocument: the text", text, consent.MaxOwnText, true); err != nil {
				return err
			}
		}
		own = sql.NullString{String: text, Valid: true}
		var err error
		if text, generator, err = generatedText(ctx, c.apply, c.net.id, o.GetType(), text); err != nil {
			return err
		}
	}
	if o.GetType() == consent.TypeAccessReview { // plan 47 §7.2: the period, the gate (and the generator above)
		if err := c.checkAccessReview(ctx, o); err != nil {
			return err
		}
		kind = consent.KindAttestation
	}
	if breakGlass {
		if err := c.checkNetworkAttestation(ctx, o); err != nil {
			return err
		}
		kind = consent.KindAttestation
	}
	if role {
		if err := c.checkRoleDocument(ctx, o); err != nil {
			return err
		}
		kind = consent.KindAttestation
	} else if deviceGrant {
		var err error
		if text, err = c.checkDeviceGrantDocument(ctx, o); err != nil {
			return err
		}
		own = sql.NullString{String: o.GetText(), Valid: true}
		kind, generator = consent.KindGrant, deviceGrantGenerator(o.GetType())
	} else if grant {
		var err error
		if limits, err = c.grantLimits(ctx, o); err != nil {
			return err
		}
		if text != "" {
			if err := CheckDocumentText("PutDocument: the text", text, MaxDocumentText, true); err != nil {
				return err
			}
		}
		// S-467 (SR-2026-12-22): the text of the generator version 2 only with the gate of release 0.52 (a node of
		// an older release writes the version 1); the version 3 (plan 65) only with the gate check/admin-session.
		gen := uint32(1)
		for _, g := range []struct {
			feature string
			gen     uint32
		}{{featureFixes052, 2}, {featureAdminSession, 3}} {
			if open, err := gateOpen(ctx, c.apply, g.feature); err != nil {
				return err
			} else if open {
				gen = g.gen
			}
		}
		kind, generator, text = consent.KindGrant, gen, consent.GrantTextVersion(text, limits, gen)
	} else if reporting {
		var err error
		if reportingLimits, err = c.reportingLimits(ctx, o); err != nil {
			return err
		}
		if text != "" {
			if err := CheckDocumentText("PutDocument: the text", text, MaxDocumentText, true); err != nil {
				return err
			}
		}
		kind, generator = consent.KindGrant, consent.ReportingGenerator
		text = consent.ReportingGrantText(text, reportingLimits)
	}
	if o.GetDebugGrant() != nil && !grant {
		return reject("PutDocument: limits of a debug grant in a document of the type %s", o.GetType())
	}
	if o.GetReporting() != nil && !reporting {
		return reject("PutDocument: limits of a reporting grant in a document of the type %s", o.GetType())
	}
	if err := CheckDocumentText("PutDocument: the title", o.GetTitle(), MaxDocumentTitle, false); err != nil {
		return err
	}
	if err := CheckDocumentText("PutDocument: the text", text, MaxDocumentText, true); err != nil {
		return err
	}
	if !role { // the target role:<role> (checkRoleDocument)
		if err := c.checkDocumentTarget(ctx, o.GetTarget()); err != nil {
			return err
		}
	}
	grace, err := documentGrace("PutDocument", o.GetGraceMs())
	if err != nil {
		return err
	}
	if v := o.GetAcceptValidMs(); v < 0 || v > MaxAcceptValid.Milliseconds() || (v > 0 && v < MinDocumentGrace.Milliseconds()) {
		return reject("PutDocument: the validity of an acceptance must be 1 day to 3 years, or 0 (no end)")
	}
	valid := o.GetAcceptValidMs()
	if (grant && generator >= 3) || reporting { // plan 65 §3.3, §5 (R-03): the end of the grant is in the hashed limits
		valid = 0
	}
	attachments, err := c.checkAttachments(ctx, o)
	if err != nil {
		return err
	}
	if o.GetRequired() && !grant && !reporting && !deviceGrant && !role && !review && !breakGlass { // no gate of devices
		if err := c.requireConsentFeature(ctx, "PutDocument", o.GetType()); err != nil {
			return err
		}
	}
	v := &raftv1.DocumentVersion{NetworkId: c.net.id, DocumentId: o.GetDocumentId(), Kind: kind, Type: o.GetType(),
		Title: o.GetTitle(), Text: text, Generator: generator, DebugGrant: limits, Attachments: attachments,
		Reporting: reportingLimits}
	var typ, target string
	var version uint32
	var retired sql.NullInt64
	err = c.tx.QueryRowContext(ctx, `SELECT type, target, version, retired_ms FROM documents WHERE id = ? AND network_id = ?`,
		o.GetDocumentId(), c.net.id).Scan(&typ, &target, &version, &retired)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		var n int
		if err := c.tx.QueryRowContext(ctx, `SELECT count(*) FROM documents WHERE network_id = ? AND retired_ms IS NULL`,
			c.net.id).Scan(&n); err != nil {
			return err
		}
		if n >= maxDocuments {
			return reject("PutDocument: at most %d documents (retire one first)", maxDocuments)
		}
		if err := c.exec(ctx, `INSERT INTO documents (id, network_id, kind, type, target, required, grace_ms, accept_valid_ms,
			version, created_ms, display_until_ms, own_text, required_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?)`,
			o.GetDocumentId(), c.net.id, kind, o.GetType(), o.GetTarget(), o.GetRequired(), grace, valid,
			c.now, o.GetDisplayUntilMs(), own, c.now); err != nil {
			return err
		}
		v.Version = 1
		return c.addVersion(ctx, v)
	case err != nil:
		return err
	case retired.Valid:
		return reject("PutDocument: document %s is retired", o.GetDocumentId())
	case typ != o.GetType():
		return reject("PutDocument: the type of document %s is %s", o.GetDocumentId(), typ)
	case target != o.GetTarget() && kind == consent.KindAttestation:
		// S-262 (SR-2026-12-12): another target removes the attestation of the old role without the owners; retire it
		// (critical, only owners) and make a new one.
		if open, err := gateOpen(ctx, c.apply, featureFixes042); err != nil {
			return err
		} else if open {
			return reject("PutDocument: the target of attestation %s is %s; retire it and make a new one", o.GetDocumentId(), target)
		}
	}
	// S-218: a requirement that starts now, or a new period of an access review: the grace period and the periods
	// count from now.
	if err := c.exec(ctx, `UPDATE documents SET required_ms = ?, review_period = 0 WHERE id = ? AND ? AND (required = 0
		OR (type = 'access-review' AND accept_valid_ms <> ?))`, c.now, o.GetDocumentId(), o.GetRequired(),
		o.GetAcceptValidMs()); err != nil {
		return err
	}
	if c.attestationOff(o) { // S-215: as SetDocumentRequired off: the states of the roles end
		if err := clearRoleStates(ctx, c, o.GetDocumentId()); err != nil {
			return err
		}
	}
	if err := c.exec(ctx, `UPDATE documents SET target = ?, required = ?, grace_ms = ?, accept_valid_ms = ?, display_until_ms = ?,
		own_text = ? WHERE id = ?`, o.GetTarget(), o.GetRequired(), grace, valid, o.GetDisplayUntilMs(), own,
		o.GetDocumentId()); err != nil {
		return err
	}
	var title, oldText string
	var raw []byte
	if err := c.tx.QueryRowContext(ctx, `SELECT title, text, limits FROM document_versions WHERE document_id = ? AND version = ?`,
		o.GetDocumentId(), version).Scan(&title, &oldText, &raw); err != nil {
		return err
	}
	oldLimits, oldReporting, err := versionLimits(typ, raw)
	if err != nil {
		return err
	}
	oldAttachments, err := versionAttachments(ctx, c.tx, o.GetDocumentId(), version)
	if err != nil {
		return err
	}
	if title == o.GetTitle() && oldText == text && proto.Equal(oldLimits, limits) &&
		proto.Equal(oldReporting, reportingLimits) &&
		slices.EqualFunc(oldAttachments, attachments, func(a, b *signv1.Attachment) bool { return proto.Equal(a, b) }) {
		return nil // no new version: the users do not accept again
	}
	if err := c.exec(ctx, `UPDATE documents SET version = ? WHERE id = ?`, version+1, o.GetDocumentId()); err != nil {
		return err
	}
	v.Version = version + 1
	return c.addVersion(ctx, v)
}

// addVersion stores the version v with its hash (plan 47 §3.3); a grant also with its limits and the generator; the
// attachments (plan 60 §3.1).
func (c *changeSet) addVersion(ctx context.Context, v *raftv1.DocumentVersion) error {
	limits, err := marshalLimits(v.GetDebugGrant())
	if err != nil {
		return err
	}
	if v.GetReporting() != nil { // plan 65 §3: the same column
		if limits, err = (proto.MarshalOptions{Deterministic: true}).Marshal(v.GetReporting()); err != nil {
			return err
		}
	}
	if limits == nil {
		err = c.exec(ctx, `INSERT INTO document_versions (document_id, version, hash, title, text, published_ms, generator)
			VALUES (?, ?, ?, ?, ?, ?, ?)`, v.GetDocumentId(), v.GetVersion(), consent.HashVersion(v), v.GetTitle(), v.GetText(),
			c.now, v.GetGenerator())
	} else {
		err = c.exec(ctx, `INSERT INTO document_versions (document_id, version, hash, title, text, published_ms, limits,
			generator) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`, v.GetDocumentId(), v.GetVersion(), consent.HashVersion(v), v.GetTitle(),
			v.GetText(), c.now, limits, v.GetGenerator())
	}
	if err != nil {
		return err
	}
	for i, a := range v.GetAttachments() {
		if err := c.exec(ctx, `INSERT INTO document_attachments (document_id, version, position, type, label, content)
			VALUES (?, ?, ?, ?, ?, ?)`, v.GetDocumentId(), v.GetVersion(), i, a.GetType(), a.GetLabel(), a.GetContent()); err != nil {
			return err
		}
	}
	return nil
}

// versionAttachments returns the attachments of a version, in their order.
func versionAttachments(ctx context.Context, q querier, documentID string, version uint32) ([]*signv1.Attachment, error) {
	rows, err := q.QueryContext(ctx, `SELECT type, label, content FROM document_attachments WHERE document_id = ? AND
		version = ? ORDER BY position`, documentID, version)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*signv1.Attachment
	for rows.Next() {
		a := &signv1.Attachment{}
		if err := rows.Scan(&a.Type, &a.Label, &a.Content); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// grantOperation refuses an operation of the gate on a grant: a grant is never required (plan 47 §6.1), except a
// device grant and (plan 65 §6) the debug grant: only owners, with its gates.
func (c *changeSet) grantOperation(ctx context.Context, what, id string) error {
	kind, err := documentKind(ctx, c.tx, id)
	if err != nil {
		return err
	}
	var typ string
	_ = c.tx.QueryRowContext(ctx, `SELECT type FROM documents WHERE id = ?`, id).Scan(&typ)
	if what == "SetDocumentRequired" && isDeviceGrant(typ) {
		return nil // plan 47 §6.2, §6.3: "the network requires the grant"
	}
	if (typ == consent.TypeDebugGrant || typ == consent.TypeReporting) && kind == consent.KindGrant {
		if err := c.require(rolesRBAC, what+" of a "+typ+" document"); err != nil {
			return err
		}
		if open, err := gateOpen(ctx, c.apply, featureGrantRequired); err != nil {
			return err
		} else if open {
			return nil // the setDocumentRequired checks the rest (debugGrantRequirable, reportingRequirable)
		}
	}
	if kind == consent.KindGrant {
		return reject("%s: document %s is a grant: a grant is never required", what, id)
	}
	return nil
}

// liveDocument checks that the document exists and is not retired.
func (c *changeSet) liveDocument(ctx context.Context, what, id string) error {
	var retired sql.NullInt64
	err := c.tx.QueryRowContext(ctx, `SELECT retired_ms FROM documents WHERE id = ? AND network_id = ?`, id, c.net.id).
		Scan(&retired)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return reject("%s: no document %s", what, id)
	case err != nil:
		return err
	case retired.Valid:
		return reject("%s: document %s is retired", what, id)
	}
	return nil
}

// setDocumentRequired sets required and the grace period (operation 79): no new version.
func (c *changeSet) setDocumentRequired(ctx context.Context, o *raftv1.SetDocumentRequired) error {
	if err := c.require(rolesAdmin, "SetDocumentRequired"); err != nil {
		return err
	}
	if err := c.liveDocument(ctx, "SetDocumentRequired", o.GetDocumentId()); err != nil {
		return err
	}
	if err := c.grantOperation(ctx, "SetDocumentRequired", o.GetDocumentId()); err != nil {
		return err
	}
	grace, err := documentGrace("SetDocumentRequired", o.GetGraceMs())
	if err != nil {
		return err
	}
	if o.GetRequired() {
		// Plan 60 §3.1: a document with attachments is never required (not in an invitation or a request of the edge).
		if has, err := hasAttachments(ctx, c.tx, o.GetDocumentId()); err != nil {
			return err
		} else if has {
			return reject("SetDocumentRequired: document %s has attachments: it can not be required", o.GetDocumentId())
		}
		var typ string
		if err := c.tx.QueryRowContext(ctx, `SELECT type FROM documents WHERE id = ?`, o.GetDocumentId()).Scan(&typ); err != nil {
			return err
		}
		if kind, err := documentKind(ctx, c.tx, o.GetDocumentId()); err != nil {
			return err
		} else if kind == consent.KindAttestation {
			// An attestation has no gate of devices (as PutDocument, S-218).
		} else if typ == consent.TypeDebugGrant {
			if err := c.debugGrantRequirable(ctx, "SetDocumentRequired"); err != nil {
				return err
			}
			var gen uint32
			if err := c.tx.QueryRowContext(ctx, `SELECT v.generator FROM documents d JOIN document_versions v
				ON v.document_id = d.id AND v.version = d.version WHERE d.id = ?`, o.GetDocumentId()).Scan(&gen); err != nil {
				return err
			}
			if gen < 3 {
				return reject("SetDocumentRequired: debug grant %s has the text of an older release; publish a new version "+
					"first", o.GetDocumentId())
			}
		} else if typ == consent.TypeReporting {
			if err := c.reportingRequirable(ctx, "SetDocumentRequired"); err != nil {
				return err
			}
		} else if _, device := deviceGrantFeature(typ); device != "" {
			st, err := loadDeviceFeature(ctx, c.tx, c.net.id, device)
			if err != nil {
				return err
			}
			if st.phase != "enabled" {
				return reject("SetDocumentRequired: a required %s document needs the device feature %s in the phase enabled "+
					"(now %s): magrathea admin feature enable %s", typ, device, st.phase, device)
			}
		} else if err := c.requireConsentFeature(ctx, "SetDocumentRequired", typ); err != nil {
			return err
		}
	}
	if o.GetRequired() { // S-218: the grace period and the periods count from the time of the requirement
		if err := c.exec(ctx, `UPDATE documents SET required_ms = ?, review_period = 0 WHERE id = ? AND required = 0`, c.now,
			o.GetDocumentId()); err != nil {
			return err
		}
	}
	if err := c.exec(ctx, `UPDATE documents SET required = ?, grace_ms = ? WHERE id = ?`, o.GetRequired(), grace,
		o.GetDocumentId()); err != nil {
		return err
	}
	if !o.GetRequired() {
		if err := clearRoleStates(ctx, c, o.GetDocumentId()); err != nil { // plan 47 §7.1
			return err
		}
		return c.liftRestrictions(ctx)
	}
	return nil
}

// retireDocument retires a document (operation 80): it is no longer shown and no longer required; the versions and
// the records stay (the proof).
func (c *changeSet) retireDocument(ctx context.Context, o *raftv1.RetireDocument) error {
	if err := c.require(rolesAdmin, "RetireDocument"); err != nil {
		return err
	}
	if err := c.liveDocument(ctx, "RetireDocument", o.GetDocumentId()); err != nil {
		return err
	}
	kind, err := documentKind(ctx, c.tx, o.GetDocumentId())
	if err != nil {
		return err
	}
	if kind == consent.KindGrant { // plan 47 §3.5: only owners; the sessions of the admins under it end
		if err := c.require(rolesRBAC, "RetireDocument of a grant"); err != nil {
			return err
		}
		if err := endAdminSessions(ctx, c.tx, c.net.id); err != nil {
			return err
		}
	}
	if err := clearRoleStates(ctx, c, o.GetDocumentId()); err != nil { // plan 47 §7.1
		return err
	}
	if err := c.exec(ctx, `UPDATE documents SET retired_ms = ?, required = 0 WHERE id = ?`, c.now, o.GetDocumentId()); err != nil {
		return err
	}
	return c.liftRestrictions(ctx)
}

// enforceDocument ends the grace period of the current version at once (operation 81, "enforce now", critical): the
// devices that wait for this document are restricted in this change set.
func (c *changeSet) enforceDocument(ctx context.Context, o *raftv1.EnforceDocument) error {
	if err := c.require(rolesAdmin, "EnforceDocument"); err != nil {
		return err
	}
	if err := c.liveDocument(ctx, "EnforceDocument", o.GetDocumentId()); err != nil {
		return err
	}
	if err := c.grantOperation(ctx, "EnforceDocument", o.GetDocumentId()); err != nil {
		return err
	}
	var required bool
	if err := c.tx.QueryRowContext(ctx, `SELECT required FROM documents WHERE id = ?`, o.GetDocumentId()).Scan(&required); err != nil {
		return err
	}
	if !required {
		return reject("EnforceDocument: document %s is not required", o.GetDocumentId())
	}
	if err := c.exec(ctx, `UPDATE document_versions SET enforced_ms = ? WHERE document_id = ?
		AND version = (SELECT version FROM documents WHERE id = ?)`, c.now, o.GetDocumentId(), o.GetDocumentId()); err != nil {
		return err
	}
	return consentGate(ctx, c.apply, c.net.id, c.now)
}

// liftRestrictions ends the restriction of each device that waits for no required document any more.
func (c *changeSet) liftRestrictions(ctx context.Context) error {
	devs, err := column(ctx, c.tx, `SELECT id FROM devices WHERE network_id = ? AND consent_restricted_ms IS NOT NULL`, c.net.id)
	if err != nil {
		return err
	}
	for _, d := range devs {
		w, err := waiting(ctx, c.tx, d, c.now)
		if err != nil {
			return err
		}
		if !anyOverdue(w) {
			if err := c.exec(ctx, `UPDATE devices SET consent_restricted_ms = NULL WHERE id = ?`, d); err != nil {
				return err
			}
		}
	}
	return nil
}

// waitingDoc is a required or optional document that the user of a device did not accept in its current version.
type waitingDoc struct {
	id, typ, title string
	hash           []byte
	required       bool
	deadline       int64 // the end of the grace period (required documents)
	overdue        bool  // the deadline passed at now
	withdrawn      bool  // the user or the device withdrew the required version (question 564: overdue at once)
	acceptedMs     int64 // all: the time of the acceptance of the current version (0: not accepted)
}

// anyOverdue reports whether a required document is past its deadline.
func anyOverdue(ws []waitingDoc) bool {
	for _, w := range ws {
		if w.required && w.overdue {
			return true
		}
	}
	return false
}

// anyWithdrawn reports whether the required version of a document is withdrawn.
func anyWithdrawn(ws []waitingDoc) bool {
	for _, w := range ws {
		if w.required && w.withdrawn {
			return true
		}
	}
	return false
}

// waiting returns the documents that wait for the user of the device at now. deadline 0 of a required document: the
// grace period ended (or "enforce now"). A device without a user (a service device, a server node as a participant)
// waits for no user document; an unmanaged client has no agent (plan 47 §3.4).
func waiting(ctx context.Context, q querier, deviceID string, now int64) ([]waitingDoc, error) {
	return documentsOf(ctx, q, deviceID, now, false)
}

// documentsOf returns the documents of the device and its user at now; all: also the accepted ones.
func documentsOf(ctx context.Context, q querier, deviceID string, now int64, all bool) ([]waitingDoc, error) {
	var networkID string
	var user sql.NullString
	var created int64
	var unmanaged bool
	err := q.QueryRowContext(ctx, `SELECT network_id, owner_user_id, created_ms,
		EXISTS (SELECT 1 FROM unmanaged_devices u WHERE u.device_id = devices.id) FROM devices WHERE id = ?`, deviceID).
		Scan(&networkID, &user, &created, &unmanaged)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && (!user.Valid || unmanaged)) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	out, err := userDocuments(ctx, q, networkID, user.String, deviceID, created, now, all)
	if err != nil {
		return nil, err
	}
	// Plan 65 §5, §6: the debug grant, when the network requires it or it has no end of a session or by the user.
	if w, err := debugWaiting(ctx, q, networkID, user.String, deviceID, created, now); err != nil {
		return nil, err
	} else if w != nil {
		out = append(out, *w)
	}
	// Plan 65 §3, §6: the reporting grant, when the network requires it.
	if w, err := grantWaiting(ctx, q, networkID, consent.TypeReporting, user.String, deviceID, created, now); err != nil {
		return nil, err
	} else if w != nil {
		out = append(out, *w)
	}
	// Plan 47 §6.3: the locked settings of the device, when the network requires them.
	if w, err := lockedWaiting(ctx, q, networkID, deviceID, created, now); err != nil {
		return nil, err
	} else if w != nil {
		out = append(out, *w)
	}
	return out, nil
}

// userDocuments returns the documents of a user for a device (deviceID "": for a WireGuard peer, S-411) that exists
// since created, and the attestations of the roles of the user; all: also the accepted ones.
func userDocuments(ctx context.Context, q querier, networkID, userID, deviceID string, created, now int64,
	all bool) ([]waitingDoc, error) {
	user := sql.NullString{String: userID, Valid: true}
	rows, err := q.QueryContext(ctx, `SELECT d.id, d.type, v.title, v.hash, d.required, d.grace_ms, d.accept_valid_ms,
		v.published_ms, v.enforced_ms FROM documents d JOIN document_versions v ON v.document_id = d.id AND v.version = d.version
		WHERE d.network_id = ? AND d.retired_ms IS NULL AND d.kind = 'acknowledgement'
			AND (d.display_until_ms = 0 OR d.display_until_ms > ? OR d.required)
			AND (d.type <> 'exit-notice' OR `+exitAppliesSQL+`)
			AND (NOT EXISTS (SELECT 1 FROM document_attachments a WHERE a.document_id = d.id AND a.version = d.version)
				OR EXISTS (SELECT 1 FROM device_postures p WHERE p.device_id = ? AND
					instr(char(10) || p.features || char(10), char(10) || ? || char(10)) > 0))
			AND (d.target = 'network'
			OR (d.target LIKE 'group:%' AND EXISTS (SELECT 1 FROM groups g WHERE g.network_id = d.network_id
				AND g.deleted_ms IS NULL AND 'group:' || g.name = d.target
				AND (EXISTS (SELECT 1 FROM user_groups ug WHERE ug.group_id = g.id AND ug.user_id = ?)
					OR EXISTS (SELECT 1 FROM device_groups dg WHERE dg.group_id = g.id AND dg.device_id = ?)))))
		ORDER BY d.id`, networkID, now, deviceID, deviceID, user.String, deviceID, devfeature.ConsentAttachments,
		user.String, deviceID)
	if err != nil {
		return nil, err
	}
	type doc struct {
		waitingDoc
		grace, valid, published int64
		enforced                sql.NullInt64
	}
	var docs []doc
	for rows.Next() {
		var d doc
		if err := rows.Scan(&d.id, &d.typ, &d.title, &d.hash, &d.required, &d.grace, &d.valid, &d.published, &d.enforced); err != nil {
			rows.Close()
			return nil, err
		}
		docs = append(docs, d)
	}
	rows.Close()
	var out []waitingDoc
	for _, d := range docs {
		var action string
		var hash []byte
		var at int64
		err := q.QueryRowContext(ctx, `SELECT r.action, v.hash, r.time_ms FROM consent_records r
			JOIN document_versions v ON v.document_id = r.document_id AND v.version = r.version
			WHERE r.user_id = ? AND r.document_id = ? ORDER BY r.time_ms DESC, r.id DESC LIMIT 1`, user.String, d.id).
			Scan(&action, &hash, &at)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
		accepted := err == nil && action == "accept" && string(hash) == string(d.hash)
		expired := accepted && d.valid > 0 && at+d.valid <= now
		if accepted && !expired {
			if all {
				w := d.waitingDoc
				w.acceptedMs = at
				out = append(out, w)
			}
			continue
		}
		w := d.waitingDoc
		if w.required {
			w.deadline = max(d.published, created) + d.grace
			switch {
			case err == nil && action == "withdraw": // the user withdrew: no grace period (plan 47 §4.5)
				w.deadline, w.withdrawn = min(w.deadline, at), true
			case expired: // an acceptance that ended (its end was known)
				w.deadline = min(w.deadline, at+d.valid)
			}
			if d.enforced.Valid { // "enforce now"
				w.deadline = min(w.deadline, d.enforced.Int64)
			}
			// S-123: "enforce now" is overdue at each time (a step can have an earlier time: the hour of its statement).
			w.overdue = w.deadline <= now || d.enforced.Valid
		}
		out = append(out, w)
	}
	// Plan 47 §7.1: the attestations of the roles of the user (no gate).
	rs, err := roleWaiting(ctx, q, networkID, user.String, all)
	if err != nil {
		return nil, err
	}
	return append(out, rs...), nil
}

// consentGate restricts each active device of a user that has a required document past its deadline, and ends the
// restriction of a device that waits for none (plan 47 §4.4). New restrictions are the webhook event
// consent.restricted (S-116).
func consentGate(ctx context.Context, a *apply, networkID string, now int64) error {
	tx := a.tx
	if err := stepDeviceGrantVersions(ctx, tx, networkID, now); err != nil { // plan 47 §6.3: the start of the grace
		return err
	}
	lapsed, err := lapseRoles(ctx, a, networkID, now) // plan 47 §7.1
	if err != nil {
		return err
	}
	reviewed, err := lapseReviews(ctx, a, networkID, now) // plan 47 §7.2
	if err != nil {
		return err
	}
	lapsed = append(lapsed, reviewed...)
	if len(lapsed) > maxWebhookObjects {
		lapsed = lapsed[:maxWebhookObjects]
	}
	if len(lapsed) > 0 {
		if err := webhookEvent(ctx, a, networkID, EventRoleLapsed, now, "", lapsed...); err != nil {
			return err
		}
	}
	var restricted []WebhookObject
	devs, err := column(ctx, tx, `SELECT id FROM devices WHERE network_id = ? AND state = 'active' AND owner_user_id IS NOT NULL`,
		networkID)
	if err != nil {
		return err
	}
	// Question 564 (the gate check/grant-required): a withdrawal is overdue at once, also at a step with an earlier
	// time (the hour of its statement, S-123).
	atOnce, err := gateOpen(ctx, a, featureGrantRequired)
	if err != nil {
		return err
	}
	for _, d := range devs {
		w, err := waiting(ctx, tx, d, now)
		if err != nil {
			return err
		}
		if anyOverdue(w) || (atOnce && anyWithdrawn(w)) {
			var res sql.Result
			res, err = tx.ExecContext(ctx, `UPDATE devices SET consent_restricted_ms = ? WHERE id = ? AND consent_restricted_ms IS NULL`,
				now, d)
			if err != nil { // S-139 (SR-2026-12-05): res is nil after an error
				return err
			}
			if n, _ := res.RowsAffected(); n == 1 && len(restricted) < maxWebhookObjects {
				var name string
				_ = tx.QueryRowContext(ctx, `SELECT name FROM devices WHERE id = ?`, d).Scan(&name)
				restricted = append(restricted, WebhookObject{Type: "device", ID: d, Name: name, Verified: true})
			}
		} else {
			_, err = tx.ExecContext(ctx, `UPDATE devices SET consent_restricted_ms = NULL WHERE id = ?`, d)
		}
		if err != nil {
			return err
		}
	}
	// S-411 (SR-2026-12-18): the WireGuard peers of a user, as a device of the user (plan 58 §6).
	if err := peerConsentGate(ctx, tx, networkID, now); err != nil {
		return err
	}
	if len(restricted) > 0 {
		return webhookEvent(ctx, a, networkID, EventConsentRestricted, now, "", restricted...)
	}
	return nil
}

// applyConsentStep is the node command CONSENT_STEP (plan 47 §4.4): the gate at the time of a freshness statement of
// the voters (as DeviceExpiryStep), not at the clock of one node.
func applyConsentStep(ctx context.Context, a *apply) error {
	net, err := loadNetwork(ctx, a)
	if err != nil {
		return err
	}
	if err := verifyNodeSigner(ctx, a, net.id); err != nil {
		return err
	}
	p := &raftv1.ConsentStep{}
	if err := proto.Unmarshal(a.env.GetPayload(), p); err != nil {
		return reject("malformed ConsentStep")
	}
	chain, err := loadChain(ctx, a, net.id)
	if err != nil {
		return err
	}
	at, err := freshness.Verify(p.GetFreshness(), a.cfg.NetworkFingerprint, chain.Current())
	if err != nil {
		return reject("the freshness statement: %v", err)
	}
	now := at.UnixMilli()
	var last int64
	if err := a.tx.QueryRowContext(ctx, `SELECT consent_step_ms FROM networks WHERE id = ?`, net.id).Scan(&last); err != nil {
		return err
	}
	if now <= last {
		return reject("the freshness statement (%d) is not newer than the last step (%d)", now, last)
	}
	if _, err := a.tx.ExecContext(ctx, `UPDATE networks SET consent_step_ms = ? WHERE id = ?`, now, net.id); err != nil {
		return err
	}
	// S-496 (SR-2026-12-23): the windows of the reports after their retention. The table has rows only with the gate
	// check/reporting (release 0.53 on all nodes), so no other gate is necessary.
	if err := deleteReportWindows(ctx, a, net.id, now); err != nil {
		return err
	}
	if err := consentGate(ctx, a, net.id, now); err != nil {
		return err
	}
	return gatekeeperStep(ctx, a, net.id, last, now) // plan 79 §4.6 (after the gate gatekeeper/verdicts)
}

// applyRecordConsent is the node command RECORD_CONSENT (plan 47 §4.2): the acceptance or the withdrawal that the
// device of the user signed, with the session of the user. A node can not make one: it has no device key and no
// session. The record ends the restriction of the devices of the user at once when nothing else waits.
func applyRecordConsent(ctx context.Context, a *apply) error {
	net, err := loadNetwork(ctx, a)
	if err != nil {
		return err
	}
	p := &raftv1.RecordConsent{}
	if err := proto.Unmarshal(a.env.GetPayload(), p); err != nil {
		return reject("malformed RecordConsent")
	}
	acc := &signv1.Acceptance{}
	if err := proto.Unmarshal(p.GetAcceptance().GetBody(), acc); err != nil {
		return reject("malformed acceptance")
	}
	if acc.GetVersion() != 1 || acc.GetNetworkId() != net.id || (acc.GetAction() != "accept" && acc.GetAction() != "withdraw") {
		return reject("acceptance: network %q, action %q", acc.GetNetworkId(), acc.GetAction())
	}
	key, err := userDeviceKey(ctx, a, net.id, acc.GetUserId(), acc.GetDeviceId())
	if err != nil {
		return err
	}
	if err := sign.VerifyAll(sign.PurposeConsent, p.GetAcceptance(), key); err != nil {
		return reject("acceptance: %v", err)
	}
	now := max(a.env.GetSubmittedMs(), a.hwm) // the seal of the entry
	var docType, docKind string
	_ = a.tx.QueryRowContext(ctx, `SELECT type, kind FROM documents WHERE id = ? AND network_id = ?`, acc.GetDocumentId(),
		net.id).Scan(&docType, &docKind)
	// S-495 (SR-2026-12-23): a grant is accepted by the device (RECORD_GRANT), not by the user path; a record here
	// would not change the device, and the device would be restricted at the deadline. A grant is in the list of the
	// user only with the gates of release 0.53, so no gate is necessary.
	if docKind == consent.KindGrant {
		return reject("acceptance: document %s is a grant; accept or withdraw it in the grants of the device "+
			"(magrathea debug grant, magrathea reports grant)", acc.GetDocumentId())
	}
	// Plan 47 §7.1: the attestation of a role needs a step-up (the holder, not a process with the session file).
	if err := verifySession(ctx, a, p.GetSession(), acc.GetUserId(), acc.GetDeviceId(), now, docType == consent.TypeRole); err != nil {
		return err
	}
	if acc.GetTimeMs() > now+consentFuture.Milliseconds() {
		return reject("acceptance: the time is in the future")
	}
	var version uint32
	var retired sql.NullInt64
	err = a.tx.QueryRowContext(ctx, `SELECT v.version, d.retired_ms FROM document_versions v JOIN documents d ON d.id = v.document_id
		WHERE d.id = ? AND d.network_id = ? AND v.hash = ?`, acc.GetDocumentId(), net.id, acc.GetHash()).Scan(&version, &retired)
	if errors.Is(err, sql.ErrNoRows) {
		return reject("acceptance: no version of document %s with this hash", acc.GetDocumentId())
	}
	if err != nil {
		return err
	}
	if retired.Valid {
		return reject("acceptance: document %s is retired", acc.GetDocumentId())
	}
	var current uint32
	if err := a.tx.QueryRowContext(ctx, `SELECT version FROM documents WHERE id = ?`, acc.GetDocumentId()).Scan(&current); err != nil {
		return err
	}
	if acc.GetAction() == "accept" && version != current {
		return reject("acceptance: version %d of document %s is not the current version %d", version, acc.GetDocumentId(), current)
	}
	var last sql.NullInt64
	var count int
	if err := a.tx.QueryRowContext(ctx, `SELECT max(time_ms), count(*) FROM consent_records WHERE user_id = ? AND document_id = ?`,
		acc.GetUserId(), acc.GetDocumentId()).Scan(&last, &count); err != nil {
		return err
	}
	if last.Valid && acc.GetTimeMs() <= last.Int64 {
		return reject("acceptance: not newer than the last record of the user")
	}
	if count >= maxConsentRecords {
		return reject("acceptance: %d records of the user for document %s (the limit)", count, acc.GetDocumentId())
	}
	// S-125: the document applies to the device of the acceptance (its user, its groups).
	docs, err := documentsOf(ctx, a.tx, acc.GetDeviceId(), now, true)
	if err != nil {
		return err
	}
	if !slices.ContainsFunc(docs, func(w waitingDoc) bool { return w.id == acc.GetDocumentId() }) {
		return reject("acceptance: document %s does not apply to this user and device", acc.GetDocumentId())
	}
	raw, err := proto.Marshal(p.GetAcceptance())
	if err != nil {
		return err
	}
	if _, err := a.tx.ExecContext(ctx, `INSERT INTO consent_records (document_id, version, user_id, device_id, action, time_ms,
		recorded_ms, acceptance) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`, acc.GetDocumentId(), version, acc.GetUserId(),
		acc.GetDeviceId(), acc.GetAction(), acc.GetTimeMs(), now, raw); err != nil {
		return err
	}
	if docType == consent.TypeRole {
		if err := roleRecorded(ctx, a.tx, net.id, acc.GetDocumentId(), acc.GetUserId(), acc.GetAction(), now); err != nil {
			return err
		}
	}
	// The devices of the user: an acceptance ends the restriction at once; a withdrawal of a required document
	// restricts at once (question 564, the gate check/grant-required; before it at the next step, plan 47 §4.5).
	devs, err := column(ctx, a.tx, `SELECT id FROM devices WHERE owner_user_id = ? AND network_id = ?`, acc.GetUserId(),
		net.id)
	if err != nil {
		return err
	}
	for _, d := range devs {
		if err := gateDevice(ctx, a, d, now); err != nil {
			return err
		}
	}
	return nil
}

// WaitingDocuments returns the documents that wait for the device or its user (the configuration bundle, plan 47
// §4.3), at the time of the last step of the gate: the same result on each node (the agreement of the bundle).
func WaitingDocuments(ctx context.Context, q querier, deviceID string) ([]*apiv1.WaitingDocument, error) {
	var now int64
	if err := q.QueryRowContext(ctx, `SELECT n.consent_step_ms FROM networks n JOIN devices d ON d.network_id = n.id
		WHERE d.id = ?`, deviceID).Scan(&now); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	ws, err := waiting(ctx, q, deviceID, now)
	if err != nil {
		return nil, err
	}
	var restricted bool
	if err := q.QueryRowContext(ctx, `SELECT consent_restricted_ms IS NOT NULL FROM devices WHERE id = ?`, deviceID).
		Scan(&restricted); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	out := make([]*apiv1.WaitingDocument, 0, len(ws))
	for _, w := range ws {
		wd := &apiv1.WaitingDocument{DocumentId: w.id, Type: w.typ, Title: w.title, Hash: w.hash}
		if w.required {
			wd.DeadlineMs, wd.Restricted = w.deadline, restricted
		}
		out = append(out, wd)
	}
	return out, nil
}

// DocumentByHash returns a document with the version of the hash (empty: the current version).
func DocumentByHash(ctx context.Context, q querier, id string, hash []byte) (*apiv1.Document, error) {
	d := &apiv1.Document{Id: id}
	var retired sql.NullInt64
	query := `SELECT d.type, d.kind, d.target, d.required, d.grace_ms, d.accept_valid_ms, d.retired_ms, v.version, v.hash,
		v.title, v.text, v.published_ms, v.limits, v.generator, d.display_until_ms, coalesce(d.own_text, '')
		FROM documents d JOIN document_versions v ON v.document_id = d.id
		WHERE d.id = ? AND `
	args := []any{id}
	if len(hash) == 0 {
		query += `v.version = d.version`
	} else {
		query += `v.hash = ?`
		args = append(args, hash)
	}
	var limits []byte
	err := q.QueryRowContext(ctx, query, args...).Scan(&d.Type, &d.Kind, &d.Target, &d.Required, &d.GraceMs, &d.AcceptValidMs,
		&retired, &d.Version, &d.Hash, &d.Title, &d.Text, &d.PublishedMs, &limits, &d.Generator, &d.DisplayUntilMs, &d.OwnText)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNoDocument
	}
	if err != nil {
		return nil, err
	}
	d.RetiredMs = retired.Int64
	if d.DebugGrant, d.Reporting, err = versionLimits(d.GetType(), limits); err != nil {
		return nil, err
	}
	d.Attachments, err = versionAttachments(ctx, q, id, d.GetVersion())
	return d, err
}

// ErrNoDocument: no document or version with the ID or the hash.
var ErrNoDocument = errors.New("no such document or version")

// documentRequired reports whether the document of the operation is required now (the risk class, plan 47 §3.5).
func (c *changeSet) documentRequired(op interface{ GetDocumentId() string }) bool {
	var required bool
	_ = c.tx.QueryRowContext(context.Background(), `SELECT required FROM documents WHERE id = ?`, op.GetDocumentId()).
		Scan(&required)
	return required
}

// attestationOff reports whether the PutDocument turns a required attestation off (S-215).
func (c *changeSet) attestationOff(p *raftv1.PutDocument) bool {
	if p == nil || p.GetRequired() || c.apply == nil || c.tx == nil {
		return false
	}
	return c.documentAttestation(p.GetDocumentId()) && c.documentRequired(p)
}

// attestationWeaker reports whether a PutDocument or SetDocumentRequired that keeps a required attestation required
// makes it weaker (S-244, SR-2026-12-10): a longer grace period, or another period of an access review (its periods
// start again: the fix of S-218). It is a decision of the owners, as the attestation off; else the persons that the
// attestation reviews hold off their own lapse. With the gate of release 0.41 (the risk and the owner rule change).
func (c *changeSet) attestationWeaker(docID string, required bool, graceMs int64, period *int64) bool {
	if !required || c.apply == nil || c.tx == nil || !c.documentAttestation(docID) {
		return false
	}
	ctx := context.Background()
	if open, err := gateOpen(ctx, c.apply, featureFixes041); err != nil || !open {
		return false
	}
	var stored bool
	var typ string
	var grace, valid sql.NullInt64
	if err := c.tx.QueryRowContext(ctx, `SELECT required, type, grace_ms, accept_valid_ms FROM documents WHERE id = ?`,
		docID).Scan(&stored, &typ, &grace, &valid); err != nil || !stored {
		return false
	}
	if period != nil && typ == consent.TypeAccessReview && *period != valid.Int64 {
		return true
	}
	g, err := documentGrace("", graceMs)
	return err == nil && g > grace.Int64
}

// roleNewVersion reports whether a PutDocument makes a new version (another title or text) of a required role
// attestation (S-263, SR-2026-12-12): the grace period of each holder starts again, so the persons that the
// attestation reviews could hold off their own lapse. It is a decision of the owners, as S-244. With the gate of
// release 0.42.
func (c *changeSet) roleNewVersion(p *raftv1.PutDocument) bool {
	if !p.GetRequired() || p.GetType() != consent.TypeRole || c.apply == nil || c.tx == nil {
		return false
	}
	ctx := context.Background()
	if open, err := gateOpen(ctx, c.apply, featureFixes042); err != nil || !open {
		return false
	}
	var required bool
	var title, text string
	if err := c.tx.QueryRowContext(ctx, `SELECT d.required, v.title, v.text FROM documents d JOIN document_versions v
		ON v.document_id = d.id AND v.version = d.version WHERE d.id = ? AND d.type = 'role'`, p.GetDocumentId()).
		Scan(&required, &title, &text); err != nil {
		return false
	}
	return required && (title != p.GetTitle() || text != p.GetText())
}

// documentWeaker is attestationWeaker for an operation (nil: not a PutDocument or SetDocumentRequired); for a
// PutDocument also a new version of a required role attestation (roleNewVersion).
func (c *changeSet) documentWeaker(op *raftv1.Operation) bool {
	if p := op.GetPutDocument(); p != nil {
		period := p.GetAcceptValidMs()
		return c.attestationWeaker(p.GetDocumentId(), p.GetRequired(), p.GetGraceMs(), &period) || c.roleNewVersion(p)
	}
	if r := op.GetSetDocumentRequired(); r != nil {
		return c.attestationWeaker(r.GetDocumentId(), r.GetRequired(), r.GetGraceMs(), nil)
	}
	return false
}

// documentAttestation reports whether the document is an attestation (plan 47 §7; the risk class).
func (c *changeSet) documentAttestation(id string) bool {
	if c.apply == nil || c.tx == nil {
		return false
	}
	kind, _ := documentKind(context.Background(), c.tx, id)
	return kind == consent.KindAttestation
}

// documentGrant reports whether the operation (PutDocument or RetireDocument) is on a grant (the risk class).
func (c *changeSet) documentGrant(op *raftv1.Operation) bool {
	if p := op.GetPutDocument(); p != nil {
		return p.GetType() == consent.TypeDebugGrant || p.GetType() == consent.TypeReporting
	}
	kind, _ := documentKind(context.Background(), c.tx, op.GetRetireDocument().GetDocumentId())
	return kind == consent.KindGrant
}

// debugGrantDocument reports whether the document is the debug grant (false without a transaction).
func (c *changeSet) debugGrantDocument(id string) bool {
	return c.documentType(id) == consent.TypeDebugGrant
}

// ownersGrantDocument reports whether the document is a grant that only owners require or enforce: the debug grant
// and the reporting grant (plan 65 §3.3, §6; S-489).
func (c *changeSet) ownersGrantDocument(id string) bool {
	t := c.documentType(id)
	return t == consent.TypeDebugGrant || t == consent.TypeReporting
}

// documentType is the type of the document ("" without a transaction).
func (c *changeSet) documentType(id string) string {
	if c.apply == nil || c.tx == nil {
		return ""
	}
	var typ string
	_ = c.tx.QueryRowContext(context.Background(), `SELECT type FROM documents WHERE id = ?`, id).Scan(&typ)
	return typ
}

// OwnDocuments returns the documents of the device and its user at now, also the accepted ones (the frontends of
// the user, plan 47 §4.3).
func OwnDocuments(ctx context.Context, q querier, deviceID string, now int64) ([]*apiv1.WaitingDocument, error) {
	ws, err := documentsOf(ctx, q, deviceID, now, true)
	if err != nil {
		return nil, err
	}
	var restricted bool
	if err := q.QueryRowContext(ctx, `SELECT consent_restricted_ms IS NOT NULL FROM devices WHERE id = ?`, deviceID).
		Scan(&restricted); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	out := make([]*apiv1.WaitingDocument, 0, len(ws))
	for _, w := range ws {
		wd := &apiv1.WaitingDocument{DocumentId: w.id, Type: w.typ, Title: w.title, Hash: w.hash, AcceptedMs: w.acceptedMs}
		if w.required && w.acceptedMs == 0 {
			wd.DeadlineMs, wd.Restricted = w.deadline, restricted
		}
		out = append(out, wd)
	}
	return out, nil
}

// DocumentSummaries returns the documents with their counts at now (the view of the admins, plan 47 §4.6).
func DocumentSummaries(ctx context.Context, q querier, retired bool, now int64) ([]*apiv1.DocumentSummary, error) {
	query := `SELECT id FROM documents`
	if !retired {
		query += ` WHERE retired_ms IS NULL`
	}
	docIDs, err := column(ctx, q, query+` ORDER BY created_ms, id`)
	if err != nil {
		return nil, err
	}
	accepters, err := accepterStates(ctx, q, now)
	if err != nil {
		return nil, err
	}
	var out []*apiv1.DocumentSummary
	for _, id := range docIDs {
		d, err := DocumentByHash(ctx, q, id, nil)
		if err != nil {
			return nil, err
		}
		sum := &apiv1.DocumentSummary{Document: d}
		if d.GetKind() == consent.KindGrant { // a device grant: the devices that accepted it (none waits)
			if sum.Accepted, err = grantAccepted(ctx, q, id, now); err != nil {
				return nil, err
			}
			out = append(out, sum)
			continue
		}
		for _, st := range accepters[id] {
			switch {
			case st.accepted:
				sum.Accepted++
			case st.restricted:
				sum.Waiting++
				sum.RestrictedDevices++ // the users with a restricted device: one count each
			default:
				sum.Waiting++
			}
		}
		out = append(out, sum)
	}
	return out, nil
}

// accepterState is the state of one user for one document.
type accepterState struct {
	accepted   bool
	deadline   int64
	restricted bool
}

// accepterStates returns, for each document, the state of each user with an active device that the document
// applies to.
func accepterStates(ctx context.Context, q querier, now int64) (map[string]map[string]*accepterState, error) {
	rows, err := q.QueryContext(ctx, `SELECT id, owner_user_id, consent_restricted_ms IS NOT NULL FROM devices
		WHERE state = 'active' AND owner_user_id IS NOT NULL ORDER BY id`)
	if err != nil {
		return nil, err
	}
	type dev struct {
		id, user   string
		restricted bool
	}
	var devs []dev
	for rows.Next() {
		var d dev
		if err := rows.Scan(&d.id, &d.user, &d.restricted); err != nil {
			rows.Close()
			return nil, err
		}
		devs = append(devs, d)
	}
	rows.Close()
	out := map[string]map[string]*accepterState{}
	for _, d := range devs {
		ws, err := documentsOf(ctx, q, d.id, now, true)
		if err != nil {
			return nil, err
		}
		for _, w := range ws {
			if out[w.id] == nil {
				out[w.id] = map[string]*accepterState{}
			}
			st := out[w.id][d.user]
			if st == nil {
				st = &accepterState{accepted: w.acceptedMs > 0, deadline: w.deadline}
				out[w.id][d.user] = st
			}
			st.restricted = st.restricted || d.restricted
		}
	}
	return out, nil
}

// DocumentStatus returns a version of a document (0: the current one), all its records, and the users who did not
// accept the version (plan 47 §4.6; the export for an auditor).
func DocumentStatus(ctx context.Context, q querier, id string, version uint32, now int64) (*apiv1.GetDocumentStatusResponse, error) {
	var hash []byte
	if version > 0 {
		if err := q.QueryRowContext(ctx, `SELECT hash FROM document_versions WHERE document_id = ? AND version = ?`, id, version).
			Scan(&hash); errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNoDocument
		} else if err != nil {
			return nil, err
		}
	}
	d, err := DocumentByHash(ctx, q, id, hash)
	if err != nil {
		return nil, err
	}
	resp := &apiv1.GetDocumentStatusResponse{Document: d}
	rows, err := q.QueryContext(ctx, `SELECT r.user_id, u.login, r.device_id, dv.name, r.version, v.hash, r.action, r.time_ms,
		r.recorded_ms, r.acceptance, dv.signing_pubkey FROM consent_records r JOIN users u ON u.id = r.user_id
		JOIN devices dv ON dv.id = r.device_id
		JOIN document_versions v ON v.document_id = r.document_id AND v.version = r.version
		WHERE r.document_id = ? ORDER BY r.time_ms, r.id`, id)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		r := &apiv1.ConsentRecord{Acceptance: &signv1.Signed{}}
		var raw []byte
		if err := rows.Scan(&r.UserId, &r.Login, &r.DeviceId, &r.DeviceName, &r.Version, &r.Hash, &r.Action, &r.TimeMs,
			&r.RecordedMs, &raw, &r.DevicePubkey); err != nil {
			rows.Close()
			return nil, err
		}
		_ = proto.Unmarshal(raw, r.Acceptance)
		resp.Records = append(resp.Records, r)
	}
	rows.Close()
	if version == 0 || version == d.GetVersion() {
		states, err := accepterStates(ctx, q, now)
		if err != nil {
			return nil, err
		}
		for user, st := range states[id] {
			if st.accepted {
				continue
			}
			var login string
			_ = q.QueryRowContext(ctx, `SELECT login FROM users WHERE id = ?`, user).Scan(&login)
			resp.Waiting = append(resp.Waiting, &apiv1.DocumentAccepter{UserId: user, Login: login, DeadlineMs: st.deadline,
				Restricted: st.restricted})
		}
		slices.SortFunc(resp.Waiting, func(a, b *apiv1.DocumentAccepter) int { return strings.Compare(a.GetLogin(), b.GetLogin()) })
	}
	return resp, nil
}

// peerConsentGate restricts each WireGuard peer of a user that has a required document past its deadline (the grace
// period starts at the creation of the peer), and ends the restriction of a peer that waits for none (S-411).
func peerConsentGate(ctx context.Context, tx *sql.Tx, networkID string, now int64) error {
	type peer struct {
		id, user string
		created  int64
	}
	rows, err := tx.QueryContext(ctx, `SELECT id, owner_user_id, created_ms FROM wireguard_peers WHERE network_id = ?
		AND state <> 'ended' AND owner_user_id IS NOT NULL ORDER BY id`, networkID)
	if err != nil {
		return err
	}
	var peers []peer
	for rows.Next() {
		var p peer
		if err := rows.Scan(&p.id, &p.user, &p.created); err != nil {
			rows.Close()
			return err
		}
		peers = append(peers, p)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, p := range peers {
		w, err := userDocuments(ctx, tx, networkID, p.user, "", p.created, now, false)
		if err != nil {
			return err
		}
		if anyOverdue(w) {
			_, err = tx.ExecContext(ctx, `UPDATE wireguard_peers SET consent_restricted_ms = ? WHERE id = ?
				AND consent_restricted_ms IS NULL`, now, p.id)
		} else {
			_, err = tx.ExecContext(ctx, `UPDATE wireguard_peers SET consent_restricted_ms = NULL WHERE id = ?`, p.id)
		}
		if err != nil {
			return err
		}
	}
	return nil
}
