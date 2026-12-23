package fsm

// The grants with a version for each device (release 0.40, plan 47 §6.2, §6.3, question 423): the carrier grant (a
// device of a user carries the traffic of others as a gateway or an exit node) and the locked settings. One document of
// each type for the network (kind grant); each managed device of a user with roles or locks gets its own version: the
// own text of the admin, the text that Magrathea makes from the content, the device ID and the content in the hash.
// The version is not in document_versions: the state machine makes it from the state at each call. The device
// accepts it with RECORD_GRANT; the record keeps the accepted content (consent_records.content), which stays valid
// after a new version (the agent keeps the accepted roles and waits with the new ones).

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"slices"

	"google.golang.org/protobuf/proto"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/consent"
	"github.com/scm2342/magrathea/internal/statemodel"
)

// The gates of the two grants (plan 47 §11).
const (
	featureCarrierGrant = "check/carrier-grant"
	featureLockedGrant  = "check/locked-grant"
	// DeviceFeatureCarrier and DeviceFeatureLocked: the agent knows the grant (it shows it and checks its own copy).
	// They stay held until the first document of their type (question 384); a required document needs them enabled.
	DeviceFeatureCarrier = "device/carrier-grant"
	DeviceFeatureLocked  = "device/locked-grant"
	// DeviceFeatureDebugGrant (plan 65 §6): the agent shows a required debug grant and accepts it for the device. It
	// stays held until the first debug grant of the generator version 3; a required debug grant needs it enabled.
	DeviceFeatureDebugGrant = "device/debug-grant"
)

// deviceGrantFeature is the gate and the device feature of a type ("": not a type with a version for each device).
func deviceGrantFeature(typ string) (gate, device string) {
	switch typ {
	case consent.TypeCarrier:
		return featureCarrierGrant, DeviceFeatureCarrier
	case consent.TypeLockedSettings:
		return featureLockedGrant, DeviceFeatureLocked
	}
	return "", ""
}

// isDeviceGrant reports whether the type has a version for each device.
func isDeviceGrant(typ string) bool { return slices.Contains(consent.DeviceGrantTypes, typ) }

// deviceGrantGenerator is the generator version of the type.
func deviceGrantGenerator(typ string) uint32 {
	if typ == consent.TypeCarrier {
		return consent.CarrierGenerator
	}
	return consent.LockedGenerator
}

// templateText is the text of the version of the document in document_versions: the own text and the generated
// text without a content (the frontends of the admins show it; a device accepts its own version).
func templateText(typ, own string) string {
	if typ == consent.TypeCarrier {
		return consent.WithOwn(own, consent.CarrierText(&signv1.Carrier{}))
	}
	return consent.WithOwn(own, consent.LockedText(&signv1.LockedSettings{}))
}

// checkDeviceGrantDocument checks the parts of PutDocument of a carrier grant or of the locked settings: the gate,
// the target network, no end of the acceptance, no end of display, one document of the type, the own text, and the
// device feature for a required document. It returns the text of the version of the document.
func (c *changeSet) checkDeviceGrantDocument(ctx context.Context, o *raftv1.PutDocument) (string, error) {
	gate, device := deviceGrantFeature(o.GetType())
	if open, err := gateOpen(ctx, c.apply, gate); err != nil {
		return "", err
	} else if !open {
		return "", reject("PutDocument: the type %s needs release 0.40 on all server nodes", o.GetType())
	}
	if o.GetTarget() != "network" {
		return "", reject("PutDocument: the target of a %s document is network (each device gets its own version)", o.GetType())
	}
	if o.GetAcceptValidMs() != 0 || o.GetDisplayUntilMs() != 0 || o.GetDebugGrant() != nil {
		return "", reject("PutDocument: a %s document has no end of the acceptance, no end of display and no limits", o.GetType())
	}
	if t := o.GetText(); t != "" {
		if err := CheckDocumentText("PutDocument: the text", t, consent.MaxOwnText, true); err != nil {
			return "", err
		}
	}
	var n int
	if err := c.tx.QueryRowContext(ctx, `SELECT count(*) FROM documents WHERE network_id = ? AND type = ? AND retired_ms IS NULL
		AND id <> ?`, c.net.id, o.GetType(), o.GetDocumentId()).Scan(&n); err != nil {
		return "", err
	}
	if n > 0 {
		return "", reject("PutDocument: the network has a %s document (change it, or retire it first)", o.GetType())
	}
	if o.GetRequired() {
		st, err := loadDeviceFeature(ctx, c.tx, c.net.id, device)
		if err != nil {
			return "", err
		}
		if st.phase != "enabled" {
			return "", reject("PutDocument: a required %s document needs the device feature %s in the phase enabled (now %s): "+
				"magrathea admin features enable %s", o.GetType(), device, st.phase, device)
		}
	}
	return templateText(o.GetType(), o.GetText()), nil
}

// grantDoc is the live document of a device grant type.
type grantDoc struct {
	id, typ, title, own string
	version             uint32
	required            bool
	graceMs             int64
}

func loadGrantDoc(ctx context.Context, q querier, networkID, typ string) (*grantDoc, error) {
	g := &grantDoc{typ: typ}
	var own sql.NullString
	err := q.QueryRowContext(ctx, `SELECT d.id, d.version, d.required, d.grace_ms, d.own_text, v.title FROM documents d
		JOIN document_versions v ON v.document_id = d.id AND v.version = d.version
		WHERE d.network_id = ? AND d.kind = 'grant' AND d.type = ? AND d.retired_ms IS NULL ORDER BY d.id LIMIT 1`,
		networkID, typ).Scan(&g.id, &g.version, &g.required, &g.graceMs, &own, &g.title)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	g.own = own.String
	return g, err
}

// isUserDevice reports whether the device is a managed device of a user that is not revoked (only such a device has
// a version: a service device and a server node need no grant, an unmanaged client has no agent).
func isUserDevice(ctx context.Context, q querier, deviceID string) (bool, error) {
	var ok bool
	err := q.QueryRowContext(ctx, `SELECT owner_user_id IS NOT NULL AND state <> 'revoked'
		AND NOT EXISTS (SELECT 1 FROM unmanaged_devices u WHERE u.device_id = devices.id) FROM devices WHERE id = ?`, deviceID).
		Scan(&ok)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return ok, err
}

// deviceVersion returns the version of the device of the document g, and its content in the deterministic encoding
// (nil: the device has no roles or locks, or is not a managed device of a user).
func deviceVersion(ctx context.Context, q querier, networkID string, g *grantDoc, deviceID string) (*apiv1.Document, []byte, error) {
	if ok, err := isUserDevice(ctx, q, deviceID); err != nil || !ok {
		return nil, nil, err
	}
	d := &apiv1.Document{Id: g.id, Type: g.typ, Kind: consent.KindGrant, Title: g.title, Target: "network",
		Required: g.required, GraceMs: g.graceMs, Version: g.version, Generator: deviceGrantGenerator(g.typ),
		OwnText: g.own, DeviceId: deviceID}
	var content proto.Message
	switch g.typ {
	case consent.TypeCarrier:
		c, err := statemodel.DeviceCarrier(ctx, q, deviceID)
		if err != nil {
			return nil, nil, err
		}
		if len(c.GetRoutes()) == 0 && len(c.GetExitNodes()) == 0 {
			return nil, nil, nil
		}
		d.Carrier, content = c, c
	case consent.TypeLockedSettings:
		l, err := statemodel.DeviceLocks(ctx, q, networkID, deviceID)
		if err != nil {
			return nil, nil, err
		}
		if len(l.GetSettings()) == 0 {
			return nil, nil, nil
		}
		d.LockedSettings, content = l, l
	}
	d.Text = consent.DeviceGrantText(g.own, d)
	d.Hash = consent.DocumentHash(networkID, d)
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(content)
	return d, raw, err
}

// recordDeviceGrant is RECORD_GRANT of a carrier grant or of the locked settings: an acceptance of the current
// version of the device (it keeps the content), or a withdrawal (of each version).
func recordDeviceGrant(ctx context.Context, a *apply, networkID, typ string, p *raftv1.RecordGrant, acc *signv1.Acceptance,
	now int64) error {
	gate, _ := deviceGrantFeature(typ)
	if open, err := gateOpen(ctx, a, gate); err != nil {
		return err
	} else if !open {
		return reject("RECORD_GRANT of a %s document needs release 0.40 on all server nodes", typ)
	}
	g, err := loadGrantDoc(ctx, a.tx, networkID, typ)
	if err != nil {
		return err
	}
	if g == nil || g.id != acc.GetDocumentId() {
		return reject("grant: document %s is not the live %s document", acc.GetDocumentId(), typ)
	}
	if acc.GetEndMs() != 0 {
		return reject("grant: a %s grant has no end", typ)
	}
	var content []byte
	if acc.GetAction() == "accept" {
		d, raw, err := deviceVersion(ctx, a.tx, networkID, g, acc.GetDeviceId())
		if err != nil {
			return err
		}
		if d == nil {
			return reject("grant: device %s has no version of the %s document (no roles or locks)", acc.GetDeviceId(), typ)
		}
		if !bytes.Equal(acc.GetHash(), d.GetHash()) {
			return reject("grant: the hash is not the hash of the current version of device %s", acc.GetDeviceId())
		}
		content = raw
	}
	var last sql.NullInt64
	var count int
	if err := a.tx.QueryRowContext(ctx, `SELECT max(time_ms), count(*) FROM consent_records WHERE device_id = ? AND document_id = ?`,
		acc.GetDeviceId(), g.id).Scan(&last, &count); err != nil {
		return err
	}
	if last.Valid && acc.GetTimeMs() <= last.Int64 {
		return reject("grant: not newer than the last record of the device")
	}
	if count >= maxConsentRecords {
		return reject("grant: %d records of the device for document %s (the limit)", count, g.id)
	}
	raw, err := proto.Marshal(p.GetAcceptance())
	if err != nil {
		return err
	}
	if _, err = a.tx.ExecContext(ctx, `INSERT INTO consent_records (document_id, version, user_id, device_id, action, time_ms,
		recorded_ms, acceptance, accepter, end_ms, content) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)`, g.id, g.version,
		acc.GetUserId(), acc.GetDeviceId(), acc.GetAction(), acc.GetTimeMs(), now, raw, consent.AccepterDevice, content); err != nil {
		return err
	}
	// An acceptance of the locked settings ends the restriction of the device at once when nothing else waits (as
	// RECORD_CONSENT); a withdrawal restricts it at once (question 564, the gate check/grant-required).
	if typ != consent.TypeLockedSettings {
		return nil
	}
	return gateDevice(ctx, a, acc.GetDeviceId(), now)
}

// deviceGrantsOf returns the device grants of the device in their current versions, with the content of its last
// valid acceptance (ListGrants).
func deviceGrantsOf(ctx context.Context, q querier, networkID, deviceID string) ([]*apiv1.DeviceGrant, error) {
	var out []*apiv1.DeviceGrant
	for _, typ := range consent.DeviceGrantTypes {
		g, err := loadGrantDoc(ctx, q, networkID, typ)
		if err != nil {
			return nil, err
		}
		if g == nil {
			continue
		}
		d, _, err := deviceVersion(ctx, q, networkID, g, deviceID)
		if err != nil {
			return nil, err
		}
		raw, err := statemodel.AcceptedContent(ctx, q, g.id, deviceID)
		if err != nil {
			return nil, err
		}
		if d == nil && raw == nil {
			continue
		}
		dg := &apiv1.DeviceGrant{Document: d}
		if d == nil { // no roles or locks now, but an acceptance: the device can withdraw it
			dg.Document = &apiv1.Document{Id: g.id, Type: typ, Kind: consent.KindGrant, Title: g.title, DeviceId: deviceID}
		}
		if raw != nil {
			var at int64
			var hash []byte
			var acc []byte
			if err := q.QueryRowContext(ctx, `SELECT time_ms, acceptance FROM consent_records WHERE document_id = ?
				AND device_id = ? AND accepter = 'device' ORDER BY id DESC LIMIT 1`, g.id, deviceID).Scan(&at, &acc); err != nil {
				return nil, err
			}
			s := &signv1.Signed{}
			body := &signv1.Acceptance{}
			if proto.Unmarshal(acc, s) == nil && proto.Unmarshal(s.GetBody(), body) == nil {
				hash = body.GetHash()
			}
			if d != nil && bytes.Equal(hash, d.GetHash()) {
				dg.AcceptedMs = at
			}
			if typ == consent.TypeCarrier {
				dg.AcceptedCarrier = &signv1.Carrier{}
				if err := proto.Unmarshal(raw, dg.AcceptedCarrier); err != nil {
					return nil, err
				}
			} else {
				dg.AcceptedLockedSettings = &signv1.LockedSettings{}
				if err := proto.Unmarshal(raw, dg.AcceptedLockedSettings); err != nil {
					return nil, err
				}
			}
		}
		out = append(out, dg)
	}
	return out, nil
}

// stepDeviceGrantVersions records the first time that a step saw the current version of each device of the locked
// settings (the start of its grace period), when the document is required.
func stepDeviceGrantVersions(ctx context.Context, tx *sql.Tx, networkID string, now int64) error {
	g, err := loadGrantDoc(ctx, tx, networkID, consent.TypeLockedSettings)
	if err != nil || g == nil || !g.required {
		return err
	}
	devs, err := column(ctx, tx, `SELECT id FROM devices WHERE network_id = ? AND state = 'active' AND owner_user_id IS NOT NULL
		ORDER BY id`, networkID)
	if err != nil {
		return err
	}
	for _, dev := range devs {
		d, _, err := deviceVersion(ctx, tx, networkID, g, dev)
		if err != nil {
			return err
		}
		if d == nil {
			if _, err := tx.ExecContext(ctx, `DELETE FROM device_grant_versions WHERE device_id = ? AND document_id = ?`, dev,
				g.id); err != nil {
				return err
			}
			continue
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO device_grant_versions (device_id, document_id, hash, since_ms)
			VALUES (?, ?, ?, ?) ON CONFLICT (device_id, document_id) DO UPDATE SET hash = excluded.hash,
			since_ms = excluded.since_ms WHERE device_grant_versions.hash <> excluded.hash`, dev, g.id, d.GetHash(), now); err != nil {
			return err
		}
	}
	return nil
}

// lockedWaiting returns the locked settings of the device as a waiting document when the network requires them and
// the device did not accept its current version (nil: nothing waits). The grace period starts at the first step that
// saw the version (device_grant_versions); without one, now.
func lockedWaiting(ctx context.Context, q querier, networkID, deviceID string, created, now int64) (*waitingDoc, error) {
	g, err := loadGrantDoc(ctx, q, networkID, consent.TypeLockedSettings)
	if err != nil || g == nil || !g.required {
		return nil, err
	}
	d, _, err := deviceVersion(ctx, q, networkID, g, deviceID)
	if err != nil || d == nil {
		return nil, err
	}
	var action string
	var acc []byte
	var at int64
	err = q.QueryRowContext(ctx, `SELECT action, acceptance, time_ms FROM consent_records WHERE document_id = ? AND device_id = ?
		AND accepter = 'device' ORDER BY id DESC LIMIT 1`, g.id, deviceID).Scan(&action, &acc, &at)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	withdrawn := err == nil && action == "withdraw"
	if err == nil && action == "accept" {
		s, body := &signv1.Signed{}, &signv1.Acceptance{}
		if proto.Unmarshal(acc, s) == nil && proto.Unmarshal(s.GetBody(), body) == nil && bytes.Equal(body.GetHash(), d.GetHash()) {
			return nil, nil
		}
	}
	since := now
	var seenHash []byte
	var seen int64
	if err := q.QueryRowContext(ctx, `SELECT hash, since_ms FROM device_grant_versions WHERE device_id = ? AND document_id = ?`,
		deviceID, g.id).Scan(&seenHash, &seen); err == nil && bytes.Equal(seenHash, d.GetHash()) {
		since = seen
	} else if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	w := &waitingDoc{id: g.id, typ: g.typ, title: g.title, hash: d.GetHash(), required: true,
		deadline: max(since, created) + g.graceMs}
	if withdrawn { // a withdrawal: no grace period (plan 47 §4.5, §6.3)
		w.deadline = min(w.deadline, at)
	}
	w.overdue = w.deadline <= now
	return w, nil
}
