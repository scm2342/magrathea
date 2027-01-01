package fsm

// The reporting grant (release 0.53, plan 65 §3, ADR-0096): an owner publishes a document of the kind grant with the
// data classes, their levels and the settings in the hashed limits; a device accepts it with its device key
// (RECORD_GRANT); a required one starts the gate of plan 47 §4.4 (the gates check/grant-required and check/reporting,
// the device feature device/reporting). The reports themselves are not in the state (plan 65 §3.6).

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"google.golang.org/protobuf/proto"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/consent"
)

// featureReporting (release 0.53, plan 65 §3, §6): the documents of the type reporting and their acceptance by the
// devices. A node of an older release refuses both.
const featureReporting = "check/reporting"

// DeviceFeatureReporting (plan 65 §6): the agent shows the reporting grant, accepts it for the device and sends the
// reports. It stays held until the first reporting grant; a required one needs it enabled.
const DeviceFeatureReporting = "device/reporting"

// reportingLimits checks the part of PutDocument of a reporting grant and returns the normalized limits: the gate,
// only owners, the requirement with its gates, the end as a date, the class peers only with the path reports, and
// one reporting grant in the network.
func (c *changeSet) reportingLimits(ctx context.Context, o *raftv1.PutDocument) (*signv1.ReportingGrant, error) {
	if open, err := gateOpen(ctx, c.apply, featureReporting); err != nil {
		return nil, err
	} else if !open {
		return nil, reject("PutDocument: a reporting grant needs release 0.53 on all server nodes")
	}
	if err := c.require(rolesRBAC, "PutDocument of a reporting grant"); err != nil {
		return nil, err
	}
	if o.GetRequired() {
		if err := c.reportingRequirable(ctx, "PutDocument"); err != nil {
			return nil, err
		}
	}
	if o.GetDisplayUntilMs() != 0 || len(o.GetAttachments()) > 0 {
		return nil, reject("PutDocument: a reporting grant has no end of display and no attachments")
	}
	in := proto.CloneOf(o.GetReporting())
	if in == nil {
		in = &signv1.ReportingGrant{}
	}
	if in.GetTarget() != "" && in.GetTarget() != o.GetTarget() {
		return nil, reject("PutDocument: the target of the limits %q is not the target of the document %q", in.GetTarget(),
			o.GetTarget())
	}
	in.Target = o.GetTarget() // plan 65 §3.3: the target is in the hashed limits
	// A validity (the frontends) becomes the date: the publication plus the validity (as the debug grant).
	if v := o.GetAcceptValidMs(); v != 0 {
		if in.GetEndMs() != 0 {
			return nil, reject("PutDocument: a reporting grant has the end as a date or as a validity, not both")
		}
		in.EndMs = c.now + v
	}
	limits, err := consent.NormalizeReporting(in)
	if err != nil {
		return nil, reject("PutDocument: the reporting grant: %v", err)
	}
	if limits.GetEndMs() != 0 && limits.GetEndMs() <= c.now {
		return nil, reject("PutDocument: the end of the reporting grant is in the past")
	}
	if peers := consent.ReportingClassOf(limits, consent.ClassPeers); peers != nil {
		// Question 567: peers only while the path reports are on, at most with their history.
		on, history, err := PathSettings(ctx, c.tx, c.net.id)
		if err != nil {
			return nil, err
		}
		if !on || history.Milliseconds() < peers.GetRetentionMs() {
			return nil, reject("PutDocument: the class peers needs the path reports on, with a history of at least its "+
				"retention (%s): magrathea admin paths reports -history <duration> on",
				consent.Words(msDuration(peers.GetRetentionMs())))
		}
	}
	var n int
	if err := c.tx.QueryRowContext(ctx, `SELECT count(*) FROM documents WHERE network_id = ? AND type = ? AND retired_ms IS NULL
		AND id <> ?`, c.net.id, consent.TypeReporting, o.GetDocumentId()).Scan(&n); err != nil {
		return nil, err
	}
	if n > 0 {
		return nil, reject("PutDocument: the network has a reporting grant (change it, or retire it first)")
	}
	return limits, nil
}

// reportingRequirable refuses a required reporting grant (plan 65 §6) without the gates check/grant-required and
// check/reporting, or without the device feature device/reporting in the phase enabled (an agent of an older
// release can not accept it). The callers check that only owners change it.
func (c *changeSet) reportingRequirable(ctx context.Context, what string) error {
	for _, f := range []string{featureGrantRequired, featureReporting} {
		if open, err := gateOpen(ctx, c.apply, f); err != nil {
			return err
		} else if !open {
			return reject("%s: a required reporting grant needs release 0.53 on all server nodes", what)
		}
	}
	st, err := loadDeviceFeature(ctx, c.tx, c.net.id, DeviceFeatureReporting)
	if err != nil {
		return err
	}
	if st.phase != "enabled" {
		return reject("%s: a required reporting grant needs the device feature %s in the phase enabled (now %s): "+
			"magrathea admin feature enable %s", what, DeviceFeatureReporting, st.phase, DeviceFeatureReporting)
	}
	return nil
}

// pathReportsGuard refuses path reports off, or a history shorter than the retention of the class peers, while the
// reporting grant has the class peers (question 567): publish a version without peers, or a shorter retention, first.
func (c *changeSet) pathReportsGuard(ctx context.Context, on bool, historyMs int64) error {
	var id string
	var raw []byte
	err := c.tx.QueryRowContext(ctx, `SELECT d.id, v.limits FROM documents d JOIN document_versions v ON v.document_id = d.id
		AND v.version = d.version WHERE d.network_id = ? AND d.type = ? AND d.retired_ms IS NULL`, c.net.id,
		consent.TypeReporting).Scan(&id, &raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	g, err := unmarshalReporting(raw)
	if err != nil {
		return err
	}
	peers := consent.ReportingClassOf(g, consent.ClassPeers)
	if peers == nil || (on && historyMs >= peers.GetRetentionMs()) {
		return nil
	}
	return reject("SetPathReports: the reporting grant %s has the class peers with a retention of %s: publish a "+
		"version without peers (or with a shorter retention) first", id, consent.Words(msDuration(peers.GetRetentionMs())))
}

// unmarshalReporting reads the stored limits of a reporting grant (nil: none).
func unmarshalReporting(b []byte) (*signv1.ReportingGrant, error) {
	if b == nil {
		return nil, nil
	}
	g := &signv1.ReportingGrant{}
	return g, proto.Unmarshal(b, g)
}

// versionLimits reads the stored limits of a version of a document of the type typ: a debug grant or a reporting
// grant (both nil: none).
func versionLimits(typ string, b []byte) (*signv1.DebugGrant, *signv1.ReportingGrant, error) {
	if typ == consent.TypeReporting {
		g, err := unmarshalReporting(b)
		return nil, g, err
	}
	g, err := unmarshalLimits(b)
	return g, nil, err
}

// reportingWider reports whether the PutDocument of a reporting grant makes a version that is wider in one setting
// than the current version (plan 65 §3.3: critical; false without a transaction, for a new document, or for limits
// that the operation refuses).
func (c *changeSet) reportingWider(o *raftv1.PutDocument) bool {
	if o.GetType() != consent.TypeReporting || c.apply == nil || c.tx == nil {
		return false
	}
	var raw []byte
	if err := c.tx.QueryRowContext(context.Background(), `SELECT v.limits FROM documents d JOIN document_versions v
		ON v.document_id = d.id AND v.version = d.version WHERE d.id = ?`, o.GetDocumentId()).Scan(&raw); err != nil {
		return false
	}
	old, err := unmarshalReporting(raw)
	if err != nil || old == nil {
		return false
	}
	in := proto.CloneOf(o.GetReporting())
	if in == nil {
		in = &signv1.ReportingGrant{}
	}
	in.Target = o.GetTarget()
	if v := o.GetAcceptValidMs(); v != 0 && in.GetEndMs() == 0 {
		in.EndMs = c.now + v
	}
	n, err := consent.NormalizeReporting(in)
	return err == nil && !consent.ReportingNarrower(old, n)
}

// ReportingAcceptance is the version of the reporting grant that a device accepted (plan 65 §3.4, §3.6): until the
// device accepts a new version, the old one applies (§6 item 6); its settings apply to the values of its reports
// (R-04).
type ReportingAcceptance struct {
	NetworkID, DocumentID, UserID string
	Version                       uint32
	AcceptedMs                    int64 // the time of the acceptance by the device
	Hash                          []byte
	Limits                        *signv1.ReportingGrant // of the accepted version
	Current                       *signv1.ReportingGrant // of the current version of the document
}

// DeviceReporting returns the accepted version of the reporting grant of an active device of a user that is not
// restricted (nil: none, the grant ended, or the device or its user can not report). now is the clock of the node;
// the caller checks ReportingOn.
func DeviceReporting(ctx context.Context, q querier, deviceID string, now int64) (*ReportingAcceptance, error) {
	return deviceReporting(ctx, q, deviceID, now, `SELECT network_id, owner_user_id FROM devices WHERE id = ?
		AND state = 'active' AND restricted_until_ms IS NULL
		AND NOT EXISTS (SELECT 1 FROM restricted_devices r WHERE r.device_id = devices.id)`) // plan 79 §4.4
}

// ReportingKept returns the accepted version of the reporting grant of a device that is not removed (nil: its
// identified values go, plan 65 §4.1: the removal of the device or of its user, the withdrawal, the retirement, the
// end of the grant). A restricted or suspended device keeps its values.
func ReportingKept(ctx context.Context, q querier, deviceID string, now int64) (*ReportingAcceptance, error) {
	return deviceReporting(ctx, q, deviceID, now, `SELECT d.network_id, d.owner_user_id FROM devices d
		LEFT JOIN users u ON u.id = d.owner_user_id WHERE d.id = ? AND d.state <> 'revoked'
		AND (d.owner_user_id IS NULL OR u.id IS NOT NULL)`)
}

func deviceReporting(ctx context.Context, q querier, deviceID string, now int64, query string) (*ReportingAcceptance, error) {
	out := &ReportingAcceptance{}
	var user sql.NullString
	err := q.QueryRowContext(ctx, query, deviceID).Scan(&out.NetworkID, &user)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !user.Valid {
		return serviceReporting(ctx, q, out, deviceID, now)
	}
	out.UserID = user.String
	g, err := liveGrantType(ctx, q, out.NetworkID, consent.TypeReporting, out.UserID, deviceID)
	if err != nil || g == nil {
		return nil, err
	}
	out.DocumentID, out.Current = g.id, g.reporting
	var action string
	var end int64
	err = q.QueryRowContext(ctx, `SELECT action, version, end_ms, time_ms FROM consent_records WHERE device_id = ?
		AND document_id = ? AND accepter = 'device' ORDER BY time_ms DESC, id DESC LIMIT 1`, deviceID, g.id).
		Scan(&action, &out.Version, &end, &out.AcceptedMs)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if action != "accept" || (end > 0 && end <= now) {
		return nil, nil
	}
	var raw []byte
	if err := q.QueryRowContext(ctx, `SELECT hash, limits FROM document_versions WHERE document_id = ? AND version = ?`,
		g.id, out.Version).Scan(&out.Hash, &raw); err != nil {
		return nil, err
	}
	if out.Limits, err = unmarshalReporting(raw); err != nil || out.Limits == nil {
		return nil, fmt.Errorf("the limits of version %d of reporting grant %s: %v", out.Version, g.id, err)
	}
	if e := out.Limits.GetEndMs(); e > 0 && e <= now { // the end of the accepted version
		return nil, nil
	}
	return out, nil
}

// ReportingOn reports whether the nodes take reports: the gate check/reporting and the node command of the windows.
func ReportingOn(ctx context.Context, db *sql.DB) (bool, error) {
	for _, f := range []string{featureReporting, featureReportWindow, FeatureReportRead} {
		if on, err := FeatureOn(ctx, db, f); err != nil || !on {
			return false, err
		}
	}
	return true, nil
}

// featureReportWindow and FeatureReportRead are the gates of the node commands REPORT_WINDOW and REPORT_READ (plan
// 23).
const (
	featureReportWindow = "cmd/67/1"
	FeatureReportRead   = "cmd/68/1"
)

// HasReportingGrant reports whether the network has a reporting grant (not retired).
func HasReportingGrant(ctx context.Context, q querier, networkID string) (bool, error) {
	var n int
	err := q.QueryRowContext(ctx, `SELECT count(*) FROM documents WHERE network_id = ? AND type = ? AND kind = 'grant'
		AND retired_ms IS NULL`, networkID, consent.TypeReporting).Scan(&n)
	return n > 0, err
}

// ReportingApplies reports whether the reporting grant applies to a device of the user that is not revoked (S-518).
func ReportingApplies(ctx context.Context, q querier, userID string) (bool, error) {
	rows, err := q.QueryContext(ctx, `SELECT id, network_id FROM devices WHERE owner_user_id = ? AND state <> 'revoked'
		ORDER BY id`, userID)
	if err != nil {
		return false, err
	}
	var devices [][2]string
	for rows.Next() {
		var d [2]string
		if err := rows.Scan(&d[0], &d[1]); err != nil {
			rows.Close()
			return false, err
		}
		devices = append(devices, d)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return false, err
	}
	for _, d := range devices {
		if g, err := liveGrantType(ctx, q, d[1], consent.TypeReporting, userID, d[0]); err != nil || g != nil {
			return g != nil, err
		}
	}
	return false, nil
}
