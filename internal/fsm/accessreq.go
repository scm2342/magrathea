package fsm

// The access requests without a credential (release 0.22, plan 32 §5.2): a device sends its keys and a claimed name;
// an approver compares the verification code through another channel and decides.

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/consent"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/proto"
)

// The limits of the access requests (plan 32 §5.2).
const (
	AccessRequestLifetime = 7 * 24 * time.Hour
	MaxOpenAccessRequests = 50
)

// RequestAccessOn reports whether the network accepts access requests.
func RequestAccessOn(ctx context.Context, q querier, networkID string) (bool, error) {
	var on bool
	err := q.QueryRowContext(ctx, `SELECT request_access FROM networks WHERE id = ?`, networkID).Scan(&on)
	return on, err
}

// setRequestAccess is operation 66 (high): off deletes the open requests.
func (c *changeSet) setRequestAccess(ctx context.Context, o *raftv1.SetRequestAccess) error {
	if err := c.require(rolesAdmin, "SetRequestAccess"); err != nil {
		return err
	}
	if err := c.exec(ctx, `UPDATE networks SET request_access = ? WHERE id = ?`, o.GetOn(), c.net.id); err != nil {
		return err
	}
	if o.GetOn() {
		return nil
	}
	return c.exec(ctx, `DELETE FROM access_requests WHERE network_id = ? AND device_id IS NULL`, c.net.id)
}

func applyRecordAccessRequest(ctx context.Context, a *apply) error {
	net, err := loadNetwork(ctx, a)
	if err != nil {
		return err
	}
	if err := verifyNodeSigner(ctx, a, net.id); err != nil {
		return err
	}
	r := &raftv1.RecordAccessRequest{}
	if err := proto.Unmarshal(a.env.GetPayload(), r); err != nil {
		return reject("malformed RecordAccessRequest")
	}
	now := r.GetTimeMs()
	if err := a.fresh(now); err != nil {
		return err
	}
	if on, err := RequestAccessOn(ctx, a.tx, net.id); err != nil {
		return err
	} else if !on {
		return reject("the network accepts no access requests")
	}
	if !ids.Valid(ids.Access, r.GetRequestId()) {
		return reject("access request ID %q invalid", r.GetRequestId())
	}
	body := &apiv1.EnrollBody{}
	if err := proto.Unmarshal(r.GetEnrollBody(), body); err != nil || len(body.GetTokenHash()) != 0 || body.GetIdp() != "" {
		return reject("RecordAccessRequest: the body has a token or an IdP")
	}
	if !validName(body.GetDeviceName()) {
		return reject("RecordAccessRequest: the device name is not a DNS label")
	}
	if err := checkLen("nebula_pubkey", body.GetNebulaPubkey(), 32); err != nil {
		return err
	}
	if err := checkDeviceKey(ctx, a, body.GetSigningPubkey()); err != nil {
		return err
	}
	for _, t := range []string{r.GetClaimedName(), r.GetClaimedEmail()} {
		if len(t) > 200 || strings.ContainsFunc(t, isControl) {
			return reject("RecordAccessRequest: a claimed text is too long or has control characters")
		}
	}
	if _, err := a.tx.ExecContext(ctx, `DELETE FROM access_requests WHERE expires_ms < ?`, now); err != nil {
		return err
	}
	var open int
	if err := a.tx.QueryRowContext(ctx, `SELECT count(*) FROM access_requests WHERE network_id = ? AND device_id IS NULL
		AND denied_ms IS NULL`, net.id).Scan(&open); err != nil {
		return err
	}
	if open >= MaxOpenAccessRequests {
		return reject("the network has %d open access requests", open)
	}
	var n int
	if err := a.tx.QueryRowContext(ctx, `SELECT count(*) FROM devices WHERE nebula_pubkey = ? OR signing_pubkey = ?`,
		body.GetNebulaPubkey(), body.GetSigningPubkey()).Scan(&n); err != nil {
		return err
	}
	if n != 0 {
		return reject("a key of the device is in use")
	}
	// Release 0.40 (plan 47 §5.4): the signed body, the proof of the accepted documents.
	var signed []byte
	// S-194: only with the gate (a node of 0.39.2 does not know the field: no check and no store there).
	gated, err := gateOpen(ctx, a, FeatureConsentTypes)
	if err != nil {
		return err
	}
	if e := r.GetEnroll(); e != nil && gated {
		if !bytes.Equal(e.GetBody(), r.GetEnrollBody()) {
			return reject("RecordAccessRequest: the signed body is not the body")
		}
		if err := sign.VerifyAll(sign.PurposeEnroll, e, sign.DeviceKey(body.GetSigningPubkey())); err != nil {
			return reject("RecordAccessRequest: the signature of the request: %v", err)
		}
		if len(body.GetAcceptedDocuments()) > maxDocuments {
			return reject("RecordAccessRequest: more than %d accepted documents", maxDocuments)
		}
		if signed, err = proto.Marshal(e); err != nil {
			return err
		}
	}
	_, err = a.tx.ExecContext(ctx, `INSERT INTO access_requests (id, network_id, name, nebula_pubkey, signing_pubkey,
		enroll_body, claimed_name, claimed_email, created_ms, expires_ms, enroll_signed) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		r.GetRequestId(), net.id, body.GetDeviceName(), body.GetNebulaPubkey(), body.GetSigningPubkey(), r.GetEnrollBody(),
		r.GetClaimedName(), r.GetClaimedEmail(), now, now+AccessRequestLifetime.Milliseconds(), signed)
	if err != nil && strings.Contains(err.Error(), "UNIQUE") {
		return reject("a key of the device has an access request already")
	}
	if err != nil {
		return err
	}
	// Release 0.33 (plan 41 §2.3, P-05): the names are claims of the requester (not verified).
	return webhookEvent(ctx, a, net.id, EventAccessRequested, now, "",
		WebhookObject{Type: "access_request", ID: r.GetRequestId(), Verified: true},
		WebhookObject{Type: "device", Name: body.GetDeviceName()},
		WebhookObject{Type: "person", Name: r.GetClaimedName()})
}

// decideAccessRequest is operation 67: a denial, or the device for a user, a new local user or a profile.
func (c *changeSet) decideAccessRequest(ctx context.Context, o *raftv1.DecideAccessRequest) error {
	if err := c.require(rolesApprover, "DecideAccessRequest"); err != nil {
		return err
	}
	var name string
	var nebula, signing, body, signed []byte
	var expires, created int64
	var denied sql.NullInt64
	var device sql.NullString
	err := c.tx.QueryRowContext(ctx, `SELECT name, nebula_pubkey, signing_pubkey, enroll_body, expires_ms, denied_ms, device_id,
		enroll_signed, created_ms FROM access_requests WHERE id = ? AND network_id = ?`, o.GetRequestId(), c.net.id).
		Scan(&name, &nebula, &signing, &body, &expires, &denied, &device, &signed, &created)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return reject("no access request %q", o.GetRequestId())
	case err != nil:
		return err
	case denied.Valid || device.Valid || expires <= c.now:
		return reject("access request %s is decided or expired", o.GetRequestId())
	}
	if !o.GetApprove() {
		return c.exec(ctx, `UPDATE access_requests SET denied_ms = ? WHERE id = ?`, c.now, o.GetRequestId())
	}
	owners := 0
	for _, x := range []bool{o.GetUserId() != "", o.GetNewUser() != nil, o.GetProfileId() != ""} {
		if x {
			owners++
		}
	}
	if owners != 1 {
		return reject("DecideAccessRequest: one owner: a user, a new user or a profile")
	}
	if !ids.Valid(ids.Device, o.GetDeviceId()) {
		return reject("device ID %q invalid", o.GetDeviceId())
	}
	user, profile := sql.NullString{String: o.GetUserId(), Valid: o.GetUserId() != ""},
		sql.NullString{String: o.GetProfileId(), Valid: o.GetProfileId() != ""}
	switch {
	case o.GetNewUser() != nil:
		if err := c.createUser(ctx, o.GetNewUser()); err != nil {
			return err
		}
		user = sql.NullString{String: o.GetNewUser().GetId(), Valid: true}
	case user.Valid:
		if err := c.mustExist(ctx, "user", o.GetUserId(), qActiveUser); err != nil {
			return err
		}
	default:
		if err := c.mustExist(ctx, "profile", o.GetProfileId(), qProfile); err != nil {
			return err
		}
	}
	state, restrictedUntil, err := modeState(ctx, c.apply, c.net.id, o.GetMode(), c.now)
	if err != nil {
		return err
	}
	// S-220 (SR-2026-12-09b): with a required attestation device-approval, the device of a request waits: an approver
	// compares the verification code with the person (device approve -code), as for each other pending device.
	if hash, err := requiredAttestation(ctx, c.apply, c.net.id, consent.TypeDeviceApproval); err != nil {
		return err
	} else if hash != nil {
		state, restrictedUntil = "pending", nil
	}
	_, ip4, ip6, err := NextDeviceAddrs(ctx, c.tx, c.net.id, c.now)
	if err != nil {
		return reject("no free address: %v", err)
	}
	p := &raftv1.EnrollDevice{DeviceId: o.GetDeviceId(), Name: name, NebulaPubkey: nebula, SigningPubkey: signing,
		Ip4: ip4.String(), Ip6: ip6.String(), TimeMs: c.now, EnrollBody: body}
	if err := enrollRows(ctx, c.apply, c.net, p, "", user, profile, sql.NullString{}, state, restrictedUntil); err != nil {
		return err
	}
	if err := c.exec(ctx, `UPDATE access_requests SET device_id = ? WHERE id = ?`, o.GetDeviceId(), o.GetRequestId()); err != nil {
		return err
	}
	if user.Valid { // release 0.40 (plan 47 §5.4): the documents that the requester accepted
		return c.recordJoinAcceptances(ctx, signed, user.String, o.GetDeviceId(), created)
	}
	return nil
}
