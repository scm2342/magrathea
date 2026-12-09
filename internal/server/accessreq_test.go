package server

import (
	"context"
	"testing"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/sign"
)

// TestAccessRequest (release 0.22, plan 32 §5.2): off refuses; on, the node records the request; the poll needs the
// key of the request; after the approval the poll gives the enrollment with the certificates.
func TestAccessRequest(t *testing.T) {
	e := newEnv(t, 300*time.Millisecond)
	owner := e.enroll(e.net.OwnerToken, "laptop")
	ctx := context.Background()
	c := e.enrollClient()
	if err := e.srv.ReportVersion(ctx, nil); err != nil {
		t.Fatal(err)
	}
	request := func() (*apiv1.RequestAccessRequest, sign.Signer) {
		req, signer, _ := e.enrollRequest("", "phone", func(b *apiv1.EnrollBody) { b.TokenHash = nil })
		return &apiv1.RequestAccessRequest{Body: req.GetBody(), ClaimedName: "Dana", ClaimedEmail: "dana@example.com"}, signer
	}
	req, signer := request()
	if _, err := c.RequestAccess(ctx, connect.NewRequest(req)); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("access requests off: %v", err)
	}
	if res := e.changeSet(owner, op(&raftv1.SetRequestAccess{On: true})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	// Release 0.40 (plan 47 §5.4): the required documents for a new user, public while access requests are on.
	if docs, err := c.ListJoinDocuments(ctx, connect.NewRequest(&apiv1.ListJoinDocumentsRequest{})); err != nil ||
		len(docs.Msg.GetDocuments()) != 0 {
		t.Fatalf("the join documents: %v %v", docs, err)
	}
	resp, err := c.RequestAccess(ctx, connect.NewRequest(req))
	if err != nil {
		t.Fatal(err)
	}
	id := resp.Msg.GetRequestId()
	var signed []byte
	if err := e.srv.cfg.State.QueryRowContext(ctx, `SELECT enroll_signed FROM access_requests WHERE id = ?`, id).Scan(&signed); err != nil ||
		len(signed) == 0 {
		t.Errorf("the signed body of the request: %d bytes %v", len(signed), err)
	}
	if resp.Msg.GetVerificationCode() == "" || resp.Msg.GetExpiresMs() <= time.Now().UnixMilli() {
		t.Errorf("the answer: %v", resp.Msg)
	}
	poll := func(s sign.Signer) (*apiv1.GetAccessRequestResponse, error) {
		p, err := sign.SignMessage(sign.PurposeAccessPoll, &apiv1.AccessPoll{RequestId: id, TimeMs: time.Now().UnixMilli()}, s)
		if err != nil {
			t.Fatal(err)
		}
		r, err := c.GetAccessRequest(ctx, connect.NewRequest(&apiv1.GetAccessRequestRequest{Poll: p}))
		if err != nil {
			return nil, err
		}
		return r.Msg, nil
	}
	if r, err := poll(signer); err != nil || r.GetState() != "open" {
		t.Fatalf("poll: %v %v", r, err)
	}
	if _, other := request(); true {
		if _, err := poll(other); connect.CodeOf(err) != connect.CodeUnauthenticated {
			t.Errorf("a poll with another key: %v", err)
		}
	}
	if _, err := c.RequestAccess(ctx, connect.NewRequest(req)); err == nil {
		t.Error("the same keys twice")
	}
	dev, _ := ids.New(ids.Device, time.Now())
	user, _ := ids.New(ids.User, time.Now())
	if res := e.changeSet(owner, op(&raftv1.DecideAccessRequest{RequestId: id, Approve: true, DeviceId: dev, Mode: "auto",
		NewUser: &raftv1.CreateUser{Id: user, Login: "dana", DisplayName: "Dana"}})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	r, err := poll(signer)
	if err != nil || r.GetState() != "approved" || r.GetEnrollment().GetDeviceId() != dev ||
		r.GetEnrollment().GetState() != apiv1.DeviceState_DEVICE_STATE_ACTIVE ||
		len(r.GetEnrollment().GetCerts().GetOperationalCert()) == 0 || r.GetEnrollment().GetConfig() == nil {
		t.Fatalf("after the approval: %v %v", r, err)
	}
}
