package server

import (
	"context"
	"errors"
	"testing"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/sign"
)

// TestS465RequestNotStarvedByRenewals (S-465): the automatic renewals of a host (its certificate, the keys and the
// certificates of its service identities) use their own budget. A request of the user on the host (publish, start,
// stop) is not refused because the renewals used the budget (before: one bucket for all; a group change made
// `magrathea services start` fail for minutes). The rate of the requests stays limited.
func TestS465RequestNotStarvedByRenewals(t *testing.T) {
	e, _, web, _ := serviceEnv(t)
	ctx := context.Background()
	now := e.srv.cfg.Now()
	for i := 0; i < e.srv.limits.cfg.RenewBurst+1; i++ {
		e.srv.limits.renew.Allow(web.id, now) // the renewals of the host
	}
	var at int64
	request := func() error {
		at = max(at+1, time.Now().UnixMilli())
		s, err := sign.SignMessage(sign.PurposeServiceRequest, &signv1.DeviceServiceRequest{Version: 1,
			NetworkId: e.net.NetworkID, DeviceId: web.id, TimeMs: at, Name: "shop", Ports: []uint32{443},
			Groups: []string{"share-git"}}, web.signer)
		if err != nil {
			t.Fatal(err)
		}
		_, err = web.client.RequestService(ctx, connect.NewRequest(&apiv1.RequestServiceRequest{Request: s}))
		return err
	}
	exhausted := func(err error) bool {
		var ce *connect.Error
		return errors.As(err, &ce) && ce.Code() == connect.CodeResourceExhausted
	}
	if err := request(); exhausted(err) {
		t.Fatalf("a request after the renewals of the host: %v", err)
	}
	limited := false
	for i := 0; i < 50 && !limited; i++ {
		limited = exhausted(request())
	}
	if !limited {
		t.Error("the requests of a host have no rate limit")
	}
}

// TestS475StopNotLimitedByRequests (S-475, SR-2026-12-22): a stop and a removal are the safe direction (S-434). A flood
// of publish requests that uses the bucket of the requests does not refuse them: they have their own bucket.
func TestS475StopNotLimitedByRequests(t *testing.T) {
	e, laptop, web, _ := serviceEnv(t)
	ctx := context.Background()
	var prf, share string
	if err := e.state.QueryRow(`SELECT owner_profile_id, (SELECT id FROM groups WHERE name = 'share-git') FROM devices
		WHERE id = ?`, web.id).Scan(&prf, &share); err != nil {
		t.Fatal(err)
	}
	if res := e.changeSet(laptop, op(&raftv1.PutServiceOffer{TargetKind: "profile", TargetId: prf,
		Groups: []string{share}, Max: 2, Approval: "none"})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	var at int64
	request := func(r *signv1.DeviceServiceRequest) (*apiv1.RequestServiceResponse, error) {
		t.Helper()
		at = max(at+1, time.Now().UnixMilli())
		r.Version, r.NetworkId, r.DeviceId, r.TimeMs = 1, e.net.NetworkID, web.id, at
		s, err := sign.SignMessage(sign.PurposeServiceRequest, r, web.signer)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := web.client.RequestService(ctx, connect.NewRequest(&apiv1.RequestServiceRequest{Request: s}))
		if err != nil {
			return nil, err
		}
		return resp.Msg, nil
	}
	if got, err := request(&signv1.DeviceServiceRequest{Name: "wiki", Ports: []uint32{443},
		Groups: []string{"share-git"}}); err != nil || got.GetState() != "active" {
		t.Fatalf("the publication: %v %v", got, err)
	}
	now := e.srv.cfg.Now()
	for i := 0; i < e.srv.limits.cfg.RenewBurst+1; i++ {
		e.srv.limits.requests.Allow(web.id, now) // a flood of publish requests
	}
	if got, err := request(&signv1.DeviceServiceRequest{Name: "wiki", Stop: true}); err != nil ||
		got.GetState() != "stopped" {
		t.Errorf("the stop after a flood of requests: %v %v", got, err)
	}
	if got, err := request(&signv1.DeviceServiceRequest{Name: "wiki", Remove: true}); err != nil ||
		got.GetState() != "removed" {
		t.Errorf("the removal after a flood of requests: %v %v", got, err)
	}
	if _, err := request(&signv1.DeviceServiceRequest{Name: "shop", Ports: []uint32{443},
		Groups: []string{"share-git"}}); connect.CodeOf(err) != connect.CodeResourceExhausted {
		t.Errorf("a publication after the flood: %v", err)
	}
}
