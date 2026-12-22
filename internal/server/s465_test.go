package server

import (
	"context"
	"errors"
	"testing"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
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
