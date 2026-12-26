package server

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"google.golang.org/protobuf/proto"
)

// TestOidcLoginStepUpAuthTime (S-545, SR-2026-12-26): a login through an IdP gives the session a step-up only when the
// IdP asked for the credentials in this flow (auth_time at or after the begin). A login with an old auth_time (a live
// IdP session) gives a session without a step-up: a call that needs a step-up is refused.
func TestOidcLoginStepUpAuthTime(t *testing.T) {
	e := newOidcEnv(t)
	admin := apiv1connect.NewAdminServiceClient(e.hc, e.url)
	stepUp := func(name string, at time.Time) (*signv1.Session, error) {
		t.Helper()
		e.ip.AuthTime = at
		r, err := e.oidcLogin(t)
		if err != nil || r.GetSession() == nil {
			t.Fatalf("%s: the login: %v", name, err)
		}
		s := &signv1.Session{}
		if err := proto.Unmarshal(r.GetSession().GetBody(), s); err != nil {
			t.Fatal(err)
		}
		// RunBackup checks the step-up before the role.
		req := connect.NewRequest(&apiv1.RunBackupRequest{})
		e.withSession(req.Header(), r.GetSession())
		_, err = admin.RunBackup(context.Background(), req)
		return s, err
	}
	for _, c := range []struct {
		name string
		at   time.Time
	}{{"an old auth_time", time.Now().Add(-time.Hour)}, {"no auth_time", time.Unix(0, 0)}} {
		s, err := stepUp(c.name, c.at)
		if s.GetStepUpUntilMs() != 0 || len(s.GetStepUpAuth()) != 0 {
			t.Errorf("%s: the session has a step-up: %d %v", c.name, s.GetStepUpUntilMs(), s.GetStepUpAuth())
		}
		if !strings.Contains(fmt.Sprint(err), "step-up necessary") {
			t.Errorf("%s: a call that needs a step-up: %v", c.name, err)
		}
	}
	s, err := stepUp("a fresh auth_time", time.Time{})
	if s.GetStepUpUntilMs() <= time.Now().UnixMilli() {
		t.Errorf("a fresh login: no step-up: %d", s.GetStepUpUntilMs())
	}
	if err == nil || strings.Contains(fmt.Sprint(err), "step-up necessary") {
		t.Errorf("a fresh login: %v (want the refusal of the role)", err)
	}
}
