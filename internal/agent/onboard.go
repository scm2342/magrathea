package agent

// The adapter of the guided onboarding (plan 40, ADR-0065): the Env of internal/onboard on the join of the agent.

import (
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/scm2342/magrathea/internal/oidcflow"
	"github.com/scm2342/magrathea/internal/onboard"
)

// OnboardEnv returns the I/O of the guided onboarding for this agent. readFile nil: the onboarding reads no files
// (the agent service of a frontend: the file is a file of the user, not of the agent).
func (a *Agent) OnboardEnv(platform string, readFile func(string) ([]byte, error), client *http.Client) onboard.Env {
	return onboard.Env{
		ReadFile: readFile,
		Discover: func(ctx context.Context, arg string) ([]onboard.Network, error) {
			en, err := Discover(ctx, client, arg)
			var many *ErrManyNetworks
			switch {
			case errors.As(err, &many):
				var out []onboard.Network
				for _, n := range many.Networks {
					out = append(out, networkOf(n))
				}
				return out, nil
			case err != nil:
				return nil, err
			}
			return []onboard.Network{networkOf(*en)}, nil
		},
		Enroll: func(ctx context.Context, e onboard.Enrollment, cb onboard.Callbacks) (onboard.Result, error) {
			var oj *OidcJoin
			switch e.Method {
			case onboard.MethodOidc:
				oj = &OidcJoin{Idp: e.Idp, Flow: oidcflow.Options{Device: e.Device, Web: e.Web,
					Open: func(u string) error { cb.Open(u); return nil },
					Show: cb.DeviceCode}}
			case onboard.MethodRequest:
				oj = &OidcJoin{Request: &AccessJoin{ClaimedName: e.ClaimName, ClaimedEmail: e.ClaimEmail,
					Show: cb.RequestCode}}
			}
			resp, err := a.JoinWith(ctx, e.Text, e.Name, platform, func(c Confirmation) bool {
				return cb.Confirm(onboard.Confirm{NetworkName: c.NetworkName, Fingerprint: c.Fingerprint, RootKey: c.RootKey,
					Endpoints: c.Endpoints, Idp: c.Idp, Request: c.Request})
			}, oj)
			if err != nil {
				return onboard.Result{}, err
			}
			return onboard.Result{DeviceID: resp.GetDeviceId(), Name: e.Name, State: stateName(resp.GetState()),
				VerificationCode: resp.GetVerificationCode()}, nil
		},
		Pending: func() (string, time.Time, bool) {
			p, ok := a.Pending()
			return p.Code, time.UnixMilli(p.ExpiresMs), ok
		},
		Resume: func(ctx context.Context) (onboard.Result, error) {
			p, _ := a.Pending()
			resp, err := a.ResumeAccess(ctx, 0)
			if err != nil {
				return onboard.Result{}, err
			}
			return onboard.Result{DeviceID: resp.GetDeviceId(), Name: p.Name, State: stateName(resp.GetState()),
				VerificationCode: resp.GetVerificationCode()}, nil
		},
	}
}

func networkOf(e DiscoveryEntry) onboard.Network {
	return onboard.Network{Network: e.Network, Display: e.Display, Descriptor: e.Descriptor, Edge: e.Edge,
		Methods: e.Methods}
}

// ReadJoinFile reads a join file of at most 64 KiB (the files of the guided onboarding in a terminal).
func ReadJoinFile(name string) ([]byte, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Size() > 64<<10 {
		return nil, errors.New("not a join file")
	}
	b, err := io.ReadAll(io.LimitReader(f, 64<<10))
	if err != nil {
		return nil, err
	}
	return []byte(strings.TrimSpace(string(b))), nil
}
