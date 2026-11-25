package agent

import (
	"context"
	"errors"
	"slices"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
)

// exitChoice returns the exit node that the device uses (plans/24, question 104), from the offer of the admin and
// the selection of the user ("", "off" or a name), or nil and the reason.
func exitChoice(o *apiv1.ExitOffer, selection string) (*apiv1.ExitNodeAddress, string) {
	switch {
	case o == nil:
		return nil, "no exit node is offered to this device"
	case o.GetMode() == "off" || len(o.GetExitNodes()) == 0:
		if o.GetReason() != "" {
			return nil, o.GetReason()
		}
		return nil, "the exit mode is off"
	}
	if selection != "" && selection != "off" {
		if i := slices.IndexFunc(o.GetExitNodes(), func(e *apiv1.ExitNodeAddress) bool { return e.GetName() == selection }); i >= 0 {
			return o.GetExitNodes()[i], ""
		}
	}
	switch {
	case selection == "off" && o.GetMode() != "required":
		return nil, "turned off on this device (magrathea exit use <name> turns it on)"
	case o.GetMode() == "optional":
		return nil, "optional: select an exit node with magrathea exit use <name>"
	}
	return o.GetExitNodes()[0], "" // default-on, required: the first offered exit node
}

// exitStatus describes the exit node of the bundle and the selection.
func exitStatus(b *apiv1.ConfigBundle, selection string) *localv1.LocalExit {
	o := b.GetExitOffer()
	out := &localv1.LocalExit{Mode: "off", Selection: selection}
	if o != nil {
		out.Mode, out.KillSwitch, out.BlockLocalNetwork = o.GetMode(), o.GetKillSwitch(), o.GetBlockLocalNetwork()
		for _, e := range o.GetExitNodes() {
			out.ExitNodes = append(out.ExitNodes, e.GetName())
		}
	}
	if e, reason := exitChoice(o, selection); e != nil {
		out.Active = e.GetName()
	} else {
		out.Reason = reason
	}
	return out
}

// SetExit stores the selection of the user ("default", "off" or a name) and writes a new generation with it.
func (a *Agent) SetExit(selection string) (*localv1.LocalExit, error) {
	b := a.currentBundle()
	o := b.GetExitOffer()
	switch {
	case selection == "default":
		selection = ""
	case selection == "off":
		if o.GetMode() == "required" {
			return nil, errors.New("the exit mode is required: an admin set it, the device can not turn it off")
		}
	case slices.ContainsFunc(o.GetExitNodes(), func(e *apiv1.ExitNodeAddress) bool { return e.GetName() == selection }):
	default:
		return nil, errors.New("exit node " + selection + " is not offered to this device (magrathea exit shows the offer)")
	}
	a.mu.Lock()
	a.state.Exit = selection
	a.mu.Unlock()
	if err := a.saveState(); err != nil {
		return nil, err
	}
	if b != nil {
		if _, err := a.writeGeneration(b, a.currentCerts()); err != nil {
			return nil, err
		}
	}
	a.log.Info("exit node selection", "selection", selection)
	return exitStatus(b, selection), nil
}

func (a *Agent) exitSelection() string {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.state.Exit
}

func (l *localService) SetExit(ctx context.Context, req *connect.Request[localv1.SetExitRequest]) (*connect.Response[localv1.SetExitResponse], error) {
	p, err := peer(ctx)
	if err != nil {
		return nil, err
	}
	e, err := l.a.SetExit(req.Msg.GetSelection())
	if err != nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, err)
	}
	l.a.log.Info("exit node selected through the agent socket", "caller", p, "selection", req.Msg.GetSelection())
	return connect.NewResponse(&localv1.SetExitResponse{Exit: e}), nil
}
