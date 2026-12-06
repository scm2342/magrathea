package agent

import (
	"context"
	"errors"
	"slices"
	"strconv"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	"github.com/scm2342/magrathea/internal/settings"
)

// exitChoice returns the exit node that the device uses (plans/24, question 104), from the offer of the admin and
// the selection of the user ("", "off" or a name), or nil and the reason.
func exitChoice(o *apiv1.ExitOffer, selection string) (*apiv1.ExitNodeAddress, string) {
	switch {
	case o == nil:
		return nil, "no exit node is offered to this device"
	case exitUnsupported != "" && o.GetMode() != "off":
		return nil, exitUnsupported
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

// checkSelection checks a selection of the user against the offer: off is not possible for required; a name must
// be offered.
func checkSelection(o *apiv1.ExitOffer, selection string) error {
	switch {
	case selection == "default":
	case selection == "off":
		if o.GetMode() == "required" {
			return errors.New("the exit mode is required: an admin set it, the device can not turn it off")
		}
	case slices.ContainsFunc(o.GetExitNodes(), func(e *apiv1.ExitNodeAddress) bool { return e.GetName() == selection }):
	default:
		return errors.New("exit node " + selection + " is not offered to this device (magrathea exit shows the offer)")
	}
	return nil
}

// SetExit stores the selection of the user ("default", "off" or a name) as the override of exit.selection
// (plans/24) and writes a new generation with it. "default" removes the override.
func (a *Agent) SetExit(selection string) (*localv1.LocalExit, error) {
	if exitUnsupported != "" && selection != "default" && selection != "off" {
		return nil, errors.New(exitUnsupported)
	}
	b := a.currentBundle()
	if err := checkSelection(b.GetExitOffer(), selection); err != nil {
		return nil, err
	}
	value := ""
	if selection != "default" {
		value = strconv.Quote(selection)
	}
	if err := a.SetOverride("exit.selection", value, false); err != nil {
		return nil, err
	}
	a.log.Info("exit node selection", "selection", selection)
	return exitStatus(b, a.exitSelection(b)), nil
}

// exitSelection returns the effective exit.selection of the device: "" (the default of the mode), "off" or a name.
func (a *Agent) exitSelection(b *apiv1.ConfigBundle) string {
	sel := settings.String(a.settingValues(b)["exit.selection"].Value)
	if sel == "default" {
		return ""
	}
	return sel
}

func (l *localService) SetExit(ctx context.Context, req *connect.Request[localv1.SetExitRequest]) (*connect.Response[localv1.SetExitResponse], error) {
	p, err := peer(ctx)
	if err != nil {
		return nil, err
	}
	if err := l.a.settingsCaller(ctx); err != nil {
		return nil, err
	}
	e, err := l.a.SetExit(req.Msg.GetSelection())
	if err != nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, err)
	}
	l.a.log.Info("exit node selected through the agent socket", "caller", p, "selection", req.Msg.GetSelection())
	return connect.NewResponse(&localv1.SetExitResponse{Exit: e}), nil
}
