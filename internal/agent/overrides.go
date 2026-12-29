package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	"github.com/scm2342/magrathea/internal/generation"
	"github.com/scm2342/magrathea/internal/settings"
)

// Overrides are the settings of the user on this device (plans/24, ADR-0017): overrides.json, separate from the
// managed configuration. A new configuration does not change them; a rule locked removes an override.
type Overrides struct {
	Advanced bool              `json:"advanced"`
	Values   map[string]string `json:"values,omitempty"` // JSON values by key
}

func (a *Agent) loadOverrides() Overrides {
	o := Overrides{Values: map[string]string{}}
	if b, err := os.ReadFile(a.path("overrides.json")); err == nil {
		if err := json.Unmarshal(b, &o); err != nil {
			a.log.Warn("overrides.json", "error", err)
		}
	}
	if o.Values == nil {
		o.Values = map[string]string{}
	}
	// The exit node selection of release 0.7 (agent.json).
	a.mu.RLock()
	sel := a.state.Exit
	a.mu.RUnlock()
	if _, ok := o.Values["exit.selection"]; !ok && sel != "" {
		o.Values["exit.selection"] = fmt.Sprintf("%q", sel)
	}
	return o
}

func (a *Agent) saveOverrides(o Overrides) error {
	b, err := json.MarshalIndent(o, "", "  ")
	if err != nil {
		return err
	}
	a.mu.Lock()
	a.state.Exit = "" // now in overrides.json
	a.mu.Unlock()
	if err := a.saveState(); err != nil {
		return err
	}
	return generation.WriteFileAtomic(a.path("overrides.json"), append(b, '\n'), 0o640)
}

// effective returns the settings of this device: the catalogue, the settings of the bundle, and the overrides that
// their rules permit.
func effectiveOf(b *apiv1.ConfigBundle, o Overrides) map[string]settings.Effective {
	eff, _ := settings.Resolve(nil)
	for _, s := range b.GetSettings() {
		if d := settings.Lookup(s.GetKey()); d != nil {
			if v, err := d.Check(s.GetValue()); err == nil && d.CheckRule(s.GetRule()) == nil && s.GetRule() != "" {
				eff[d.Key] = settings.Effective{Key: d.Key, Value: v, Rule: s.GetRule(), Source: s.GetSource()}
			}
		}
	}
	for k, v := range o.Values {
		d := settings.Lookup(k)
		if d == nil || d.AdminOnly {
			continue
		}
		if e := eff[k]; e.Applies(o.Advanced) {
			e.Value, e.Source = v, "user"
			eff[k] = e
		}
	}
	return eff
}

// pruneLocked removes the overrides whose rule is now locked (plans/10).
func (a *Agent) pruneLocked(b *apiv1.ConfigBundle) {
	o := a.loadOverrides()
	eff := a.effective(b, Overrides{})
	var gone []string
	for k := range o.Values {
		if e, ok := eff[k]; ok && e.Rule == settings.Locked {
			delete(o.Values, k)
			gone = append(gone, k)
		}
	}
	if len(gone) > 0 {
		slices.Sort(gone)
		if err := a.saveOverrides(o); err != nil {
			a.log.Warn("overrides.json", "error", err)
			return
		}
		a.log.Info("overrides removed: the admin locked these settings", "keys", gone)
	}
}

// localSettings describes the settings for the local API.
// Settings returns the client settings of this device (plans/24): the effective values, the overrides of the
// user and the advanced mode (the app of Android, plan 28).
func (a *Agent) Settings() *localv1.GetSettingsResponse { return a.localSettings() }

func (a *Agent) localSettings() *localv1.GetSettingsResponse {
	b := a.currentBundle()
	o := a.loadOverrides()
	eff := a.effective(b, o)
	out := &localv1.GetSettingsResponse{Advanced: o.Advanced}
	for _, d := range settings.Catalogue {
		e := eff[d.Key]
		ls := &localv1.LocalSetting{Key: d.Key, Value: e.Value, Rule: e.Rule, Source: e.Source, Doc: d.Doc,
			Override: o.Values[d.Key], Choices: d.Choices}
		ls.Applies = ls.Override != "" && e.Source == "user"
		out.Settings = append(out.Settings, ls)
	}
	return out
}

// customSettings reports whether the advanced mode is on or an override is in use.
func (a *Agent) customSettings(b *apiv1.ConfigBundle) bool {
	o := a.loadOverrides()
	if o.Advanced {
		return true
	}
	for _, e := range a.effective(b, o) {
		if e.Source == "user" {
			return true
		}
	}
	return false
}

// SetOverride sets (value JSON) or removes (empty value) an override, and writes a new generation.
func (a *Agent) SetOverride(key, value string, resetAll bool) error {
	b := a.currentBundle()
	o := a.loadOverrides()
	switch {
	case resetAll:
		o.Values = map[string]string{}
	case value == "":
		delete(o.Values, key)
	default:
		d := settings.Lookup(key)
		if d == nil {
			return fmt.Errorf("unknown setting %s", key)
		}
		if d.AdminOnly {
			return fmt.Errorf("setting %s: only the admin sets it", key)
		}
		v, err := d.Check(value)
		if err != nil {
			return err
		}
		e := a.effective(b, Overrides{})[key]
		switch {
		case e.Rule == settings.Locked:
			return fmt.Errorf("setting %s is locked by the admin (%s)", key, e.Source)
		case e.Rule == settings.Advanced && !o.Advanced:
			return fmt.Errorf("setting %s needs the advanced mode (magrathea settings advanced on)", key)
		}
		if key == "exit.selection" {
			if err := checkSelection(b.GetExitOffer(), settings.String(v)); err != nil {
				return err
			}
		}
		o.Values[key] = v
	}
	if err := a.saveOverrides(o); err != nil {
		return err
	}
	a.log.Info("settings override", "key", key, "value", value, "reset_all", resetAll)
	return a.rewrite(b)
}

// SetAdvanced turns the advanced mode on (only confirmed: the user saw the warning) or off.
func (a *Agent) SetAdvanced(on, confirmed bool) error {
	if on && !confirmed {
		return errors.New("the advanced mode needs the confirmation of the warning")
	}
	o := a.loadOverrides()
	o.Advanced = on
	if err := a.saveOverrides(o); err != nil {
		return err
	}
	a.log.Info("advanced mode", "on", on)
	return a.rewrite(a.currentBundle())
}

// rewrite writes a new generation with the current bundle (the settings changed).
func (a *Agent) rewrite(b *apiv1.ConfigBundle) error {
	a.lastReport.Store(0) // the next step of the loop sends the new posture
	a.enforceCapture(b)   // plan 75 §7: debug.capture deny stops a running capture
	if b == nil {
		return nil
	}
	_, err := a.writeGeneration(b, a.currentCerts())
	return err
}

func (l *localService) GetSettings(ctx context.Context, _ *connect.Request[localv1.GetSettingsRequest]) (*connect.Response[localv1.GetSettingsResponse], error) {
	if _, err := peer(ctx); err != nil {
		return nil, err
	}
	return connect.NewResponse(l.a.localSettings()), nil
}

func (l *localService) SetOverride(ctx context.Context, req *connect.Request[localv1.SetOverrideRequest]) (*connect.Response[localv1.SetOverrideResponse], error) {
	p, err := peer(ctx)
	if err != nil {
		return nil, err
	}
	if err := l.a.settingsCaller(ctx); err != nil {
		return nil, err
	}
	if err := l.a.SetOverride(req.Msg.GetKey(), req.Msg.GetValue(), req.Msg.GetResetAll()); err != nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, err)
	}
	l.a.log.Info("override through the agent socket", "caller", p, "key", req.Msg.GetKey())
	return connect.NewResponse(&localv1.SetOverrideResponse{Settings: l.a.localSettings()}), nil
}

func (l *localService) SetAdvanced(ctx context.Context, req *connect.Request[localv1.SetAdvancedRequest]) (*connect.Response[localv1.SetAdvancedResponse], error) {
	p, err := peer(ctx)
	if err != nil {
		return nil, err
	}
	if err := l.a.settingsCaller(ctx); err != nil {
		return nil, err
	}
	if err := l.a.SetAdvanced(req.Msg.GetOn(), req.Msg.GetConfirmed()); err != nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, err)
	}
	l.a.log.Info("advanced mode through the agent socket", "caller", p, "on", req.Msg.GetOn())
	return connect.NewResponse(&localv1.SetAdvancedResponse{Settings: l.a.localSettings()}), nil
}

// settingValues returns the effective settings of the bundle with the overrides (for the generation).
func (a *Agent) settingValues(b *apiv1.ConfigBundle) map[string]settings.Effective {
	return a.effective(b, a.loadOverrides())
}
