package gui

// The client settings of this device (plan 55 §6, as magrathea settings): the values with the override rule of the
// admin and their source, the own values of the user, and the advanced mode after a warning. The agent checks each
// value and each rule; the page is only the form.

import (
	"context"
	"net/http"
	"strings"

	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	"github.com/scm2342/magrathea/internal/settings"
)

// advancedWarning is the warning before the advanced mode (the text of magrathea settings advanced on).
const advancedWarning = "In the advanced mode, you can change settings that the admin marked as advanced (DNS, routes, " +
	"MTU, the kill switch). A wrong value can stop the network of this device. The admin sees that this device has " +
	"custom settings. \"Reset all my values\" removes your values."

type localSettingsPage struct {
	Advanced bool
	Warning  string
	Rows     []localSettingRow
}

type localSettingRow struct {
	Key, Value, Rule, Source, Doc, Own string
	Choices                            []string
	Editable                           bool // the rule permits an own value now
	NotUsed                            bool // the own value is not in use (the rule)
}

func (s *Server) localSettingsRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /device/settings", s.localSettingsGet)
	mux.HandleFunc("POST /device/settings", s.localSettingsPost)
}

func (s *Server) localSettingsGet(w http.ResponseWriter, r *http.Request) {
	d := s.base(r, "device", "Settings of this device")
	var st *localv1.GetSettingsResponse
	if err := s.local(r, func(ctx context.Context) (err error) { st, err = s.b.LocalSettings(ctx); return err }); err != nil {
		d.Error = joinErr(d.Error, "settings: "+errText(err))
	}
	p := &localSettingsPage{Advanced: st.GetAdvanced(), Warning: advancedWarning}
	for _, l := range st.GetSettings() {
		row := localSettingRow{Key: l.GetKey(), Value: settingText(l.GetValue()), Rule: l.GetRule(), Source: l.GetSource(),
			Doc: l.GetDoc(), Choices: l.GetChoices(), Own: settingText(l.GetOverride()),
			Editable: l.GetRule() == settings.Simple || (l.GetRule() == settings.Advanced && st.GetAdvanced())}
		row.NotUsed = l.GetOverride() != "" && !l.GetApplies()
		p.Rows = append(p.Rows, row)
	}
	d.Page = p
	s.pages.renderStatus(w, r, "localsettings", d, http.StatusOK)
}

func (s *Server) localSettingsPost(w http.ResponseWriter, r *http.Request) {
	const back = "/device/settings"
	key := strings.TrimSpace(r.PostFormValue("key"))
	var call func(ctx context.Context) error
	notice := ""
	switch r.PostFormValue("action") {
	case "set":
		def := settings.Lookup(key)
		if def == nil {
			fail(w, r, back, "No setting "+key+"; nothing changed.")
			return
		}
		value := def.Parse(strings.TrimSpace(r.PostFormValue("value")))
		call = func(ctx context.Context) error { _, err := s.b.SetLocalOverride(ctx, key, value, false); return err }
		notice = key + ": your value is set."
	case "reset":
		call = func(ctx context.Context) error { _, err := s.b.SetLocalOverride(ctx, key, "", false); return err }
		notice = key + ": your value is removed."
	case "reset-all":
		call = func(ctx context.Context) error { _, err := s.b.SetLocalOverride(ctx, "", "", true); return err }
		notice = "All your values are removed."
	case "advanced":
		on := r.PostFormValue("on") == "on"
		if on && r.PostFormValue("confirm") != "on" {
			fail(w, r, back, "The advanced mode: confirm the warning first; nothing changed.")
			return
		}
		call = func(ctx context.Context) error { _, err := s.b.SetLocalAdvanced(ctx, on); return err }
		notice = "Advanced mode " + onOff(on) + "."
	default:
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	if err := s.local(r, call); err != nil {
		fail(w, r, back, "Settings: "+errText(err))
		return
	}
	redirect(w, r, back, notice)
}
