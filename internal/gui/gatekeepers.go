package gui

// The page Gatekeepers (release 0.60, plan 79 §4.10): the gatekeepers with their state, the brake and the held causes,
// and the exemptions of the devices (as magrathea admin gatekeeper and admin device exempt|unexempt). Each form builds
// the operation of the CLI (internal/admin) and shows the review. The create and the key rotation show the token one
// time in the result (a download).

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/admin"
)

func (s *Server) gatekeeperRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /gatekeepers", s.listPage("gatekeepers", "Gatekeepers"))
	mux.HandleFunc("POST /gatekeepers", s.gatekeeperCreate)
	mux.HandleFunc("POST /gatekeepers/exempt", s.gatekeeperExempt)
	mux.HandleFunc("POST /gatekeepers/unexempt", s.gatekeeperExempt)
	mux.HandleFunc("POST /gatekeepers/{id}/{action}", s.gatekeeperAction)
}

// gatekeeperRows makes the rows of the page Gatekeepers: each gatekeeper, its held causes, then the exemptions.
func gatekeeperRows(l *lists, v *listView) {
	// No column Kind (the gallery: the details were a narrow box at 1024 px): the details say the kind of a row.
	v.Columns = []string{"Name", "Details", "State"}
	v.Empty = "No gatekeeper. Add one with the form above: it restricts the devices of its scope with signed verdicts."
	if !l.gatekeepers.GetEnabled() {
		v.Intro = "The gatekeepers need the feature gatekeeper/verdicts on all server nodes (Advanced: Features)."
	}
	for _, p := range l.profiles {
		v.Profiles = append(v.Profiles, p.GetName())
	}
	for _, g := range l.groups {
		v.Groups = append(v.Groups, g.GetName())
	}
	v.Hosts = hostNames(l.devices)
	for _, g := range l.gatekeepers.GetGatekeepers() {
		state := admin.GatekeeperState(g)
		row := listRow{ID: g.GetId(), Kind: "gatekeeper", State: state, Details: details(g),
			Cells: []string{g.GetName(), "gatekeeper: " + admin.GatekeeperText(g), state}}
		switch {
		case g.GetRevokedMs() > 0:
			row.Kind = "" // no action: the details only
		case g.GetBrakedMs() > 0 || g.GetPausedMs() > 0 || g.GetRequiredStoppedMs() > 0:
			row.Class = "warn"
		}
		st := g.GetSettings()
		row.Fields = map[string]string{"name": g.GetName(), "scopekind": st.GetScopeKind(), "scope": g.GetScopeName(),
			"mode": st.GetMode(), "fresh": gatekeeperDur(st.GetFreshMs()), "grace": gatekeeperDur(st.GetGraceMs()),
			"joingrace":  gatekeeperDur(st.GetJoinGraceMs()),
			"brakecount": strconv.Itoa(int(st.GetBrakeCount())), "brakepercent": strconv.Itoa(int(st.GetBrakePercent())),
			"windowcount": strconv.Itoa(int(st.GetWindowCount())), "windowpercent": strconv.Itoa(int(st.GetWindowPercent())),
			"help": st.GetHelp(), "expires": localTime(st.GetExpiresMs()),
			"destinations": strings.Join(liveDestinationTexts(g), " ")}
		row.Checks = map[string]bool{"held": len(g.GetHeld()) > 0 || g.GetBrakedMs() > 0, "paused": g.GetPausedMs() > 0,
			"stopped": g.GetRequiredStoppedMs() > 0, "presence": st.GetPresence()}
		v.Rows = append(v.Rows, row)
		for _, h := range g.GetHeld() {
			v.Rows = append(v.Rows, listRow{ID: g.GetId(), Details: details(h),
				Cells: []string{h.GetDeviceName(), "held by " + g.GetName() + ": " + admin.HeldText(h), "held"}})
		}
	}
	for _, e := range l.gatekeepers.GetExemptions() {
		state := "ended"
		if e.GetActive() {
			state = "active"
		}
		v.Rows = append(v.Rows, listRow{ID: e.GetDeviceName(), Kind: "exemption", State: state, Details: details(e),
			Cells: []string{e.GetDeviceName(), "exemption: " + admin.ExemptionText(e), state}})
	}
}

// liveDestinationTexts are the destinations of a gatekeeper for the form field, without the gone targets (a change
// removes them).
func liveDestinationTexts(g *apiv1.GatekeeperInfo) []string {
	var out []string
	for _, d := range admin.GatekeeperDestinations(g) {
		if !strings.Contains(d, " (gone):") {
			out = append(out, d)
		}
	}
	return out
}

// gatekeeperDur is a duration of the settings for a form field ("" for 0).
func gatekeeperDur(ms int64) string {
	if ms == 0 {
		return ""
	}
	d := time.Duration(ms) * time.Millisecond
	switch {
	case d >= 48*time.Hour && d%(24*time.Hour) == 0:
		return fmt.Sprintf("%dd", d/(24*time.Hour))
	case d%time.Hour == 0:
		return fmt.Sprintf("%dh", d/time.Hour)
	case d%time.Minute == 0:
		return fmt.Sprintf("%dm", d/time.Minute)
	}
	return d.String()
}

// gatekeeperSpec reads the fields of the form of a new or a changed gatekeeper: an empty field gets the default
// (create) or keeps the value (set).
func gatekeeperSpec(r *http.Request) (admin.GatekeeperSpec, error) {
	f := func(k string) string { return strings.TrimSpace(r.PostFormValue(k)) }
	s := admin.GatekeeperSpec{Name: f("name"), Mode: f("mode")}
	switch scope := f("scope"); {
	case scope == "":
	case f("scopekind") == "profile":
		s.Profile = scope
	default:
		s.Group = scope
	}
	for _, d := range []struct {
		key, what string
		dst       **time.Duration
	}{{"fresh", "The time of a current ok", &s.Fresh}, {"grace", "The grace period", &s.Grace},
		{"joingrace", "The grace period after a join", &s.JoinGrace}, {"expires", "The expiry", &s.Expires}} {
		if v := f(d.key); v != "" {
			x, err := parseDuration(v, 0)
			if err != nil {
				return s, fmt.Errorf("%s is a duration such as 24h or 7d", d.what)
			}
			*d.dst = &x
		}
	}
	for _, n := range []struct {
		key, what string
		dst       **uint32
	}{{"brakecount", "The count of one hour", &s.BrakeCount}, {"brakepercent", "The percent of one hour", &s.BrakePercent},
		{"windowcount", "The count of 72 hours", &s.WindowCount},
		{"windowpercent", "The percent of 72 hours", &s.WindowPercent}} {
		if v := f(n.key); v != "" {
			x, err := strconv.ParseUint(v, 10, 32)
			if err != nil {
				return s, fmt.Errorf("%s is a number", n.what)
			}
			u := uint32(x)
			*n.dst = &u
		}
	}
	if _, ok := r.PostForm["help"]; ok {
		h := f("help")
		s.Help = &h
	}
	if v, ok := r.PostForm["presence"]; ok { // a hidden off and the check box on
		p := slices.Contains(v, "on")
		s.Presence = &p
	}
	if _, ok := r.PostForm["destinations"]; ok {
		s.Destinations = strings.Fields(f("destinations"))
		if len(s.Destinations) == 0 {
			s.Destinations = []string{"none"}
		}
	}
	return s, nil
}

// gatekeeperCreate makes a gatekeeper (as magrathea admin gatekeeper create): the result shows the token one time.
func (s *Server) gatekeeperCreate(w http.ResponseWriter, r *http.Request) {
	const back = "/gatekeepers"
	spec, err := gatekeeperSpec(r)
	if err == nil && (spec.Name == "" || spec.Group == "" && spec.Profile == "") {
		err = fmt.Errorf("a gatekeeper needs a name and a scope (a group or a profile)")
	}
	if err != nil {
		fail(w, r, back, errText(err)+"; nothing changed.")
		return
	}
	var op *raftv1.CreateGatekeeper
	var tok string
	if err := s.do(r, func(ctx context.Context) error {
		var seed []byte
		var err error
		if op, seed, err = s.b.CreateGatekeeperOp(ctx, spec); err != nil {
			return err
		}
		tok, err = s.b.GatekeeperToken(ctx, op.GetId(), seed)
		return err
	}); err != nil {
		fail(w, r, back, errText(err)+"; nothing changed.")
		return
	}
	st := op.GetSettings()
	scope := "group " + spec.Group
	if spec.Profile != "" {
		scope = "profile " + spec.Profile
	}
	title := fmt.Sprintf("Create the gatekeeper %s: %s, mode %s, until %s", op.GetName(), scope, st.GetMode(),
		localTime(st.GetExpiresMs()))
	s.tokenChange(w, r, back, "Create", title, op.GetName(), tok, admin.Op(op))
}

// tokenChange is the review of a change that makes a gatekeeper key: the result shows the token one time, as a
// download (a secret; it works when the change set is applied).
func (s *Server) tokenChange(w http.ResponseWriter, r *http.Request, back, verb, title, name, tok string, op *raftv1.Operation) {
	var effects *apiv1.Effects
	var pending Pending
	var who *apiv1.WhoAmIResponse
	if err := s.do(r, func(ctx context.Context) (err error) {
		if who, err = s.b.WhoAmI(ctx); err != nil {
			return err
		}
		effects, pending, err = s.b.Prepare(ctx, op)
		return err
	}); err != nil {
		fail(w, r, back, title+": "+errText(err))
		return
	}
	rv := s.changeReview(&review{title: title, verb: verb, back: back, effects: effects,
		note: "The result shows the token one time: copy it into the store of secrets of the device management system."},
		title, pending, who)
	run := rv.run
	rv.run = func(ctx context.Context) (result, error) {
		res, err := run(ctx)
		if err != nil {
			return res, err
		}
		res.notice += " The token (a secret; it is shown only now) works when the change set is applied. Give it to " +
			"the device management system as " + admin.EnvGatekeeperTokenFile + " or " + admin.EnvGatekeeperToken + "."
		res.files = []resultFile{{Name: "gatekeeper-" + name + ".token", Text: tok + "\n"}}
		return res, nil
	}
	id := s.addReview(r, rv)
	http.Redirect(w, r, "/review/"+id, http.StatusSeeOther)
}

// gatekeeperAction is set, rotate, pause, resume, revoke, apply and drop of a gatekeeper.
func (s *Server) gatekeeperAction(w http.ResponseWriter, r *http.Request) {
	const back = "/gatekeepers"
	id, action := r.PathValue("id"), r.PathValue("action")
	var (
		op   *raftv1.Operation
		name = id
		tok  string
	)
	err := s.do(r, func(ctx context.Context) error {
		g, err := s.b.Gatekeeper(ctx, id)
		if err != nil {
			return err
		}
		name = g.GetName()
		switch action {
		case "set":
			spec, err := gatekeeperSpec(r)
			if err != nil {
				return err
			}
			spec.Name = ""
			set, err := s.b.SetGatekeeperOp(ctx, id, spec)
			if err != nil {
				return err
			}
			op = admin.Op(set)
		case "rotate":
			rot, seed, err := s.b.RotateGatekeeperKeyOp(ctx, id)
			if err != nil {
				return err
			}
			if tok, err = s.b.GatekeeperToken(ctx, g.GetId(), seed); err != nil {
				return err
			}
			op = admin.Op(rot)
		default:
			op, err = s.b.GatekeeperOp(ctx, id, action)
		}
		return err
	})
	if err != nil {
		fail(w, r, back, errText(err)+"; nothing changed.")
		return
	}
	t, ok := map[string][3]string{
		"set": {"Apply", "Change the gatekeeper " + name, "More power (another scope, a weaker brake, a later " +
			"expiry, the mode required) is critical and needs an owner as the author or an approver."},
		"pause": {"Pause", "Pause the gatekeeper " + name, "No new restriction; the restrictions stay, and ok still " +
			"applies."},
		"resume": {"Resume", "Resume the gatekeeper " + name, "The recorded restrict verdicts apply through the brake."},
		"revoke": {"Revoke", "Revoke the gatekeeper " + name, "Its key is refused at once, and all its restrictions end."},
		"apply":  {"Apply", "Apply the held causes of the gatekeeper " + name, "The held devices become restricted; the brake ends."},
		"drop":   {"Drop", "Drop the held causes of the gatekeeper " + name, "The held causes go; the brake ends."},
	}[action]
	switch {
	case action == "rotate":
		s.tokenChange(w, r, back, "Rotate", "A new key of the gatekeeper "+name+" (the old token is refused at once)",
			name, tok, op)
	case ok:
		s.changeFor(w, r, back, name, t[0], t[1], t[2], op)
	default:
		http.NotFound(w, r)
	}
}

// gatekeeperExempt is the exemption of a device and its end (as magrathea admin device exempt|unexempt).
func (s *Server) gatekeeperExempt(w http.ResponseWriter, r *http.Request) {
	const back = "/gatekeepers"
	device := strings.TrimSpace(r.PostFormValue("device"))
	end := strings.HasSuffix(r.URL.Path, "/unexempt")
	var op *raftv1.ExemptDevice
	if err := s.do(r, func(ctx context.Context) (err error) {
		if end {
			op, err = s.b.UnexemptDeviceOp(ctx, device)
			return err
		}
		d, err := parseDuration(r.PostFormValue("for"), admin.DefaultExemption)
		if err != nil {
			return fmt.Errorf("the time is a duration such as 24h or 7d")
		}
		op, err = s.b.ExemptDeviceOp(ctx, device, d, r.PostFormValue("reason"))
		return err
	}); err != nil {
		fail(w, r, back, errText(err)+"; nothing changed.")
		return
	}
	if end {
		s.changeFor(w, r, back, device, "End", "End the exemption of "+device, "The restrictions of the gatekeepers "+
			"apply again at once.", admin.Op(op))
		return
	}
	s.changeFor(w, r, back, device, "Exempt", "Exempt "+device+" until "+localTime(op.GetUntilMs()),
		"The restrictions of the gatekeepers stop until then (not the restriction of the documents). The own device "+
			"needs an approver who is not the author.", admin.Op(op))
}
