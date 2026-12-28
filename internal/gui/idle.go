package gui

// The idle limit and the confirmation limit of devices (release 0.28, plan 35, ADR-0059): the network defaults on the
// page Advanced, the limits of a user, a group, a profile or a device (as admin user|group|profile|device idle; the
// group layer: plan 68 §4.1), and the confirmation
// of a service device (as admin device confirm-idle, on the page Devices).

import (
	"net/http"
	"strings"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/admin"
)

func (s *Server) idleRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /advanced/idle", s.idleDefaults)
	mux.HandleFunc("POST /limits/{id}", s.idleLimit)
	mux.HandleFunc("POST /advanced/devicelimit", s.deviceLimitDefault) // release 0.57 (plan 70 §10a)
	mux.HandleFunc("POST /users/{id}/devicelimit", s.deviceLimitUser)
}

// idleDefaults sets the network defaults (as admin device idle-defaults; longer or off: critical).
func (s *Server) idleDefaults(w http.ResponseWriter, r *http.Request) {
	const back = "/advanced"
	op := &raftv1.SetNetworkIdle{}
	for _, f := range []struct {
		name string
		dst  *int64
	}{{"idleuser", &op.IdleUserMs}, {"idleservice", &op.IdleServiceMs}, {"confirmuser", &op.ConfirmUserMs},
		{"confirmservice", &op.ConfirmServiceMs}} {
		v, err := admin.ParseLimit(r.PostFormValue(f.name), false)
		if err != nil {
			fail(w, r, back, "The limits: "+errText(err)+"; nothing changed.")
			return
		}
		*f.dst = v
	}
	s.change(w, r, back, "Apply", "The limits of the devices: user devices idle "+admin.LimitText(op.IdleUserMs)+", confirmation "+
		admin.LimitText(op.ConfirmUserMs)+"; service devices idle "+admin.LimitText(op.IdleServiceMs)+", confirmation "+
		admin.LimitText(op.ConfirmServiceMs),
		"A device that did not renew for longer than its idle limit, or had no confirmation for longer than its "+
			"confirmation limit, gets no certificate until its owner logs in on it (a service device: until an admin "+
			"confirms it).", admin.Op(op))
}

// inheritNote explains "inherit" on the review of the limits.
const inheritNote = "inherit: a device uses the limit of its user or profile; a user without its own limit uses the " +
	"shortest limit of its groups; a group, a profile or a user without a limit, and a device that inherits from it, " +
	"use the limit of the network. A confirmation limit of 24 hours or shorter: the users see the end of their " +
	"network access and log in again."

// idleLimit sets the limits of a user, a profile or a device (as admin user|profile|device idle; longer than the
// layer above: high).
func (s *Server) idleLimit(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	back, what := "/devices", "device"
	switch {
	case strings.HasPrefix(id, "usr_"):
		back, what = "/users", "user"
	case strings.HasPrefix(id, "prf_"):
		back, what = "/profiles", "profile"
	case strings.HasPrefix(id, "grp_"): // plan 68 §4.1: the group layer of the user devices
		back, what = "/groups", "group"
	}
	idle, err1 := admin.ParseLimit(r.PostFormValue("idle"), true)
	confirm, err2 := admin.ParseLimit(r.PostFormValue("confirm"), true)
	if err1 != nil || err2 != nil {
		fail(w, r, back, "The limits: a duration (for example 60d, or 8h), off, or empty (inherit); nothing changed.")
		return
	}
	name := strings.TrimSpace(r.PostFormValue("name"))
	s.change(w, r, back, "Apply", "The limits of the "+what+" "+name+": idle "+admin.LimitText(idle)+", confirmation "+
		admin.LimitText(confirm), inheritNote,
		admin.Op(&raftv1.SetIdleLimit{SubjectId: id, IdleMs: idle, ConfirmMs: confirm}))
}

// confirmIdle confirms a service device (the action confirm-idle of the page Devices).
func (s *Server) confirmIdle(w http.ResponseWriter, r *http.Request, d *apiv1.Device) {
	s.change(w, r, "/devices", "Confirm", "Confirm the device "+d.GetName(), "The idle time and the confirmation time of the "+
		"device start again: it gets its certificates at the next renewal. Confirm only a device that is still in use "+
		"and in its place.", admin.Op(&raftv1.ConfirmDevice{DeviceId: d.GetId()}))
}

// limitField is the value of a layer for an edit form: empty for inherit.
func limitField(ms int64) string {
	if ms < 0 {
		return ""
	}
	return admin.LimitText(ms)
}
