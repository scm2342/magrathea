package gui

// The limit of the devices of a user (release 0.57, plan 70 §10a): the network default on the page Advanced (as admin
// device limit) and the own value of a user on the page Users (as admin user device-limit).

import (
	"net/http"
	"strings"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/admin"
)

const deviceLimitNote = "The limit counts the devices that are not revoked, also the pending ones. The devices that are " +
	"there stay; the server nodes refuse a new device above the limit."

func (s *Server) deviceLimitDefault(w http.ResponseWriter, r *http.Request) {
	const back = "/advanced"
	n, err := admin.ParseDeviceLimit(strings.TrimSpace(r.PostFormValue("limit")), false)
	if err != nil {
		fail(w, r, back, "The device limit: "+errText(err)+"; nothing changed.")
		return
	}
	s.change(w, r, back, "Apply", "The device limit of each user: "+admin.DeviceLimitText(n), deviceLimitNote+
		" A user can have an own value (page Users).", admin.Op(&raftv1.SetDeviceLimit{Max: n}))
}

func (s *Server) deviceLimitUser(w http.ResponseWriter, r *http.Request) {
	const back = "/users"
	id := r.PathValue("id")
	n, err := admin.ParseDeviceLimit(strings.TrimSpace(r.PostFormValue("limit")), true)
	if err != nil || !strings.HasPrefix(id, "usr_") {
		fail(w, r, back, "The device limit: a number, off (no limit), or empty (inherit); nothing changed.")
		return
	}
	s.change(w, r, back, "Apply", "The device limit of the user "+strings.TrimSpace(r.PostFormValue("name"))+": "+
		admin.DeviceLimitText(n), deviceLimitNote+" inherit: the network default.",
		admin.Op(&raftv1.SetDeviceLimit{UserId: id, Max: n}))
}

// deviceLimitField is the own value for the edit form: empty for inherit.
func deviceLimitField(n int64) string {
	if n < 0 {
		return ""
	}
	return admin.DeviceLimitText(n)
}
