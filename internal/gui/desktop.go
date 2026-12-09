package gui

// The page "Desktop" (release 0.29, plan 37 §3.4): the switches of the notifications of magrathea tray, only when the
// GUI runs inside the tray. The preferences are personal and local (tray.json of the user), not client settings.

import (
	"net/http"
)

func (s *Server) desktopRoutes(mux *http.ServeMux) {
	if s.o.Desktop == nil {
		return
	}
	mux.HandleFunc("GET /desktop", s.desktopPage)
	mux.HandleFunc("POST /desktop", s.desktopPost)
	mux.HandleFunc("POST /desktop/menu", s.desktopMenu)
}

// desktopView is the data of the page: the notifications, and the choice of the network menu ("": no choice).
type desktopView struct {
	Events []DesktopEvent
	Menu   string
}

func (s *Server) desktopPage(w http.ResponseWriter, r *http.Request) {
	d := s.base(r, "desktop", "Desktop")
	v := &desktopView{Events: s.o.Desktop.Get()}
	if s.o.Desktop.Menu != nil {
		v.Menu = s.o.Desktop.Menu()
		if v.Menu != "ignore" {
			v.Menu = "switch"
		}
	}
	d.Page = v
	s.pages.renderStatus(w, r, "desktop", d, http.StatusOK)
}

// desktopMenu sets what a disconnect in the network menu does (ADR-0084).
func (s *Server) desktopMenu(w http.ResponseWriter, r *http.Request) {
	mode := r.PostFormValue("menu")
	if s.o.Desktop.SetMenu == nil || (mode != "switch" && mode != "ignore") {
		fail(w, r, "/desktop", "The network menu: switch or ignore; nothing changed.")
		return
	}
	if err := s.o.Desktop.SetMenu(mode); err != nil {
		fail(w, r, "/desktop", "The network menu: "+errText(err))
		return
	}
	redirect(w, r, "/desktop", "Saved. The tray changes the entry of the network menu in some seconds.")
}

func (s *Server) desktopPost(w http.ResponseWriter, r *http.Request) {
	on := map[string]bool{}
	for _, e := range s.o.Desktop.Get() {
		on[e.Key] = r.PostFormValue(e.Key) == "on"
	}
	if err := s.o.Desktop.Set(on); err != nil {
		fail(w, r, "/desktop", "The notifications: "+errText(err))
		return
	}
	redirect(w, r, "/desktop", "The notifications are saved.")
}
