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
}

func (s *Server) desktopPage(w http.ResponseWriter, r *http.Request) {
	d := s.base(r, "desktop", "Desktop")
	d.Page = s.o.Desktop.Get()
	s.pages.renderStatus(w, r, "desktop", d, http.StatusOK)
}

func (s *Server) desktopPost(w http.ResponseWriter, r *http.Request) {
	on := map[string]bool{}
	for _, e := range s.o.Desktop.Get() {
		on[e.Key] = r.PostFormValue(e.Key) == "on"
	}
	if err := s.o.Desktop.Set(on); err != nil {
		redirect(w, r, "/desktop", "The notifications: "+err.Error())
		return
	}
	redirect(w, r, "/desktop", "The notifications are saved.")
}
