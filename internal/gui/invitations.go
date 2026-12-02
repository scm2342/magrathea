package gui

// The page "Invitations" (plan 40 step c, §3.5): the invitations without a token, as a link, a QR code and a text to
// copy: the invitation link of the edge, and the join descriptor of each IdP (the link with an edge, else MGJ1).

import (
	"context"
	"html/template"
	"net/http"
	"strings"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/internal/joindesc"
)

type invitation struct {
	Title, Text, Note string
	QR                template.HTML
}

func (s *Server) invitationsPage(w http.ResponseWriter, r *http.Request) {
	d := s.base(r, "invitations", "Invitations")
	if !d.LoggedIn {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	var edges []*apiv1.EdgeAttachment
	var idps []*apiv1.Idp
	err := s.do(r, func(ctx context.Context) (err error) {
		if edges, err = s.b.Edges(ctx); err != nil {
			return err
		}
		idps, err = s.b.ListIdps(ctx)
		return err
	})
	if err != nil {
		d.Error = err.Error()
	}
	edge := ""
	if len(edges) > 0 {
		edge = edges[0].GetPublicUrl()
	}
	var list []invitation
	add := func(title, text, note string) {
		inv := invitation{Title: title, Text: text, Note: note}
		if qr, err := qrSVG(text); err == nil {
			inv.QR = qr
		}
		list = append(list, inv)
	}
	if edge != "" {
		add("The invitation link of the edge", strings.TrimRight(edge, "/")+"/j",
			"For the login at an IdP or an access request, as the network offers them. Not a secret.")
	}
	for _, idp := range idps {
		var text string
		err := s.do(r, func(ctx context.Context) (err error) {
			text, err = s.b.IdpDescriptor(ctx, idp.GetName(), 365*24*time.Hour)
			return err
		})
		if err != nil {
			d.Error = err.Error()
			continue
		}
		if content, err := joindesc.Invitation(text, edge); err == nil {
			text = content
		}
		add("Log in with "+idp.GetName(), text, "The enrollment with an account of the IdP (valid for one year). Not a secret.")
	}
	d.Page = list
	s.withBadge(r, d)
	s.pages.renderStatus(w, r, "invitations", d, http.StatusOK)
}
