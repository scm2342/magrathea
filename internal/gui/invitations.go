package gui

// The page "Invitations" (plan 40 step c, §3.5): the invitations without a token, as a link, a QR code and a text to
// copy: the invitation link of the edge, and the join descriptor of each IdP (the link with an edge, else MGJ1).

import (
	"context"
	"encoding/hex"
	"errors"
	"html/template"
	"net/http"
	"strings"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	"github.com/scm2342/magrathea/internal/joindesc"
	"github.com/scm2342/magrathea/internal/onboard"
)

type invitation struct {
	Title, Text, Note string
	QR                template.HTML
	Idp               string // an IdP whose descriptor is made only on a button (S-61)
	Valid             string // the validity of the descriptor (invite -valid; plan 55 §6)
}

// invitationsData is the page Invitations: the invitations and the fingerprint of the network in groups of 4 (plan
// 67 B11, DOCS-FLOWS-02), which the admin gives with an invitation; "": the agent did not answer.
type invitationsData struct {
	List        []invitation
	Fingerprint string
}

// descriptorValid is the default validity of the join descriptor of an IdP (as admin invite and idp descriptor).
const descriptorValid = 365 * 24 * time.Hour

// parseValid reads the validity of a join descriptor (empty: 365 days).
func parseValid(r *http.Request) (time.Duration, error) {
	v, err := parseDuration(r.PostFormValue("valid"), descriptorValid)
	if err != nil || v <= 0 {
		return 0, errors.New("the validity: a duration such as 30d or 365d")
	}
	return v, nil
}

func (s *Server) invitationsPage(w http.ResponseWriter, r *http.Request) { s.invitations(w, r, "") }

// invitationMake makes the join descriptor of one IdP (S-61: a signed descriptor for one year and an audit record
// only on a button, not at each view of the page).
func (s *Server) invitationMake(w http.ResponseWriter, r *http.Request) {
	s.invitations(w, r, strings.TrimSpace(r.PostFormValue("idp")))
}

// invitations shows the page; made is the IdP of the button ("": none).
func (s *Server) invitations(w http.ResponseWriter, r *http.Request, made string) {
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
	add := func(inv invitation) {
		if inv.Text != "" {
			if qr, err := qrSVG(inv.Text); err == nil {
				inv.QR = qr
			}
		}
		list = append(list, inv)
	}
	if edge != "" {
		add(invitation{Title: "The invitation link of the edge", Text: strings.TrimRight(edge, "/") + "/j",
			Note: "For the login at an IdP or an access request, as the network offers them. Not a secret."})
	}
	for _, idp := range idps {
		inv := invitation{Title: "Log in with " + idp.GetName(), Idp: idp.GetName(), Valid: "365d",
			Note: "The enrollment with an account of the IdP. Not a secret."}
		if idp.GetName() == made {
			err := s.do(r, func(ctx context.Context) error {
				valid, err := parseValid(r)
				if err != nil {
					return err
				}
				inv.Text, err = s.b.IdpDescriptor(ctx, idp.GetName(), valid)
				return err
			})
			if err != nil {
				d.Error = err.Error()
			} else if content, err := joindesc.Invitation(inv.Text, edge); err == nil {
				inv.Text = content
			}
		}
		add(inv)
	}
	page := invitationsData{List: list}
	var st *localv1.GetStatusResponse
	if s.local(r, func(ctx context.Context) (err error) { st, err = s.b.LocalStatus(ctx); return err }) == nil {
		if fp, err := hex.DecodeString(st.GetNetworkFingerprint()); err == nil && len(fp) > 0 {
			page.Fingerprint = onboard.Fingerprint(fp)
		}
	}
	d.Page = page
	s.withBadge(r, d)
	s.pages.renderStatus(w, r, "invitations", d, http.StatusOK)
}
