package gui

// The daily admin pages of release 0.16 (plans/29, question 157): the functions that were only in the CLI. Each form
// builds the operations of the CLI command and shows the review (s.change); the server checks each change again.

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/admin"
	"github.com/scm2342/magrathea/internal/ids"
)

func (s *Server) networkRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /dns", s.listPage("dns", "DNS records"))
	mux.HandleFunc("POST /dns", s.dnsAdd)
	mux.HandleFunc("POST /dns/{id}/remove", s.dnsRemove)
}

// fetchNetwork gets the data of the daily admin pages.
func (s *Server) fetchNetwork(ctx context.Context, page string, l *lists) error {
	var err error
	switch page {
	case "dns":
		l.zone, l.dns, err = s.b.DNSRecords(ctx)
	}
	return err
}

// networkRows makes the rows of the daily admin pages.
func (s *Server) networkRows(page string, l *lists, v *listView) {
	switch page {
	case "dns":
		v.Columns, v.Empty = []string{"Name", "Type", "Value", "TTL"}, "No admin records. Each host has its automatic name."
		if l.zone != "" {
			v.Intro = "Zone " + l.zone + ": the names are relative to the zone (gitlab is gitlab." + l.zone + ")."
		}
		for _, r := range l.dns {
			row := listRow{ID: r.GetId(), Cells: []string{r.GetName(), r.GetType(), r.GetValue(), fmt.Sprintf("%d s", r.GetTtlS())},
				Details: details(r), Kind: "dns"}
			if r.GetHides() != "" {
				row.Cells[0] += " (hides the automatic name " + r.GetHides() + ")"
				row.Class = "warn"
			}
			v.Rows = append(v.Rows, row)
		}
	}
}

// dnsAdd adds an admin record of the overlay zone (as magrathea admin dns record add).
func (s *Server) dnsAdd(w http.ResponseWriter, r *http.Request) {
	const back = "/dns"
	name, typ, value := strings.TrimSpace(r.PostFormValue("name")), strings.ToUpper(r.PostFormValue("type")),
		strings.TrimSpace(r.PostFormValue("value"))
	ttl, err := strconv.ParseUint(strings.TrimSpace(r.PostFormValue("ttl")), 10, 32)
	switch {
	case name == "" || value == "":
		redirect(w, r, back, "A record needs a name and a value; nothing changed.")
		return
	case typ != "A" && typ != "AAAA" && typ != "CNAME":
		redirect(w, r, back, "The type is A, AAAA or CNAME; nothing changed.")
		return
	case err != nil:
		redirect(w, r, back, "The TTL is a number of seconds; nothing changed.")
		return
	}
	id, err := s.b.NewID(ids.DNSRecord)
	if err != nil {
		redirect(w, r, back, err.Error())
		return
	}
	s.change(w, r, back, fmt.Sprintf("DNS record %s %s %s", name, typ, value), "",
		admin.Op(&raftv1.PutDNSRecord{Id: id, Name: name, Type: typ, Value: value, TtlS: uint32(ttl)}))
}

// dnsRemove removes an admin record.
func (s *Server) dnsRemove(w http.ResponseWriter, r *http.Request) {
	const back = "/dns"
	var rec *apiv1.DNSRecord
	err := s.do(r, func(ctx context.Context) error {
		_, records, err := s.b.DNSRecords(ctx)
		for _, x := range records {
			if x.GetId() == r.PathValue("id") {
				rec = x
			}
		}
		return err
	})
	if err != nil {
		redirect(w, r, back, err.Error())
		return
	}
	if rec == nil {
		redirect(w, r, back, "No DNS record "+r.PathValue("id")+".")
		return
	}
	s.change(w, r, back, fmt.Sprintf("Remove the DNS record %s %s %s", rec.GetName(), rec.GetType(), rec.GetValue()), "",
		admin.Op(&raftv1.DeleteDNSRecord{Id: rec.GetId()}))
}
