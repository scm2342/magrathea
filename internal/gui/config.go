package gui

// The page "Configuration" (release 0.40, plan 43 §9): the managed scopes, the last network document of each object
// type with its drift, and the proposers (create: the token is shown one time; revoke). The pages of a managed
// object type show "managed by a file".

import (
	"context"
	"encoding/hex"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/admin"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/netdoc"
)

// configPage is the data of the page.
type configPage struct {
	Types     []configType
	Proposers []proposerRow
	AllTypes  []string // the object types of a document (the form of a new proposer)
	Days      int      // the default life of a new proposer
}

// configType is an object type: its managed scope and its last document.
type configType struct {
	Type          string
	Managed       bool
	Only          string // the names of the proposers of -only (empty: each author)
	Revision      uint64 // of the last document (0: none)
	Hash, Origin  string
	Drifted       bool
	Lines, Drifts []string
}

type proposerRow struct {
	ID, Name, Types, State, CreatedBy string
	Active                            bool
}

func (s *Server) configRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /config", s.configPage)
	mux.HandleFunc("POST /config/managed", s.configManaged)
	mux.HandleFunc("GET /config/export", s.configExport)
	mux.HandleFunc("POST /config/plan", s.configPlan)
	mux.HandleFunc("POST /config/proposers", s.proposerCreate)
	mux.HandleFunc("POST /config/proposers/{id}/revoke", s.proposerRevoke)
}

// proposerState is the state of a proposer in words.
func proposerState(p *apiv1.Proposer, now time.Time) (string, bool) {
	switch {
	case p.GetRevokedMs() > 0:
		return "revoked " + time.UnixMilli(p.GetRevokedMs()).Local().Format(time.DateOnly), false
	case !time.UnixMilli(p.GetExpiresMs()).After(now):
		return "expired", false
	}
	return "active until " + time.UnixMilli(p.GetExpiresMs()).Local().Format(time.DateOnly), true
}

func (s *Server) configPage(w http.ResponseWriter, r *http.Request) {
	d, _, ok := s.adminPage(w, r, "config", "Configuration")
	if !ok {
		return
	}
	p := &configPage{AllTypes: netdoc.Types, Days: int(admin.DefaultProposerLife / (24 * time.Hour))}
	var st *apiv1.StatusResponse
	var ps []*apiv1.Proposer
	err := s.do(r, func(ctx context.Context) (err error) {
		if st, err = s.b.ConfigStatus(ctx); err != nil {
			return err
		}
		ps, err = s.b.Proposers(ctx)
		return err
	})
	if err != nil {
		d.Error = addErr(d.Error, "", err)
	}
	now := s.o.Now()
	for _, t := range netdoc.Types {
		ct := configType{Type: t}
		for _, m := range st.GetManaged() {
			if m.GetType() == t {
				ct.Managed = true
				var names []string
				for _, id := range m.GetProposerIds() {
					names = append(names, proposerName(id, ps))
				}
				ct.Only = strings.Join(names, ", ")
			}
		}
		for _, ts := range st.GetTypes() {
			if ts.GetType() != t {
				continue
			}
			ct.Revision, ct.Origin, ct.Drifted, ct.Lines = ts.GetRevision(), ts.GetOrigin(), ts.GetDrifted(), ts.GetLines()
			ct.Hash = hex.EncodeToString(ts.GetDocumentHash()[:min(8, len(ts.GetDocumentHash()))])
			for _, dr := range ts.GetRevisions() {
				line := fmt.Sprintf("revision %d by %s at %s", dr.GetNumber(), dr.GetAuthor(),
					time.UnixMilli(dr.GetTimeMs()).Local().Format(time.DateTime))
				if dr.GetOrigin() != "" {
					line += fmt.Sprintf(" from %q (not verified)", dr.GetOrigin())
				}
				ct.Drifts = append(ct.Drifts, line)
			}
		}
		p.Types = append(p.Types, ct)
	}
	for _, x := range ps {
		state, active := proposerState(x, now)
		p.Proposers = append(p.Proposers, proposerRow{ID: x.GetId(), Name: x.GetName(), Types: strings.Join(x.GetTypes(), ", "),
			State: state, CreatedBy: x.GetCreatedBy(), Active: active})
	}
	d.Page = p
	s.pages.renderStatus(w, r, "config", d, http.StatusOK)
}

// proposerName is the name of the proposer with the ID (else the ID).
func proposerName(id string, ps []*apiv1.Proposer) string {
	for _, p := range ps {
		if p.GetId() == id {
			return p.GetName()
		}
	}
	return id
}

// proposerID finds an active proposer by its name or ID.
func proposerID(v string, ps []*apiv1.Proposer, now time.Time) (string, error) {
	for _, p := range ps {
		if _, active := proposerState(p, now); active && (p.GetId() == v || p.GetName() == v) {
			return p.GetId(), nil
		}
	}
	return "", fmt.Errorf("no active proposer %q", v)
}

// configManaged sets the managed scopes (operation SetManagedScopes, critical): the form has managed_<type>=on and
// only_<type> (the names of proposers, separated by commas).
func (s *Server) configManaged(w http.ResponseWriter, r *http.Request) {
	const back = "/config"
	var ps []*apiv1.Proposer
	if err := s.do(r, func(ctx context.Context) (err error) { ps, err = s.b.Proposers(ctx); return err }); err != nil {
		fail(w, r, back, "Managed scopes: "+errText(err))
		return
	}
	op := &raftv1.SetManagedScopes{}
	var names []string
	for _, t := range netdoc.Types { // sorted below: the state machine wants the scopes sorted by the type
		if r.PostFormValue("managed_"+t) != "on" {
			continue
		}
		sc := &raftv1.ManagedScope{Type: t}
		only := splitComma(r.PostFormValue("only_" + t))
		for _, v := range only {
			id, err := proposerID(v, ps, s.o.Now())
			if err != nil {
				fail(w, r, back, "Managed scopes: "+errText(err))
				return
			}
			sc.ProposerIds = append(sc.ProposerIds, id)
		}
		op.Scopes = append(op.Scopes, sc)
		if len(only) > 0 { // S-232: the review names the proposers of -only
			t += " (only " + strings.Join(only, ", ") + ")"
		}
		names = append(names, t)
	}
	slices.SortFunc(op.Scopes, func(a, b *raftv1.ManagedScope) int { return strings.Compare(a.GetType(), b.GetType()) })
	title := "Managed scopes: none"
	if len(names) > 0 {
		title = "Managed scopes: " + strings.Join(names, ", ")
	}
	s.change(w, r, back, "Apply", title, "In a managed object type, only a change set of a network document changes it; each "+
		"other change waits, and only break-glass applies it.", admin.Op(op))
}

// splitComma splits a list separated by commas and drops the empty parts.
func splitComma(v string) []string {
	var out []string
	for _, p := range strings.Split(v, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// proposerCreate makes a proposer (operation CreateProposer, critical) as magrathea admin proposer create: the result
// shows the token one time (a secret; it works when the change set is applied).
func (s *Server) proposerCreate(w http.ResponseWriter, r *http.Request) {
	const back = "/config"
	name := strings.TrimSpace(r.PostFormValue("name"))
	types := r.PostForm["types"]
	days, err := strconv.Atoi(strings.TrimSpace(r.PostFormValue("days")))
	if name == "" || len(types) == 0 || err != nil || days < 1 || days > 365 {
		fail(w, r, back, "A proposer needs a name, at least one object type and 1 to 365 days; nothing changed.")
		return
	}
	for _, t := range types {
		if !slices.Contains(netdoc.Types, t) {
			fail(w, r, back, "Unknown object type "+t+"; nothing changed.")
			return
		}
	}
	// S-232: the review names the object types and the end (the token works only for them, until then).
	title := "Create the proposer " + name + ": object types " + strings.Join(slices.Sorted(slices.Values(types)), ", ") +
		", until " + s.o.Now().Add(time.Duration(days)*24*time.Hour).Format(time.DateOnly)
	var fp []byte
	var targets []*apiv1.ProposerTarget
	var effects *apiv1.Effects
	var pending Pending
	var who *apiv1.WhoAmIResponse
	var tok string
	err = s.do(r, func(ctx context.Context) (err error) {
		if who, err = s.b.WhoAmI(ctx); err != nil {
			return err
		}
		if fp, targets, err = s.b.ProposerTargets(ctx); err != nil {
			return err
		}
		seed, pub, err := admin.NewProposerSeed()
		if err != nil {
			return err
		}
		id, err := ids.New(ids.Proposer, s.o.Now())
		if err != nil {
			return err
		}
		if tok, err = admin.EncodeProposerToken(&apiv1.ProposerToken{Version: 1, NetworkId: s.b.NetworkID(),
			NetworkFingerprint: fp, Targets: targets, ProposerId: id, Seed: seed}); err != nil {
			return err
		}
		effects, pending, err = s.b.Prepare(ctx, admin.Op(&raftv1.CreateProposer{Id: id, Name: name, PublicKey: pub,
			Types: slices.Sorted(slices.Values(types)), ExpiresMs: s.o.Now().Add(time.Duration(days) * 24 * time.Hour).UnixMilli()}))
		return err
	})
	if err != nil {
		fail(w, r, back, title+": "+errText(err))
		return
	}
	rv := s.changeReview(&review{title: title, verb: "Create", back: back, effects: effects,
		note: "The result shows the token one time: copy it into the secret store of the CI job."}, title, pending, who)
	run := rv.run
	rv.run = func(ctx context.Context) (result, error) {
		res, err := run(ctx)
		if err != nil {
			return res, err
		}
		res.notice += " The token (a secret; it is shown only now) works when the change set is applied. Give it to " +
			"the CI job as " + admin.EnvProposerTokenFile + " or " + admin.EnvProposerToken + "."
		res.files = []resultFile{{Name: "proposer-" + name + ".token", Text: tok + "\n"}}
		return res, nil
	}
	id := s.addReview(r, rv)
	http.Redirect(w, r, "/review/"+id, http.StatusSeeOther)
}

// proposerRevoke revokes a proposer (operation RevokeProposer): its open proposals end.
func (s *Server) proposerRevoke(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !ids.Valid(ids.Proposer, id) {
		fail(w, r, "/config", "Not a proposer: "+id)
		return
	}
	s.change(w, r, "/config", "Revoke", "Revoke the proposer "+id, "Its open proposals end; the CI job can not propose again.",
		admin.Op(&raftv1.RevokeProposer{ProposerId: id}))
}

// configExport is config export -types (plan 55 §6): the network document of the chosen types (all without a choice)
// as a download.
func (s *Server) configExport(w http.ResponseWriter, r *http.Request) {
	const back = "/config"
	types := r.URL.Query()["types"]
	for _, t := range types {
		if !slices.Contains(netdoc.Types, t) {
			fail(w, r, back, "Export: unknown object type "+t)
			return
		}
	}
	var out *apiv1.ExportResponse
	if err := s.do(r, func(ctx context.Context) (err error) { out, err = s.b.ExportDocument(ctx, types); return err }); err != nil {
		fail(w, r, back, "Export: "+errText(err))
		return
	}
	s.attachment(w, r, back, "magrathea-network.yaml", out.GetDocument())
}

// maxDocument is the largest network document of the form (the CLI reads a file without a limit; the node has its
// own limit).
const maxDocument = 4 << 20

// configPlan is config plan and config propose (plan 55 §6): the review shows the plan of the document (its changes,
// the deletions, the warnings, the drift); its confirmation seals the new client secrets and proposes the change set
// with the origin "config: <origin>". A proposal needs no step-up: its approval on the page Changes has it.
func (s *Server) configPlan(w http.ResponseWriter, r *http.Request) {
	const back = "/config"
	r.Body = http.MaxBytesReader(w, r.Body, maxDocument+64<<10)
	doc := r.PostFormValue("document")
	if strings.TrimSpace(doc) == "" {
		fail(w, r, back, "Plan: the document is empty; nothing changed.")
		return
	}
	secrets := map[string]string{}
	for _, line := range strings.Split(r.PostFormValue("secrets"), "\n") {
		if line = strings.TrimRight(line, "\r"); strings.TrimSpace(line) == "" {
			continue
		}
		ref, v, ok := strings.Cut(line, "=")
		if ref = strings.TrimSpace(ref); !ok || ref == "" || v == "" {
			fail(w, r, back, "Plan: a secret is <reference>=<value>, for example idp/corp/web=…; nothing changed.")
			return
		}
		secrets[ref] = v
	}
	refs := slices.Sorted(maps.Keys(secrets))
	var plan *apiv1.PlanResponse
	if err := s.do(r, func(ctx context.Context) (err error) {
		plan, err = s.b.PlanDocument(ctx, []byte(doc), refs...)
		return err
	}); err != nil {
		fail(w, r, back, "Plan: "+errText(err))
		return
	}
	head := fmt.Sprintf("base revision %d, document hash %x (%s)", plan.GetBaseRevision(), plan.GetDocumentHash(),
		strings.Join(plan.GetTypes(), ", "))
	if len(plan.GetOperations()) == 0 {
		msg := "No change: the network is the document (" + head + ")."
		for _, warn := range plan.GetWarnings() {
			msg += " Warning: " + warn + "."
		}
		redirect(w, r, back, msg)
		return
	}
	lines := append([]string{"The document: " + head}, plan.GetLines()...)
	if n := plan.GetDeletions(); n > 0 {
		lines = append(lines, fmt.Sprintf("Deletions: %d", n))
	}
	for _, t := range plan.GetDrift() {
		if t.GetDrifted() {
			lines = append(lines, fmt.Sprintf("%s: drift since the document of revision %d", t.GetType(), t.GetRevision()))
		}
	}
	origin := "config: " + strings.TrimSpace(r.PostFormValue("origin"))
	if strings.TrimSpace(r.PostFormValue("origin")) == "" {
		origin = "config: web GUI"
	}
	if len(origin) > 120 {
		origin = origin[:120]
	}
	replace := r.PostFormValue("replace") == "on"
	note := "Propose makes a change set of the document (origin \"" + origin + "\"). It waits for an approval on the " +
		"page Changes, also by you (with the step-up)."
	if replace {
		note += " Your older open proposals of documents end."
	}
	title := "Propose the network document (" + strings.Join(plan.GetTypes(), ", ") + ")"
	rv := &review{title: title, verb: "Propose", back: "/changes", effects: plan.GetEffects(), plan: lines, warnings: plan.GetWarnings(),
		note: note, noStepUp: true}
	rv.run = func(ctx context.Context) (result, error) {
		if err := s.b.SealIdpSecrets(ctx, plan, secrets); err != nil {
			return result{}, err
		}
		out, err := s.b.ProposeDocument(ctx, plan, origin, replace)
		if err != nil {
			return result{}, err
		}
		switch {
		case out.GetState() == apiv1.ChangeSetState_CHANGE_SET_STATE_APPLIED:
			return result{notice: fmt.Sprintf("Applied: %s (revision %d).", out.GetChangeSetId(), out.GetRevision())}, nil
		case out.GetExisting():
			return result{notice: "The same document on the same revision is proposed already: " + out.GetChangeSetId() +
				"."}, nil
		}
		return result{notice: "Proposed: " + out.GetChangeSetId() + ". It waits for the approval of an owner or admin."}, nil
	}
	http.Redirect(w, r, "/review/"+s.addReview(r, rv), http.StatusSeeOther)
}

// managedTypes are the object types of a document that the GUI page changes (the note "managed by a file").
var managedTypes = map[string][]string{
	"policy": {netdoc.TypePolicy}, "dns": {netdoc.TypeDNS}, "routes": {netdoc.TypeRoutes}, "exits": {netdoc.TypeExits},
	"groups": {netdoc.TypeGroups, netdoc.TypeMemberships}, "profiles": {netdoc.TypeProfiles},
	"settings": {netdoc.TypeSettings}, "kubernetes": {netdoc.TypeK8sClusters},
	"workloads": {netdoc.TypeWorkloads},
	"wireguard": {netdoc.TypeWireGuard}, "services": {netdoc.TypeServices},
	"advanced": {netdoc.TypeNodes, netdoc.TypeIdps, netdoc.TypeIdentityRules, netdoc.TypeOptions},
}

// managedNote is the note of a page whose object types are managed ("": none, or the node is older).
func (s *Server) managedNote(r *http.Request, tab string) string {
	types, ok := managedTypes[tab]
	if !ok {
		return ""
	}
	var st *apiv1.StatusResponse
	if err := s.do(r, func(ctx context.Context) (err error) { st, err = s.b.ConfigStatus(ctx); return err }); err != nil {
		return ""
	}
	var managed []string
	for _, m := range st.GetManaged() {
		if slices.Contains(types, m.GetType()) {
			managed = append(managed, m.GetType())
		}
	}
	if len(managed) == 0 {
		return ""
	}
	return "Managed by a file: " + strings.Join(managed, ", ") + ". A change here waits, and only break-glass applies " +
		"it; change the network document instead (Advanced, Configuration)."
}
