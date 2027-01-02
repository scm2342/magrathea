package gui

// The page Workloads (release 0.58, plan 73 §12): the workload classes of dark services and their open tokens (as
// magrathea admin workload class and admin workload token). Each form builds the operation of the CLI
// (internal/admin) and shows the review.

import (
	"cmp"
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/admin"
)

func (s *Server) workloadRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /workloads", s.listPage("workloads", "Workloads"))
	mux.HandleFunc("POST /workloads", s.workloadPut)
	mux.HandleFunc("POST /workloads/{name}/{action}", s.workloadAction)
}

// workloadRows makes the rows of the page Workloads: each class, then its open tokens.
func workloadRows(l *lists, v *listView) {
	v.Columns, v.Empty = []string{"Name", "Kind", "Details", "State"}, "No workload class. Add one with the form above;"+
		" then make a token for the instances of the application."
	for _, p := range l.profiles {
		v.Profiles = append(v.Profiles, p.GetName())
	}
	for _, w := range l.workloads.GetClasses() {
		c := w.GetClass()
		row := listRow{ID: c.GetName(), Kind: "workloadclass", Details: details(w), State: w.GetState(),
			Cells: []string{c.GetName(), "class", admin.WorkloadClassText(w), w.GetState()}}
		if w.GetState() == "suspended" {
			row.Class = "warn"
		}
		life := ""
		if ms := c.GetTokenLifetimeMs(); ms > 0 {
			life = (time.Duration(ms) * time.Millisecond).String()
		}
		row.Fields = map[string]string{"name": c.GetName(), "max": strconv.Itoa(int(c.GetMaxInstances())),
			"lifetime": life, "cluster": w.GetK8SCluster(), "namespace": c.GetK8SNamespace(),
			"account": c.GetK8SServiceAccount(), "uid": c.GetK8SServiceAccountUid()}
		row.Checks = map[string]bool{"identity": c.GetIdentity(), "identitystrict": c.GetIdentityStrict()}
		v.Rows = append(v.Rows, row)
		for _, t := range w.GetTokens() {
			d := fmt.Sprintf("%d of %d uses, until %s", t.GetUses(), t.GetMaxUses(),
				time.UnixMilli(t.GetExpiresMs()).Local().Format(time.DateTime))
			if t.GetInstance() != "" {
				d += ", instance " + t.GetInstance()
			}
			v.Rows = append(v.Rows, listRow{ID: c.GetName(), Kind: "workloadtoken", Value: t.GetId(),
				Cells: []string{t.GetId(), "token of " + c.GetName(), d, "open"}, Details: details(t)})
		}
	}
}

// workloadPut adds or changes a class (as magrathea admin workload class put).
func (s *Server) workloadPut(w http.ResponseWriter, r *http.Request) {
	const back = "/workloads"
	f := func(k string) string { return strings.TrimSpace(r.PostFormValue(k)) }
	spec := admin.WorkloadClassSpec{Name: f("name"), Profile: f("profile"), Identity: "off", K8sCluster: f("cluster"),
		K8sNamespace: f("namespace"), K8sServiceAccount: f("account"), K8sServiceAccountUID: f("uid")}
	if r.PostFormValue("identity") != "" {
		spec.Identity = "on"
	}
	// The form has the current value of identity: strict (plan 77 step f).
	spec.IdentityStrict = map[bool]string{true: "on", false: "off"}[r.PostFormValue("identitystrict") != ""]
	spec.NoK8s = spec.K8sCluster == "" && spec.K8sNamespace == "" && spec.K8sServiceAccount == "" &&
		spec.K8sServiceAccountUID == ""
	if m := f("max"); m != "" {
		n, err := strconv.ParseUint(m, 10, 32)
		if err != nil {
			fail(w, r, back, "The maximum number of instances is a number; nothing changed.")
			return
		}
		spec.MaxInstances = uint32(n)
	}
	if d := f("lifetime"); d != "" {
		v, err := parseDuration(d, 0)
		if err != nil {
			fail(w, r, back, "The token lifetime is a duration such as 24h or 7d; nothing changed.")
			return
		}
		spec.TokenLifetime = v
	}
	if spec.Name == "" {
		fail(w, r, back, "A workload class needs a name; nothing changed.")
		return
	}
	var put *raftv1.PutWorkloadClass
	var exists bool
	if err := s.do(r, func(ctx context.Context) error {
		old, err := s.b.WorkloadClasses(ctx)
		if err != nil {
			return err
		}
		for _, c := range old.GetClasses() {
			exists = exists || c.GetClass().GetName() == spec.Name
		}
		if exists && spec.NoK8s {
			spec.NoK8s = false // a change form without the binding fields keeps the binding: they are in the form
			for _, c := range old.GetClasses() {
				if c.GetClass().GetName() == spec.Name && c.GetK8SCluster() != "" {
					spec.NoK8s = true // the person cleared the fields of an existing binding
				}
			}
		}
		put, err = s.b.PutWorkloadClassOp(ctx, spec)
		return err
	}); err != nil {
		fail(w, r, back, errText(err)+"; nothing changed.")
		return
	}
	verb, title := "Add", "Add the workload class "+spec.Name
	if exists {
		verb, title = "Apply", "Change the workload class "+spec.Name
	}
	s.change(w, r, back, verb, title, "The class makes devices without a person (critical). Then make a token for the"+
		" instances of the application (its row on this page).", admin.Op(put))
}

// workloadAction is remove, suspend, resume, token, revoke and join of a class.
func (s *Server) workloadAction(w http.ResponseWriter, r *http.Request) {
	const back = "/workloads"
	name, action := r.PathValue("name"), r.PathValue("action")
	switch action {
	case "remove", "suspend", "resume", "revoke":
		var op *raftv1.Operation
		token := strings.TrimSpace(r.PostFormValue("token"))
		if err := s.do(r, func(ctx context.Context) (err error) {
			switch action {
			case "remove":
				op, err = s.b.WorkloadClassRemoveOp(ctx, name)
			case "revoke":
				op, err = s.b.WorkloadTokenRevokeOp(ctx, name, token)
			default:
				op, err = s.b.WorkloadStateOp(ctx, name, map[string]string{"suspend": "suspended", "resume": "active"}[action])
			}
			return err
		}); err != nil {
			fail(w, r, back, errText(err))
			return
		}
		t := map[string][3]string{
			"remove":  {"Remove", "Remove the workload class " + name, "It revokes all its instances and its tokens."},
			"suspend": {"Suspend", "Suspend the workload class " + name, "No new instance enrolls, and no instance renews."},
			"resume":  {"Resume", "Resume the workload class " + name, "The instances enroll and renew again."},
			"revoke":  {"Revoke", "Revoke the token " + token + " of the workload class " + name, ""},
		}[action]
		s.changeFor(w, r, back, name, t[0], t[1], t[2], op)
	case "token":
		uses, err := strconv.ParseUint(cmp.Or(strings.TrimSpace(r.PostFormValue("uses")), "1"), 10, 32)
		if err != nil || uses < 1 || uses > 1000 {
			fail(w, r, back, "The uses are a number from 1 to 1000; nothing changed.")
			return
		}
		var valid time.Duration
		if d := strings.TrimSpace(r.PostFormValue("valid")); d != "" {
			if valid, err = parseDuration(d, 0); err != nil {
				fail(w, r, back, "The validity is a duration such as 24h; nothing changed.")
				return
			}
		}
		var t *raftv1.CreateWorkloadToken
		var value string
		if err := s.do(r, func(ctx context.Context) (err error) {
			t, value, err = s.b.NewWorkloadToken(ctx, name, strings.TrimSpace(r.PostFormValue("instance")),
				uint32(uses), valid)
			return err
		}); err != nil {
			fail(w, r, back, errText(err)+"; nothing changed.")
			return
		}
		title := workloadTokenTitle(name, t)
		s.changeJoin(w, r, back, title, "workload", value, admin.Op(t))
	case "join":
		// The join text of a class with a ServiceAccount (as admin workload class join): not a secret; the instances
		// enroll with their ServiceAccount token. A download, as the join file of an IdP.
		var text string
		if err := s.do(r, func(ctx context.Context) error {
			valid, err := parseValid(r)
			if err != nil {
				return err
			}
			text, err = s.b.WorkloadClassJoin(ctx, name, valid)
			return err
		}); err != nil {
			fail(w, r, back, "Join text: "+errText(err))
			return
		}
		s.attachment(w, r, back, "magrathea-"+name+".mgjoin", []byte(text+"\n"))
	default:
		http.NotFound(w, r)
	}
}

// workloadTokenTitle names a class token: the class, the uses and the end (S-631).
func workloadTokenTitle(class string, t *raftv1.CreateWorkloadToken) string {
	title := fmt.Sprintf("A token of the workload class %s, %s", class, plural(int(t.GetMaxUses()), "use", "uses"))
	if t.GetExpiresMs() > 0 {
		title += ", valid until " + localTime(t.GetExpiresMs())
	}
	return title
}

// workloadJoinNote is the text of the result of a class token (S-631): what the text is for, and that it is a secret.
const workloadJoinNote = "Give this text to the application (magrathea_embed_config_set_join): an instance of the " +
	"class enrolls with it. It is a secret."

// workloadClassName returns the name of a class (its ID when the list does not answer).
func workloadClassName(ctx context.Context, b Backend, id string) string {
	l, err := b.WorkloadClasses(ctx)
	if err != nil {
		return id
	}
	for _, c := range l.GetClasses() {
		if c.GetClass().GetId() == id {
			return c.GetClass().GetName()
		}
	}
	return id
}
