package gui

// "Advanced" (release 0.16, step 2 of plan 29, question 157): the server nodes, the cluster settings, the
// authentication settings, the device features (question 174) and the unmanaged devices, behind a warning. It is
// ease of use, not a control: the server nodes check the roles, the risk class, the step-up and the four-eyes rule
// of each change (ADR-0014). A change that needs the offline root shows the command of the CLI (the key file stays
// offline).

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
	"google.golang.org/protobuf/proto"
)

func (s *Server) advancedRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /advanced", s.advancedPage)
	mux.HandleFunc("POST /advanced/nodes/{id}/{action}", s.nodeAction)
	mux.HandleFunc("POST /advanced/nodes", s.nodeAdd)
	mux.HandleFunc("POST /advanced/cluster", s.clusterSet)
	mux.HandleFunc("POST /advanced/cluster/{action}", s.clusterAction)
	mux.HandleFunc("POST /advanced/auth", s.authSet)
	mux.HandleFunc("POST /advanced/features", s.featuresSet)
	mux.HandleFunc("POST /advanced/features/{action}", s.featureAction)
}

type advancedView struct {
	OfflineRoot  bool
	Nodes        []nodeView
	Warnings     []string
	Recommend    string // the non-voter of the recommendation of the automatic voter management
	Management   string
	Target       uint32
	Staleness    string // budget, off or a duration
	NodeRouting  bool
	Methods      map[string]bool
	StepUp       string
	EachChange   bool
	Features     *apiv1.ListFeaturesResponse
	FeatureRows  []featureRow
	Quota        uint32
	Grace        string
	NodeFeatures []string // the features of the node gate that wait for server nodes
	Profiles     []string
}

type nodeView struct {
	ID, Name, Role, Raft, Version string
	Leader, Credentials, Relay    bool
	Strict                        bool
	Groups, Endpoints             string
	KeysRequested                 bool
}

type featureRow struct {
	Name, Phase, Deadline, Lacking string
	Held                           bool
	With, Active                   uint32
}

func (s *Server) advancedPage(w http.ResponseWriter, r *http.Request) {
	d, l, ok := s.adminPage(w, r, "advanced", "Advanced")
	if !ok {
		return
	}
	v := &advancedView{}
	var nodes *apiv1.ListNodesResponse
	err := s.do(r, func(ctx context.Context) (err error) {
		if nodes, err = s.b.Nodes(ctx); err != nil {
			return err
		}
		if v.Features, err = s.b.Features(ctx); err != nil {
			return err
		}
		ps, err := s.b.Profiles(ctx)
		for _, p := range ps {
			v.Profiles = append(v.Profiles, p.GetName())
		}
		return err
	})
	if err != nil {
		d.Error = joinErr(d.Error, err.Error())
	}
	v.OfflineRoot, v.Warnings = nodes.GetOfflineRoot(), nodes.GetWarnings()
	v.Management, v.Target, v.NodeRouting = nodes.GetVoterManagement(), nodes.GetVoterTarget(), nodes.GetNodeRouting()
	v.Recommend = nodes.GetRecommendation().GetPromote()
	switch ms := nodes.GetMaxReplicaStalenessMs(); {
	case ms == 0:
		v.Staleness = "budget"
	case ms < 0:
		v.Staleness = "off"
	default:
		v.Staleness = duration(ms)
	}
	for _, n := range nodes.GetNodes() {
		v.Nodes = append(v.Nodes, nodeView{ID: n.GetId(), Name: n.GetName(), Role: n.GetRole(), Raft: n.GetRaft(),
			Version: dash(n.GetVersion()), Leader: n.GetLeader(), Credentials: n.GetCredentials(), Relay: n.GetRelay(),
			Strict: n.GetStrictOutbound(), Groups: dash(strings.Join(n.GetGroups(), ", ")),
			Endpoints: strings.Join(n.GetApiEndpoints(), " "), KeysRequested: n.GetKeysRequested()})
	}
	v.Methods = map[string]bool{}
	for _, m := range d.Who.GetAuthMethods() {
		v.Methods[m] = true
	}
	v.StepUp, v.EachChange = d.Who.GetStepUpCritical(), d.Who.GetStepUpEachChange()
	if v.StepUp == "" {
		v.StepUp = "any"
	}
	f := v.Features
	v.Quota, v.Grace = f.GetQuotaPercent(), duration(f.GetGraceMs())
	for _, nf := range f.GetNodeFeatures() {
		if !nf.GetEnabled() {
			v.NodeFeatures = append(v.NodeFeatures, nf.GetName()+" (lacking: "+strings.Join(nf.GetLackingNodes(), ", ")+")")
		}
	}
	for _, df := range f.GetDeviceFeatures() {
		row := featureRow{Name: df.GetName(), Phase: df.GetPhase(), Held: df.GetHeld(), With: df.GetDevicesWith(),
			Active: f.GetActiveDevices(), Lacking: strings.Join(df.GetLackingDevices(), ", ")}
		if df.GetPhase() == "notice" {
			row.Deadline = time.UnixMilli(df.GetDeadlineMs()).Local().Format(time.DateTime)
		}
		v.FeatureRows = append(v.FeatureRows, row)
	}
	_ = l
	d.Page = v
	s.pages.renderStatus(w, r, "advanced", d, http.StatusOK)
}

// rootCommand is the note of a change that needs the offline root: the command of the CLI.
func rootCommand(cmd string) string {
	return "This network has an offline root: this change needs its signature. Run on the machine with the key: " +
		"magrathea admin " + cmd + " -root-key <file> (or -root-detached)."
}

// nodes gets the server nodes for an action.
func (s *Server) nodes(r *http.Request) (*apiv1.ListNodesResponse, error) {
	var nodes *apiv1.ListNodesResponse
	err := s.do(r, func(ctx context.Context) (err error) { nodes, err = s.b.Nodes(ctx); return err })
	return nodes, err
}

// manifestChange is change for an operation that the client makes with the next manifest (AddNodeOp and others).
func (s *Server) manifestChange(w http.ResponseWriter, r *http.Request, title, note string,
	make func(ctx context.Context) (proto.Message, error)) {
	const back = "/advanced"
	var op proto.Message
	if err := s.do(r, func(ctx context.Context) (err error) { op, err = make(ctx); return err }); err != nil {
		redirect(w, r, back, title+": "+err.Error())
		return
	}
	s.change(w, r, back, title, note, admin.Op(op))
}

// nodeAction is a change of one server node: promote, demote, remove, relay, credentials, keys.
func (s *Server) nodeAction(w http.ResponseWriter, r *http.Request) {
	const back = "/advanced"
	nodes, err := s.nodes(r)
	if err != nil {
		redirect(w, r, back, err.Error())
		return
	}
	i := slices.IndexFunc(nodes.GetNodes(), func(n *apiv1.ServerNode) bool { return n.GetId() == r.PathValue("id") })
	if i < 0 {
		redirect(w, r, back, "No server node "+r.PathValue("id")+".")
		return
	}
	n := nodes.GetNodes()[i]
	action := r.PathValue("action")
	switch action {
	case "promote", "demote", "remove":
		if nodes.GetOfflineRoot() {
			redirect(w, r, back, rootCommand("node "+action+" "+n.GetName()))
			return
		}
		if action == "remove" {
			s.manifestChange(w, r, "Remove the server node "+n.GetName(), "Stop the node before; its CA can not sign "+
				"certificates after it (critical).", func(ctx context.Context) (proto.Message, error) {
				return s.b.RemoveNodeOp(ctx, n.GetName(), nil)
			})
			return
		}
		role := map[string]string{"promote": "voter", "demote": "nonvoter"}[action]
		s.manifestChange(w, r, fmt.Sprintf("Make the server node %s a %s", n.GetName(), role), "",
			func(ctx context.Context) (proto.Message, error) {
				return s.b.SetNodeRoleOp(ctx, n.GetName(), role, nil)
			})
	case "relay", "credentials":
		on := r.PostFormValue("on") == "on"
		var op *raftv1.Operation
		if action == "relay" {
			op = admin.Op(&raftv1.SetNodeRelay{NodeId: n.GetId(), Relay: on})
		} else {
			op = admin.Op(&raftv1.SetNodeCredentials{NodeId: n.GetId(), Credentials: on})
		}
		s.change(w, r, back, fmt.Sprintf("The server node %s: %s %s", n.GetName(), action, onOff(on)), "", op)
	case "keys":
		note := "The node makes new keys; the voters sign them."
		if nodes.GetOfflineRoot() {
			note = "The node makes new keys; then " + rootCommand("node rotate-keys "+n.GetName())
		}
		s.change(w, r, back, "New keys of the server node "+n.GetName(), note,
			admin.Op(&raftv1.RequestNodeKeys{NodeId: n.GetId()}))
	default:
		http.NotFound(w, r)
	}
}

func onOff(on bool) string { return map[bool]string{true: "on", false: "off"}[on] }

// nodeAdd adds a server node with its request text (MGN1:…, from magrathea server prepare-join).
func (s *Server) nodeAdd(w http.ResponseWriter, r *http.Request) {
	const back = "/advanced"
	text, role := strings.TrimSpace(r.PostFormValue("request")), r.PostFormValue("role")
	if role == "auto" {
		role = ""
	}
	if !strings.HasPrefix(text, "MGN1:") || (role != "" && role != "voter" && role != "nonvoter") {
		redirect(w, r, back, "A new node needs its request (MGN1:…, from magrathea server prepare-join); nothing changed.")
		return
	}
	nodes, err := s.nodes(r)
	if err != nil {
		redirect(w, r, back, err.Error())
		return
	}
	if nodes.GetOfflineRoot() {
		redirect(w, r, back, rootCommand("node add <request file>"))
		return
	}
	s.manifestChange(w, r, "Add a server node", "Its CA can sign each certificate of the network (critical).",
		func(ctx context.Context) (proto.Message, error) { return s.b.AddNodeOp(ctx, text, role, nil) })
}

// clusterSet sets the voter management, max_replica_staleness and the OTLP export (as node settings), in one change
// set.
func (s *Server) clusterSet(w http.ResponseWriter, r *http.Request) {
	const back = "/advanced"
	mgmt, stale, otlp := r.PostFormValue("management"), strings.TrimSpace(r.PostFormValue("staleness")),
		strings.TrimSpace(r.PostFormValue("otlp"))
	target, err := strconv.Atoi(r.PostFormValue("target"))
	if (mgmt != "manual" && mgmt != "automatic") || err != nil || (target != 3 && target != 5) {
		redirect(w, r, back, "The voter management is manual or automatic, the target 3 or 5; nothing changed.")
		return
	}
	var ms int64
	switch stale {
	case "budget":
	case "off":
		ms = -1
	default:
		d, err := parseDuration(stale, 0)
		if err != nil || d < time.Hour {
			redirect(w, r, back, "The max staleness is budget, off or at least 1h; nothing changed.")
			return
		}
		ms = d.Milliseconds()
	}
	ops := []*raftv1.Operation{admin.Op(&raftv1.SetVoterSettings{Management: mgmt, Target: uint32(target)}),
		admin.Op(&raftv1.SetReplicaStaleness{MaxStalenessMs: ms})}
	if otlp != "" {
		if otlp == "off" {
			otlp = ""
		}
		ops = append(ops, admin.Op(&raftv1.SetTelemetryExport{OtlpEndpoint: otlp}))
	}
	s.change(w, r, back, fmt.Sprintf("Cluster settings: voters %s, target %d, max staleness %s", mgmt, target, stale), "", ops...)
}

// clusterAction is node routing on|off, config agreement on|off and the recommendation.
func (s *Server) clusterAction(w http.ResponseWriter, r *http.Request) {
	const back = "/advanced"
	on := r.PostFormValue("on") == "on"
	switch r.PathValue("action") {
	case "routing":
		s.change(w, r, back, "Server nodes as gateways and exit nodes: "+onOff(on),
			"On: the CA hosts forward the traffic of other hosts (critical, ADR-0038).",
			admin.Op(&raftv1.SetNodeRouting{Enabled: on}))
	case "agreement", "recommendation":
		nodes, err := s.nodes(r)
		if err != nil {
			redirect(w, r, back, err.Error())
			return
		}
		if r.PathValue("action") == "agreement" {
			if nodes.GetOfflineRoot() {
				redirect(w, r, back, rootCommand("node config-agreement "+onOff(on)))
				return
			}
			s.manifestChange(w, r, "The agreement of a second node on the configurations: "+onOff(on),
				"Off: the devices apply a new configuration without a second node (critical).",
				func(ctx context.Context) (proto.Message, error) { return s.b.SetConfigAgreementOp(ctx, on, nil) })
			return
		}
		promote := nodes.GetRecommendation().GetPromote()
		switch {
		case promote == "":
			redirect(w, r, back, "There is no recommendation.")
		case nodes.GetOfflineRoot():
			redirect(w, r, back, rootCommand("node recommendation apply"))
		default:
			s.manifestChange(w, r, "Make the server node "+promote+" a voter (the recommendation)", "",
				func(ctx context.Context) (proto.Message, error) { return s.b.SetNodeRoleOp(ctx, promote, "voter", nil) })
		}
	default:
		http.NotFound(w, r)
	}
}

// authSet sets the authentication methods, the step-up of critical changes and the step-up for each change (as
// auth methods, auth step-up-critical, auth step-up-each-change): one change set with the changed settings.
func (s *Server) authSet(w http.ResponseWriter, r *http.Request) {
	const back = "/advanced"
	var who *apiv1.WhoAmIResponse
	if err := s.do(r, func(ctx context.Context) (err error) { who, err = s.b.WhoAmI(ctx); return err }); err != nil {
		redirect(w, r, back, err.Error())
		return
	}
	var methods []string
	for _, m := range []string{"password", "totp", "recovery", "webauthn"} {
		if r.PostFormValue("method-"+m) != "" {
			methods = append(methods, m)
		}
	}
	stepUp, each := r.PostFormValue("stepup"), r.PostFormValue("each") == "on"
	if stepUp != "any" && stepUp != "webauthn" && stepUp != "webauthn-high" {
		redirect(w, r, back, "The step-up is any, webauthn or webauthn-high; nothing changed.")
		return
	}
	var ops []*raftv1.Operation
	var parts []string
	have := slices.Clone(who.GetAuthMethods())
	slices.Sort(have)
	if want := slices.Sorted(slices.Values(methods)); !slices.Equal(have, want) {
		ops = append(ops, admin.Op(&raftv1.SetAuthMethods{Methods: methods}))
		parts = append(parts, "methods "+strings.Join(methods, " "))
	}
	cur := who.GetStepUpCritical()
	if cur == "" {
		cur = "any"
	}
	if stepUp != cur {
		ops = append(ops, admin.Op(&raftv1.SetStepUpCritical{Policy: stepUp}))
		parts = append(parts, "step-up "+stepUp)
	}
	if each != who.GetStepUpEachChange() {
		ops = append(ops, admin.Op(&raftv1.SetStepUpEachChange{Enabled: each}))
		parts = append(parts, "a step-up for each change "+onOff(each))
	}
	if len(ops) == 0 {
		redirect(w, r, back, "The authentication settings are the same; nothing changed.")
		return
	}
	s.change(w, r, back, "Authentication: "+strings.Join(parts, ", "),
		"A method that is turned off loses the credentials of all users (critical).", ops...)
}

// featuresSet sets the quota and the grace period of the device features (question 174; high).
func (s *Server) featuresSet(w http.ResponseWriter, r *http.Request) {
	const back = "/advanced"
	quota, err := strconv.Atoi(strings.TrimSuffix(strings.TrimSpace(r.PostFormValue("quota")), "%"))
	grace, err2 := parseDuration(r.PostFormValue("grace"), 0)
	if err != nil || err2 != nil || quota < 50 || quota > 100 || grace < 24*time.Hour {
		redirect(w, r, back, "The quota is 50 to 100 %, the grace period at least 24h (for example 10d); nothing changed.")
		return
	}
	s.change(w, r, back, fmt.Sprintf("Device features: quota %d %%, grace period %s", quota, duration(grace.Milliseconds())), "",
		admin.Op(&raftv1.SetDeviceFeatureSettings{QuotaPercent: uint32(quota), GraceMs: grace.Milliseconds()}))
}

// featureAction holds or releases a device feature, or enables it at once.
func (s *Server) featureAction(w http.ResponseWriter, r *http.Request) {
	const back = "/advanced"
	name := r.PostFormValue("name")
	if !strings.HasPrefix(name, "device/") {
		redirect(w, r, back, "No device feature "+name+".")
		return
	}
	switch r.PathValue("action") {
	case "hold", "release":
		hold := r.PathValue("action") == "hold"
		s.change(w, r, back, fmt.Sprintf("Device feature %s: hold %s", name, onOff(hold)), "",
			admin.Op(&raftv1.HoldDeviceFeature{Feature: name, Hold: hold}))
	case "enable":
		s.change(w, r, back, "Enable the device feature "+name+" at once",
			"Without the quota and the grace period: the devices without it drop out (critical).",
			admin.Op(&raftv1.EnableDeviceFeature{Feature: name}))
	default:
		http.NotFound(w, r)
	}
}
