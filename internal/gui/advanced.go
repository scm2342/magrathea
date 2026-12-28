package gui

// "Advanced" (release 0.16, step 2 of plan 29, question 157): the server nodes, the cluster settings, the
// authentication settings, the device features (question 174) and the unmanaged devices, behind a warning. It is
// ease of use, not a control: the server nodes check the roles, the risk class, the step-up and the four-eyes rule
// of each change (ADR-0014). A change that needs the offline root shows the command of the CLI (the key file stays
// offline).

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/admin"
	"github.com/scm2342/magrathea/internal/hookevent"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/labels"
	"github.com/slackhq/nebula/cert"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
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
	mux.HandleFunc("POST /advanced/lifecycle", s.lifecycleSet)
	mux.HandleFunc("POST /advanced/backup/recipients", s.backupRecipients)
	mux.HandleFunc("POST /advanced/backup/holder", s.backupHolder) // release 0.40 (plan 47 §7.4)
	mux.HandleFunc("POST /advanced/backup", s.backupDownload)
	mux.HandleFunc("POST /advanced/backup/target", s.backupTargetSet)                  // release 0.37 (plan 44)
	mux.HandleFunc("POST /advanced/backup/target/{id}/{action}", s.backupTargetAction) // remove, cancel
	mux.HandleFunc("POST /advanced/backup/policy", s.backupPolicy)
	mux.HandleFunc("POST /advanced/backup/run", s.backupRun)
	mux.HandleFunc("POST /advanced/approvals", s.approvalsSet) // release 0.38 (plan 50)
	mux.HandleFunc("POST /advanced/approvals/cancel", s.approvalsCancel)
	mux.HandleFunc("POST /advanced/webhook", s.webhookSet)           // release 0.33 (plan 41 §2.3)
	mux.HandleFunc("POST /advanced/webhook/remove", s.webhookRemove) // release 0.33
	mux.HandleFunc("POST /advanced/unmanaged/gate", s.unmanagedGate)
	mux.HandleFunc("POST /advanced/unmanaged", s.unmanagedAdd)
	mux.HandleFunc("POST /advanced/unmanaged/{id}/{action}", s.unmanagedAction)
}

type advancedView struct {
	// The sections (advanced_sections.go): the contents, the summaries, the list "Needs attention" and the open
	// sub-sections of the IdPs and of the approvals.
	Sections                                                            map[string]*advancedSection
	Contents                                                            []*advancedSection
	Attention                                                           []attentionItem
	OpenGroups, OpenRoleDevice, OpenLocalCredentials, OpenApprovalForms bool

	Webhook       *apiv1.GetWebhookResponse      // release 0.33 (plan 41 §2.3)
	Backups       *apiv1.GetBackupStatusResponse // release 0.37 (plan 44 §3.10)
	BackupLines   []string
	Approvals     *apiv1.GetApprovalsResponse // release 0.38 (plan 50)
	ApprovalLines []string
	ApprovalForms []approvalForm // one form for each class, with its current values (S-170)
	WebhookKinds  []string
	// Older: the sections (oidc, edge) whose calls the server nodes do not have yet, with the note.
	Older       map[string]string
	OfflineRoot bool
	Nodes       []nodeView
	Warnings    []string
	Recommend   string // the non-voter of the recommendation of the automatic voter management
	Management  string
	Target      uint32
	Staleness   string // budget, off or a duration
	NodeRouting bool
	Presence    bool // the view of the connected devices (release 0.19, plan 33)
	// The switches of the manifest (Switches: they are known): the agreement of a second node, the entitlements.
	Switches, Agreement, Entitlements bool
	Methods                           map[string]bool
	StepUp                            string
	EachChange                        bool
	Features                          *apiv1.ListFeaturesResponse
	FeatureRows                       []featureRow
	Quota                             uint32
	Grace                             string
	NodeFeatures                      []string      // the features of the node gate that wait for server nodes
	EnabledFeatures                   []featureName // the enabled features of the node gate (the ratchet; release 0.19)
	Versions                          []string      // the versions of the server nodes and of the agents (release 0.19)
	Profiles                          []string
	Users                             []string
	Recipients                        string // the age recipients of the backups, one per line
	Restricted, PendingExpiry         string // the lifecycle of new devices (release 0.17)
	// The network defaults of the limits (release 0.28, plan 35), and whether they started (the gate).
	IdleUser, IdleService, ConfirmUser, ConfirmService string
	IdleStarted                                        bool
	RestrictedForUsers                                 bool
	DeviceLimit                                        string // devices.max_per_user (plan 70 §10a)
	DeviceLimitWait                                    string // the limit does not apply yet
	Unmanaged                                          []unmanagedRow
	UnmanagedMax                                       string       // the gate: off, or the maximum lifetime (30d)
	Idps                                               []*apiv1.Idp // the identity providers (release 0.21, plan 32)
	Redirect                                           string       // the redirect URI of the client browser
	IdentityRules                                      string
	OidcRoleDevice                                     string // S-16: oidc.role_device
	// Release 0.36 (plan 32 §2.11): oidc.local_credentials and the users of an IdP with local credentials.
	OidcLocalCredentials         string
	IdpUsersWithLocalCredentials uint32
	IdpGroups                    []idpGroupsView // the candidates and the IdP-managed groups of each IdP
	Memberships                  []*apiv1.RuleMembership
	Edges                        []*apiv1.EdgeAttachment
}

type idpGroupsView struct {
	ID, Name string
	List     *apiv1.ListIdpGroupsResponse
	Scim     *apiv1.GetScimStateResponse // release 0.23; nil: a server node before 0.23
}

type unmanagedRow struct{ ID, Name, Owner, State, Lifetime string }

type nodeView struct {
	ID, Name, Role, Raft, Version string
	RotateCA                      string // a new CA waits for the offline root: the CLI command
	Leader, Credentials, Relay    bool
	Strict                        bool
	Groups, Endpoints             string
	KeysRequested                 bool
}

// featureName is a feature of the gate with its label (GUI review 0.54, R4 H3): "Operation: set debug allowed" for
// "op/60"; the page shows the name small.
type featureName struct{ Label, Name string }

// featureLabel is the label of a feature of the gate: the operation ("op/<field number>") and the command
// ("cmd/<type>/<version>") from the protobuf descriptors, the other kinds from their words.
func featureLabel(name string) string {
	kind, rest, _ := strings.Cut(name, "/")
	switch kind {
	case "op":
		n, err := strconv.Atoi(rest)
		if err != nil {
			return name
		}
		fd := (&raftv1.Operation{}).ProtoReflect().Descriptor().Fields().ByNumber(protoreflect.FieldNumber(n))
		if fd == nil || fd.Message() == nil {
			return name
		}
		return "Operation: " + strings.ToLower(sentence(string(fd.Message().Name())))
	case "cmd":
		t, v, _ := strings.Cut(rest, "/")
		n, err := strconv.Atoi(t)
		if err != nil {
			return name
		}
		ev := raftv1.CommandType(0).Descriptor().Values().ByNumber(protoreflect.EnumNumber(n))
		if ev == nil {
			return name
		}
		words := strings.ToLower(strings.ReplaceAll(strings.TrimPrefix(string(ev.Name()), "COMMAND_TYPE_"), "_", " "))
		return "Command: " + words + ", version " + v
	}
	prefix := map[string]string{"check": "Check", "gate": "Gate", "key": "Key", "credential": "Credential",
		"policy": "Policy language", "device": "Device feature", "api": "API", "k8s": "Kubernetes",
		"services": "Services"}[kind]
	if prefix == "" || rest == "" {
		return name
	}
	return prefix + ": " + strings.ReplaceAll(rest, "-", " ")
}

type featureRow struct {
	Label                          string // featureLabel of Name
	Name, Phase, Deadline, Lacking string
	Held                           bool
	With, Active                   uint32
}

func (s *Server) advancedPage(w http.ResponseWriter, r *http.Request) {
	d, l, ok := s.adminPage(w, r, "advanced", "Advanced")
	if !ok {
		return
	}
	v := &advancedView{Redirect: admin.LoopbackRedirect, WebhookKinds: hookevent.Kinds}
	var nodes *apiv1.ListNodesResponse
	// Each section loads on its own (bug report of 2026-11-30): a call that the server nodes do not have yet hides
	// only its section, with a note; the other sections still show.
	v.Older = map[string]string{}
	err := s.do(r, func(ctx context.Context) error {
		var errs []error
		section := func(name string, err error) bool {
			switch {
			case errors.Is(err, admin.ErrOlderServer):
				v.Older[name] = err.Error()
			case err != nil:
				errs = append(errs, err)
			}
			return err == nil
		}
		var err error
		nodes, err = s.b.Nodes(ctx)
		section("nodes", err)
		v.Agreement, v.Entitlements, err = s.b.ManifestSwitches(ctx)
		v.Switches = section("manifest", err)
		v.Features, err = s.b.Features(ctx)
		section("features", err)
		v.Idps, err = s.b.ListIdps(ctx)
		if section("oidc", err) {
			v.IdentityRules, err = s.b.IdentityRules(ctx)
			section("oidc", err)
			if full, err := s.b.ListIdpsFull(ctx); err == nil {
				v.OidcRoleDevice = full.GetOidcRoleDevice()
				v.OidcLocalCredentials = full.GetOidcLocalCredentials()
				v.IdpUsersWithLocalCredentials = full.GetIdpUsersWithLocalCredentials()
			}
			for _, i := range v.Idps {
				l, err := s.b.IdpGroups(ctx, i.GetName())
				if !section("oidc", err) {
					break
				}
				sc, err := s.b.ScimState(ctx, i.GetName())
				if err != nil && !errors.Is(err, admin.ErrOlderServer) {
					section("oidc", err)
				}
				v.IdpGroups = append(v.IdpGroups, idpGroupsView{ID: i.GetId(), Name: i.GetName(), List: l, Scim: sc})
				v.Memberships = l.GetMemberships()
			}
		}
		v.Edges, err = s.b.Edges(ctx)
		section("edge", err)
		v.Webhook, err = s.b.Webhook(ctx)
		section("webhook", err)
		v.Backups, err = s.b.BackupStatus(ctx)
		section("backups", err)
		if v.Backups != nil {
			v.BackupLines = admin.BackupLines(v.Backups, s.o.Now())
		}
		v.Approvals, err = s.b.Approvals(ctx)
		section("approvals", err)
		if v.Approvals != nil {
			v.ApprovalLines = admin.ApprovalLines(v.Approvals, s.o.Now())
			v.ApprovalForms = approvalForms(v.Approvals.GetActive())
		}
		ps, err := s.b.Profiles(ctx)
		section("profiles", err)
		for _, p := range ps {
			v.Profiles = append(v.Profiles, p.GetName())
		}
		return errors.Join(errs...)
	})
	if err != nil {
		d.Error = addErr(d.Error, "", err)
	}
	for _, name := range []string{"nodes", "features", "profiles"} {
		if note := v.Older[name]; note != "" {
			d.Error = joinErr(d.Error, note)
		}
	}
	v.OfflineRoot, v.Warnings = nodes.GetOfflineRoot(), nodes.GetWarnings()
	v.Management, v.Target, v.NodeRouting = nodes.GetVoterManagement(), nodes.GetVoterTarget(), nodes.GetNodeRouting()
	v.Presence = nodes.GetPresence()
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
		if len(n.GetProposedCa()) > 0 && nodes.GetOfflineRoot() { // ADR-0047: without a root, the voters sign it
			v.Nodes[len(v.Nodes)-1].RotateCA = "magrathea admin node rotate-ca -root-key <file> " + n.GetName()
		}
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
			v.NodeFeatures = append(v.NodeFeatures, featureLabel(nf.GetName())+" ("+nf.GetName()+"; lacking: "+
				strings.Join(nf.GetLackingNodes(), ", ")+")")
		} else {
			v.EnabledFeatures = append(v.EnabledFeatures, featureName{featureLabel(nf.GetName()), nf.GetName()})
		}
	}
	v.Versions = []string{admin.VersionsText("Server nodes", f.GetNodeVersions()), admin.VersionsText("Agents", f.GetAgentVersions())}
	for _, df := range f.GetDeviceFeatures() {
		row := featureRow{Label: featureLabel(df.GetName()), Name: df.GetName(), Phase: df.GetPhase(), Held: df.GetHeld(), With: df.GetDevicesWith(),
			Active: f.GetActiveDevices(), Lacking: strings.Join(df.GetLackingDevices(), ", ")}
		if df.GetPhase() == "notice" {
			row.Deadline = time.UnixMilli(df.GetDeadlineMs()).Local().Format(time.DateTime)
		}
		v.FeatureRows = append(v.FeatureRows, row)
	}
	v.Recipients = strings.Join(nodes.GetBackupRecipients(), "\n")
	v.Restricted, v.PendingExpiry = duration(nodes.GetRestrictedMs()), duration(nodes.GetPendingExpiryMs())
	v.RestrictedForUsers = nodes.GetRestrictedForUsers()
	v.IdleUser, v.IdleService = admin.LimitText(nodes.GetIdleUserMs()), admin.LimitText(nodes.GetIdleServiceMs())
	v.ConfirmUser, v.ConfirmService = admin.LimitText(nodes.GetConfirmUserMs()), admin.LimitText(nodes.GetConfirmServiceMs())
	v.IdleStarted = nodes.GetIdleStarted()
	v.DeviceLimit = admin.DeviceLimitText(nodes.GetDeviceLimit())
	if nodes.GetDeviceLimitWaits() {
		v.DeviceLimitWait = admin.DeviceLimitWait
	}
	if ms := nodes.GetUnmanagedMaxLifetimeMs(); ms > 0 {
		v.UnmanagedMax = duration(ms)
	} else {
		v.UnmanagedMax = "off"
	}
	for _, dev := range l.devices {
		if dev.GetUnmanagedLifetimeMs() > 0 {
			v.Unmanaged = append(v.Unmanaged, unmanagedRow{ID: dev.GetId(), Name: dev.GetName(), Owner: dash(dev.GetOwner()),
				State: labels.State(dev.GetState()), Lifetime: duration(dev.GetUnmanagedLifetimeMs())})
		}
	}
	for _, u := range l.users {
		v.Users = append(v.Users, u.GetLogin())
	}
	v.fillSections()
	d.Page = v
	s.pages.renderStatus(w, r, "advanced", d, http.StatusOK)
}

// rootCommand is the note of a change that needs the offline root: the command of the CLI.
func rootCommand(cmd string) string { return rootNote + " " + rootCmd(cmd) }

// rootNote is the text before the command of the offline root.
const rootNote = "This network has an offline root: this change needs its signature. Run on the machine with the " +
	"key (or with -root-detached):"

func rootCmd(cmd string) string { return "magrathea admin " + cmd + " -root-key <file>" }

// nodes gets the server nodes for an action.
func (s *Server) nodes(r *http.Request) (*apiv1.ListNodesResponse, error) {
	var nodes *apiv1.ListNodesResponse
	err := s.do(r, func(ctx context.Context) (err error) { nodes, err = s.b.Nodes(ctx); return err })
	return nodes, err
}

// manifestChange is change for an operation that the client makes with the next manifest (AddNodeOp and others).
func (s *Server) manifestChange(w http.ResponseWriter, r *http.Request, verb, title, note string,
	make func(ctx context.Context) (proto.Message, error)) {
	const back = "/advanced"
	var op proto.Message
	if err := s.do(r, func(ctx context.Context) (err error) { op, err = make(ctx); return err }); err != nil {
		fail(w, r, back, title+": "+errText(err))
		return
	}
	s.change(w, r, back, verb, title, note, admin.Op(op))
}

// nodeAction is a change of one server node: promote, demote, remove, relay, credentials, keys.
func (s *Server) nodeAction(w http.ResponseWriter, r *http.Request) {
	const back = "/advanced"
	nodes, err := s.nodes(r)
	if err != nil {
		fail(w, r, back, errText(err))
		return
	}
	i := slices.IndexFunc(nodes.GetNodes(), func(n *apiv1.ServerNode) bool { return n.GetId() == r.PathValue("id") })
	if i < 0 {
		fail(w, r, back, "No server node "+r.PathValue("id")+".")
		return
	}
	n := nodes.GetNodes()[i]
	action := r.PathValue("action")
	switch action {
	case "promote", "demote", "remove":
		if nodes.GetOfflineRoot() {
			needRoot(w, r, back, "node "+action+" "+n.GetName())
			return
		}
		if action == "remove" {
			s.manifestChange(w, r, "Remove", "Remove the server node "+n.GetName(), "Stop the node before; its CA can not sign "+
				"certificates after it.", func(ctx context.Context) (proto.Message, error) {
				return s.b.RemoveNodeOp(ctx, n.GetName(), nil)
			})
			return
		}
		role := map[string]string{"promote": "voter", "demote": "nonvoter"}[action]
		verb := map[string]string{"promote": "Promote", "demote": "Demote"}[action]
		s.manifestChange(w, r, verb, fmt.Sprintf("Make the server node %s a %s", n.GetName(), role), "",
			func(ctx context.Context) (proto.Message, error) {
				return s.b.SetNodeRoleOp(ctx, n.GetName(), role, nil)
			})
	case "relay":
		on := r.PostFormValue("on") == "on"
		s.change(w, r, back, turn(on), fmt.Sprintf("The server node %s: relay %s", n.GetName(), onOff(on)), "",
			admin.Op(&raftv1.SetNodeRelay{NodeId: n.GetId(), Relay: on}))
	case "credentials":
		// With the credential nodes in the manifest (S-10, ADR-0058), a change of the manifest: the voters sign it;
		// with an offline root, the CLI.
		on := r.PostFormValue("on") == "on"
		s.manifestChange(w, r, turn(on), fmt.Sprintf("The server node %s: credentials %s", n.GetName(), onOff(on)), "",
			func(ctx context.Context) (proto.Message, error) {
				op, err := s.b.SetNodeCredentialsOp(ctx, n.GetName(), on, nil)
				if err != nil && nodes.GetOfflineRoot() {
					err = errors.New(rootCommand("node credentials " + n.GetName() + " " + onOff(on)))
				}
				return op, err
			})
	case "endpoints": // plan 55 §6: node endpoints, without an offline root
		var hosts []string
		for _, h := range strings.Split(r.PostFormValue("hosts"), ",") {
			if h = strings.TrimSpace(h); h != "" {
				hosts = append(hosts, h)
			}
		}
		nebulaPort, err1 := portField(r.PostFormValue("nebula_port"))
		apiPort, err2 := portField(r.PostFormValue("api_port"))
		overlap, err3 := parseDuration(r.PostFormValue("overlap"), 7*24*time.Hour)
		if len(hosts) == 0 || err1 != nil || err2 != nil || err3 != nil {
			fail(w, r, back, "New endpoints: the hosts (separated by commas), the ports (empty: the current ones) and the "+
				"overlap (for example 7d); nothing changed.")
			return
		}
		if err := admin.CheckEndpointHosts(hosts); err != nil {
			fail(w, r, back, errText(err)+"; nothing changed.")
			return
		}
		if nodes.GetOfflineRoot() {
			needRoot(w, r, back, endpointsCmd(hosts, nebulaPort, apiPort, overlap, n.GetName()))
			return
		}
		s.manifestChange(w, r, "Apply", "New endpoints of the server node "+n.GetName()+": "+strings.Join(hosts, ", "),
			"The hosts keep the old endpoints too for "+duration(overlap.Milliseconds())+"; the voters sign the manifest.",
			func(ctx context.Context) (proto.Message, error) {
				eps, api, err := s.b.EndpointsOfHosts(ctx, n.GetId(), hosts, nebulaPort, apiPort)
				if err != nil {
					return nil, err
				}
				return s.b.SetNodeEndpointsOp(ctx, n.GetId(), eps, api, overlap, nil)
			})
	case "keys":
		note := "The node makes new keys; the voters sign them."
		if nodes.GetOfflineRoot() {
			note = "The node makes new keys and proposes them. This network has an offline root: when Server nodes " +
				"shows that the keys wait, sign them on the machine with the key: " + rootCmd("node rotate-keys "+n.GetName())
		}
		s.change(w, r, back, "Renew keys", "New keys of the server node "+n.GetName(), note,
			admin.Op(&raftv1.RequestNodeKeys{NodeId: n.GetId()}))
	default:
		http.NotFound(w, r)
	}
}

func onOff(on bool) string { return map[bool]string{true: "on", false: "off"}[on] }

// endpointsCmd is the command of the offline root for new endpoints of a node: each field of the form (GUI review
// 0.54, R4 H2); a port 0 is the current port, the default of the CLI.
func endpointsCmd(hosts []string, nebulaPort, apiPort int, overlap time.Duration, node string) string {
	cmd := "node endpoints -endpoint " + strings.Join(hosts, ",")
	if nebulaPort > 0 {
		cmd += fmt.Sprintf(" -nebula-port %d", nebulaPort)
	}
	if apiPort > 0 {
		cmd += fmt.Sprintf(" -api-port %d", apiPort)
	}
	return cmd + " -overlap " + duration(overlap.Milliseconds()) + " " + node
}

// turn is the verb of the review of a switch: "Turn on" or "Turn off".
func turn(on bool) string { return "Turn " + onOff(on) }

// nodeAdd adds a server node with its request text (MGN1:…, from magrathea server prepare-join).
func (s *Server) nodeAdd(w http.ResponseWriter, r *http.Request) {
	const back = "/advanced"
	text, role := strings.TrimSpace(r.PostFormValue("request")), r.PostFormValue("role")
	if role == "auto" {
		role = ""
	}
	if !strings.HasPrefix(text, "MGN1:") || (role != "" && role != "voter" && role != "nonvoter") {
		fail(w, r, back, "A new node needs its request (MGN1:…, from magrathea server prepare-join); nothing changed.")
		return
	}
	nodes, err := s.nodes(r)
	if err != nil {
		fail(w, r, back, errText(err))
		return
	}
	if nodes.GetOfflineRoot() {
		cmd := "node add "
		if role != "" {
			cmd += "-" + role + " " // the role of the form (empty: the CLI decides as the node)
		}
		needRoot(w, r, back, cmd+"<request file>")
		return
	}
	s.manifestChange(w, r, "Add", "Add a server node", "Its CA can sign each certificate of the network.",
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
		fail(w, r, back, "The voter management is manual or automatic, the target 3 or 5; nothing changed.")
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
			fail(w, r, back, "The max staleness is budget, off or at least 1h; nothing changed.")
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
	s.change(w, r, back, "Apply", fmt.Sprintf("Cluster settings: voters %s, target %d, max staleness %s", mgmt, target, stale), "", ops...)
}

// clusterAction is node routing on|off, config agreement on|off and the recommendation.
func (s *Server) clusterAction(w http.ResponseWriter, r *http.Request) {
	const back = "/advanced"
	on := r.PostFormValue("on") == "on"
	if a := r.PathValue("action"); (a == "routing" || a == "presence" || a == "entitlements" || a == "agreement") &&
		!on && r.PostFormValue("on") != "off" {
		fail(w, r, back, "Choose on or off; nothing changed.")
		return
	}
	switch r.PathValue("action") {
	case "routing":
		s.change(w, r, back, turn(on), "Server nodes as gateways and exit nodes: "+onOff(on),
			"On: the CA hosts forward the traffic of other hosts.",
			admin.Op(&raftv1.SetNodeRouting{Enabled: on}))
	case "presence": // release 0.19, plan 33, question 206
		s.change(w, r, back, turn(on), "The view of the connected devices: "+onOff(on),
			"Off deletes the observations of the server nodes; on shows which devices are connected.",
			admin.Op(&raftv1.SetPresence{On: on}))
	case "entitlements": // ADR-0052, question 179
		nodes, err := s.nodes(r)
		if err != nil {
			fail(w, r, back, errText(err))
			return
		}
		if nodes.GetOfflineRoot() {
			needRoot(w, r, back, "node entitlements "+onOff(on))
			return
		}
		s.manifestChange(w, r, turn(on), "The requirement of the entitlements in the signers: "+onOff(on),
			"Off: one compromised server node can mint a certificate for each device, address and group.",
			func(ctx context.Context) (proto.Message, error) { return s.b.SetEntitlementsOp(ctx, on, nil) })
	case "credential-roles": // S-10, release 0.26, ADR-0058
		nodes, err := s.nodes(r)
		if err != nil {
			fail(w, r, back, errText(err))
			return
		}
		if nodes.GetOfflineRoot() {
			needRoot(w, r, back, "node credential-roles")
			return
		}
		s.manifestChange(w, r, "Apply", "The credential nodes in the manifest",
			"After it, the edge accepts the relay requests only of the credential nodes.",
			func(ctx context.Context) (proto.Message, error) {
				op, _, err := s.b.CredentialRolesOp(ctx, nil)
				return op, err
			})
	case "agreement", "recommendation":
		nodes, err := s.nodes(r)
		if err != nil {
			fail(w, r, back, errText(err))
			return
		}
		if r.PathValue("action") == "agreement" {
			if nodes.GetOfflineRoot() {
				needRoot(w, r, back, "node config-agreement "+onOff(on))
				return
			}
			s.manifestChange(w, r, turn(on), "The agreement of a second node on the configurations: "+onOff(on),
				"Off: the devices apply a new configuration without a second node.",
				func(ctx context.Context) (proto.Message, error) { return s.b.SetConfigAgreementOp(ctx, on, nil) })
			return
		}
		promote := nodes.GetRecommendation().GetPromote()
		switch {
		case promote == "":
			fail(w, r, back, "There is no recommendation.")
		case nodes.GetOfflineRoot():
			needRoot(w, r, back, "node recommendation apply")
		default:
			s.manifestChange(w, r, "Promote", "Make the server node "+promote+" a voter (the recommendation)", "",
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
		fail(w, r, back, errText(err))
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
		fail(w, r, back, "The step-up is any, webauthn or webauthn-high; nothing changed.")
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
		fail(w, r, back, "The authentication settings are the same; nothing changed.")
		return
	}
	s.change(w, r, back, "Apply", "Authentication: "+strings.Join(parts, ", "),
		"A method that is turned off loses the credentials of all users.", ops...)
}

// featuresSet sets the quota and the grace period of the device features (question 174; high).
func (s *Server) featuresSet(w http.ResponseWriter, r *http.Request) {
	const back = "/advanced"
	quota, err := strconv.Atoi(strings.TrimSuffix(strings.TrimSpace(r.PostFormValue("quota")), "%"))
	grace, err2 := parseDuration(r.PostFormValue("grace"), 0)
	if err != nil || err2 != nil || quota < 50 || quota > 100 || grace < 24*time.Hour {
		fail(w, r, back, "The quota is 50 to 100 %, the grace period at least 24h (for example 10d); nothing changed.")
		return
	}
	s.change(w, r, back, "Apply", fmt.Sprintf("Device features: quota %d %%, grace period %s", quota, duration(grace.Milliseconds())), "",
		admin.Op(&raftv1.SetDeviceFeatureSettings{QuotaPercent: uint32(quota), GraceMs: grace.Milliseconds()}))
}

// featureAction holds or releases a device feature, or enables it at once.
func (s *Server) featureAction(w http.ResponseWriter, r *http.Request) {
	const back = "/advanced"
	name := r.PostFormValue("name")
	if !strings.HasPrefix(name, "device/") {
		fail(w, r, back, "No device feature "+name+".")
		return
	}
	switch r.PathValue("action") {
	case "hold", "release":
		hold := r.PathValue("action") == "hold"
		verb, title := "Hold", "Hold the device feature "+name
		if !hold {
			verb, title = "Release", "Release the hold of the device feature "+name
		}
		s.change(w, r, back, verb, title, "",
			admin.Op(&raftv1.HoldDeviceFeature{Feature: name, Hold: hold}))
	case "enable":
		s.change(w, r, back, "Enable at once", "Enable the device feature "+name+" at once",
			"Without the quota and the grace period: the devices without it drop out.",
			admin.Op(&raftv1.EnableDeviceFeature{Feature: name}))
	default:
		http.NotFound(w, r)
	}
}

// unmanagedGate turns the unmanaged devices on (the maximum lifetime of their certificates) or off (plans/25;
// critical).
func (s *Server) unmanagedGate(w http.ResponseWriter, r *http.Request) {
	const back = "/advanced"
	v := strings.TrimSpace(r.PostFormValue("max"))
	var ms int64
	if v != "off" {
		d, err := parseDuration(v, 0)
		if err != nil || d < 24*time.Hour {
			fail(w, r, back, "The gate is off or a maximum lifetime of at least 1d (for example 30d); nothing changed.")
			return
		}
		ms = d.Milliseconds()
	}
	title, note := "Unmanaged devices: on, certificates of at most "+duration(ms), "An exception from the short-lived "+
		"certificates: an unmanaged device gets no revocations and no new configuration."
	if v == "off" {
		title, note = "Unmanaged devices: off", "No new certificate and no renewal for an unmanaged device; the "+
			"certificates that exist stay valid until their end."
	}
	s.change(w, r, back, turn(v != "off"), title, note,
		admin.Op(&raftv1.SetUnmanagedClients{MaxLifetimeMs: ms}))
}

// unmanagedAdd adds an unmanaged device with its Nebula public key (as unmanaged add -pubkey) and authorizes its
// certificate; after the apply the result has the certificate, the CAs and the configuration. The key stays on the
// device (-make-key is only in the CLI).
func (s *Server) unmanagedAdd(w http.ResponseWriter, r *http.Request) {
	const back = "/advanced"
	name, kind, owner := strings.TrimSpace(r.PostFormValue("name")), r.PostFormValue("kind"), strings.TrimSpace(r.PostFormValue("owner"))
	life, err := parseDuration(r.PostFormValue("lifetime"), 30*24*time.Hour)
	if name == "" || owner == "" || (kind != "user" && kind != "profile") || err != nil || life <= 0 {
		fail(w, r, back, "An unmanaged device needs a name, its user or profile and a lifetime; nothing changed.")
		return
	}
	pub, _, curve, err := cert.UnmarshalPublicKeyFromPEM([]byte(strings.TrimSpace(r.PostFormValue("pubkey")) + "\n"))
	if err != nil || curve != cert.Curve_CURVE25519 {
		fail(w, r, back, "The public key is a Nebula X25519 public key in PEM (for example device.pub of Mobile "+
			"Nebula); nothing changed.")
		return
	}
	id, err := s.b.NewID(ids.Device)
	if err != nil {
		fail(w, r, back, errText(err))
		return
	}
	op := &raftv1.AddUnmanagedDevice{DeviceId: id, Name: name, NebulaPubkey: pub, LifetimeMs: life.Milliseconds()}
	err = s.do(r, func(ctx context.Context) error {
		if kind == "user" {
			us, err := s.b.Users(ctx)
			for _, u := range us {
				if u.GetLogin() == owner {
					op.OwnerUserId = u.GetId()
				}
			}
			if err == nil && op.OwnerUserId == "" {
				err = fmt.Errorf("no user %s", owner)
			}
			return err
		}
		ps, err := s.b.Profiles(ctx)
		for _, p := range ps {
			if p.GetName() == owner {
				op.OwnerProfileId = p.GetId()
			}
		}
		if err == nil && op.OwnerProfileId == "" {
			err = fmt.Errorf("no profile %s", owner)
		}
		return err
	})
	if err != nil {
		fail(w, r, back, errText(err)+"; nothing changed.")
		return
	}
	s.unmanagedChange(w, r, "Add", "Add the unmanaged device "+name+", certificate for "+duration(life.Milliseconds()), name,
		admin.Op(op), admin.Op(&raftv1.AuthorizeUnmanagedCertificate{DeviceId: id, LifetimeMs: life.Milliseconds()}))
}

// unmanagedAction renews the certificate of an unmanaged device (a change set), or issues it after a four-eyes
// approval (no change set: the window of the authorization).
func (s *Server) unmanagedAction(w http.ResponseWriter, r *http.Request) {
	const back = "/advanced"
	var hosts []*apiv1.Device
	if err := s.do(r, func(ctx context.Context) (err error) { hosts, err = s.b.Hosts(ctx); return err }); err != nil {
		fail(w, r, back, errText(err))
		return
	}
	i := slices.IndexFunc(hosts, func(d *apiv1.Device) bool { return d.GetId() == r.PathValue("id") && d.GetUnmanagedLifetimeMs() > 0 })
	if i < 0 {
		fail(w, r, back, "No unmanaged device "+r.PathValue("id")+".")
		return
	}
	dev := hosts[i]
	switch r.PathValue("action") {
	case "renew":
		life, err := parseDuration(r.PostFormValue("lifetime"), time.Duration(dev.GetUnmanagedLifetimeMs())*time.Millisecond)
		if err != nil || life <= 0 {
			fail(w, r, back, "The lifetime is for example 30d; nothing changed.")
			return
		}
		s.unmanagedChange(w, r, "Renew", "Renew the certificate of "+dev.GetName()+" for "+duration(life.Milliseconds()), dev.GetName(),
			admin.Op(&raftv1.AuthorizeUnmanagedCertificate{DeviceId: dev.GetId(), LifetimeMs: life.Milliseconds()}))
	case "issue":
		var res result
		err := s.do(r, func(ctx context.Context) (err error) { res, err = s.unmanagedResult(ctx, dev.GetName()); return err })
		if err != nil {
			fail(w, r, back, "Issue: "+errText(err))
			return
		}
		id := s.addReview(r, &review{title: "The certificate of " + dev.GetName(), back: back, done: &res})
		http.Redirect(w, r, "/review/"+id, http.StatusSeeOther)
	default:
		http.NotFound(w, r)
	}
}

// unmanagedChange is change for the change sets of an unmanaged device: after the apply, the result has its files.
func (s *Server) unmanagedChange(w http.ResponseWriter, r *http.Request, verb, title, device string, ops ...*raftv1.Operation) {
	const back = "/advanced"
	var effects *apiv1.Effects
	var p Pending
	var who *apiv1.WhoAmIResponse
	err := s.do(r, func(ctx context.Context) (err error) {
		if who, err = s.b.WhoAmI(ctx); err != nil {
			return err
		}
		effects, p, err = s.b.Prepare(ctx, ops...)
		return err
	})
	if err != nil {
		fail(w, r, back, title+": "+errText(err))
		return
	}
	rv := s.changeReview(&review{title: title, verb: verb, back: back, effects: effects}, title, p, who)
	run := rv.run
	rv.run = func(ctx context.Context) (result, error) {
		res, err := run(ctx)
		if err != nil || strings.Contains(res.notice, "proposed as") {
			if err == nil {
				res.notice += " After the approval: Advanced, the device, Issue."
			}
			return res, err
		}
		files, ferr := s.unmanagedResult(ctx, device)
		if ferr != nil {
			res.notice += " The certificate: " + ferr.Error()
			return res, nil
		}
		files.notice = res.notice + " " + files.notice
		return files, nil
	}
	id := s.addReview(r, rv)
	http.Redirect(w, r, "/review/"+id, http.StatusSeeOther)
}

// unmanagedResult issues the certificate of an unmanaged device and makes the files: ca.crt, host.crt and
// nebula.yml (the key stays on the device: host.key, as with the CLI without -make-key).
func (s *Server) unmanagedResult(ctx context.Context, device string) (result, error) {
	resp, err := s.b.IssueUnmanaged(ctx, device)
	if err != nil {
		return result{}, err
	}
	cfg, err := admin.UnmanagedConfig(resp, nil, "/etc/nebula/host.key")
	if err != nil {
		return result{}, err
	}
	var lh []string
	for _, l := range resp.GetLighthouses() {
		lh = append(lh, l.GetIp4()+" → "+strings.Join(l.GetEndpoints(), ", "))
	}
	return result{notice: fmt.Sprintf("The certificate of %s (%s) is valid until %s. Lighthouses: %s. The key stays on "+
		"the device (nebula.yml expects /etc/nebula/host.key).", resp.GetName(), resp.GetIp4(),
		time.UnixMilli(resp.GetNotAfterMs()).Local().Format(time.DateTime), strings.Join(lh, "; ")),
		files: []resultFile{{Name: "host.crt", Text: string(resp.GetCertificate())}, {Name: "ca.crt", Text: string(resp.GetCaBundle())},
			{Name: "nebula.yml", Text: string(cfg)}}}, nil
}

// lifecycleSet sets the lifecycle of new devices (release 0.17, plans/29; as device settings): the period of
// auto-restricted, the pending expiry, and auto-restricted for the devices of users without a role.
func (s *Server) lifecycleSet(w http.ResponseWriter, r *http.Request) {
	const back = "/advanced"
	restricted, err1 := parseDuration(r.PostFormValue("restricted"), 0)
	expiry, err2 := parseDuration(r.PostFormValue("expiry"), 0)
	if err1 != nil || err2 != nil || restricted < time.Hour || restricted > 90*24*time.Hour || expiry < 24*time.Hour {
		fail(w, r, back, "The restricted period is 1h to 90d, the pending expiry at least 1d; nothing changed.")
		return
	}
	forUsers := r.PostFormValue("forusers") == "on"
	s.change(w, r, back, "Apply", fmt.Sprintf("New devices: auto-restricted %s, pending expiry %s, restricted for users %s",
		duration(restricted.Milliseconds()), duration(expiry.Milliseconds()), onOff(forUsers)), "",
		admin.Op(&raftv1.SetDeviceLifecycle{RestrictedMs: restricted.Milliseconds(), PendingExpiryMs: expiry.Milliseconds(),
			RestrictedForUsers: forUsers}))
}

// backupRecipients sets the age recipients of the backups (as backup recipients; critical: a holder of a recipient
// key can read the whole state).
func (s *Server) backupRecipients(w http.ResponseWriter, r *http.Request) {
	const back = "/advanced"
	rs := strings.Fields(r.PostFormValue("recipients"))
	if len(rs) == 0 || len(rs) > 8 {
		fail(w, r, back, "1 to 8 post-quantum age recipients (age1pq1…: age-keygen -pq); nothing changed.")
		return
	}
	keys := map[bool]string{true: "1 key", false: fmt.Sprintf("%d keys", len(rs))}[len(rs) == 1]
	s.changeWith(w, r, back, "Apply", "The recipients of the backups: "+keys,
		"Each holder of a recipient key can read the whole state, also the credentials. Keep the keys offline.",
		&detail{Title: "The new recipients", Text: strings.Join(rs, "\n")},
		admin.Op(&raftv1.SetBackupRecipients{Recipients: rs}))
}

// backupHolder names the holder of a backup recipient (plan 47 §7.4; high, only owners).
func (s *Server) backupHolder(w http.ResponseWriter, r *http.Request) {
	const back = "/advanced"
	recipient, login := strings.TrimSpace(r.PostFormValue("recipient")), strings.TrimSpace(r.PostFormValue("login"))
	if recipient == "" {
		fail(w, r, back, "The recipient (age1pq1…); nothing changed.")
		return
	}
	op := &raftv1.SetBackupKeyHolder{Recipient: recipient}
	if login != "" {
		var users []*apiv1.User
		if err := s.do(r, func(ctx context.Context) (err error) { users, err = s.b.Users(ctx); return err }); err != nil {
			fail(w, r, back, errText(err))
			return
		}
		i := slices.IndexFunc(users, func(u *apiv1.User) bool { return u.GetLogin() == login })
		if i < 0 {
			fail(w, r, back, "No user "+login+"; nothing changed.")
			return
		}
		op.UserId = users[i].GetId()
	}
	s.change(w, r, back, "Apply", "The holder of the backup recipient "+shortKey(recipient)+": "+dash(login),
		"The holder proves the key with a code that a node encrypts to it (magrathea consent backup-key). The whole key: "+
			recipient+".", admin.Op(op))
}

// webhookSet sets the webhook of the network (as magrathea admin webhook set; an owner, high).
func (s *Server) webhookSet(w http.ResponseWriter, r *http.Request) {
	const back = "/advanced"
	if err := r.ParseForm(); err != nil {
		fail(w, r, back, errText(err))
		return
	}
	url := strings.TrimSpace(r.PostFormValue("url"))
	events := r.PostForm["events"]
	var op *raftv1.Operation
	if err := s.do(r, func(ctx context.Context) (err error) {
		op, err = s.b.WebhookOp(ctx, url, events, []byte(r.PostFormValue("secret")))
		return err
	}); err != nil {
		fail(w, r, back, "The webhook: "+errText(err)+"; nothing changed.")
		return
	}
	what := "all events"
	if len(events) > 0 {
		what = strings.Join(events, ", ")
	}
	s.change(w, r, back, "Apply", "The webhook: "+url, "The receiver gets the metadata of "+what+" (the IDs and names of the "+
		"objects). The secret goes only to the credential nodes.", op)
}

// webhookRemove removes the webhook (high: no events after it).
func (s *Server) webhookRemove(w http.ResponseWriter, r *http.Request) {
	s.change(w, r, "/advanced", "Remove", "Remove the webhook", "No events go to the receiver after it.",
		admin.Op(&raftv1.SetWebhook{Remove: true}))
}

// backupDownload makes an encrypted backup of the state and sends it as a download (as magrathea admin backup:
// an owner with a step-up, ADR-0046). The file is encrypted to the recipients: the browser only stores it.
func (s *Server) backupDownload(w http.ResponseWriter, r *http.Request) {
	const back = "/advanced"
	var b *apiv1.BackupResponse
	if err := s.do(r, func(ctx context.Context) (err error) { b, err = s.b.Backup(ctx); return err }); err != nil {
		fail(w, r, back, withHint("Backup: "+errText(err), " (a backup needs the role owner and a step-up: the page Account)"))
		return
	}
	s.attachment(w, r, back, "magrathea-backup-"+s.o.Now().Format("20060102-150405")+".mgbackup", b.GetBackup())
}

// backupTargetSet sets a target of the automatic backups (as magrathea admin backup target set; an owner; a remote
// target critical, it waits for the waiting time). The secret is sealed to the credential key here.
func (s *Server) backupTargetSet(w http.ResponseWriter, r *http.Request) {
	const back = "/advanced"
	if err := r.ParseForm(); err != nil {
		fail(w, r, back, errText(err))
		return
	}
	f := func(k string) string { return strings.TrimSpace(r.PostFormValue(k)) }
	t := &raftv1.BackupTarget{Name: f("name"), Kind: f("kind"), Endpoint: f("endpoint"), Region: f("region"),
		Bucket: f("bucket"), Prefix: f("prefix"), AccessKey: f("access_key"), CaPem: f("ca_pem"),
		ObjectLock: r.PostFormValue("object_lock") == "on", NoCheck: r.PostFormValue("no_check") == "on"}
	var op *raftv1.Operation
	if err := s.do(r, func(ctx context.Context) (err error) {
		op, err = s.b.BackupTargetOp(ctx, t, []byte(r.PostFormValue("secret")))
		return err
	}); err != nil {
		fail(w, r, back, "The backup target: "+errText(err)+"; nothing changed.")
		return
	}
	note := "The leader sends the encrypted backups to " + admin.TargetLocation(t) + "."
	switch t.GetKind() {
	case "spool":
		note += " The spool target applies at once."
	case "webdav":
		note += " A new location waits for the waiting time, with a notice to all owners. The credentials " +
			"of the nodes can delete and change the backups on a WebDAV target."
	default:
		note += " A new location waits for the waiting time, with a notice to all owners."
		if !t.GetObjectLock() {
			note += " Without versioning and object lock, a compromised node can delete the backups."
		}
	}
	s.change(w, r, back, "Apply", "The backup target "+t.GetName(), note, op)
}

// backupTargetAction removes a target (high) or cancels a change that waits (medium; each owner alone). The ID
// "recipients" cancels new recipients.
func (s *Server) backupTargetAction(w http.ResponseWriter, r *http.Request) {
	const back = "/advanced"
	id := r.PathValue("id")
	name := s.backupTargetName(r, id)
	switch r.PathValue("action") {
	case "remove":
		s.change(w, r, back, "Remove", "Remove the backup target "+name, "No backups go to the target after it.",
			admin.Op(&raftv1.RemoveBackupTarget{Id: id}))
	case "cancel":
		title, note := "Cancel the waiting change of the backup target "+name, "The target keeps its value of before; a "+
			"new target goes."
		if id == "recipients" {
			title, note = "Cancel the new recipients of the backups", "The backups go to the recipients of before."
		}
		s.change(w, r, back, "Cancel", title, note,
			admin.Op(&raftv1.CancelBackupTarget{Id: id}))
	default:
		fail(w, r, back, "unknown action")
	}
}

// backupTargetName is the name of a backup target for the title of a review (GUI review 0.54, R4 M6); the ID when
// the status has no target with it.
func (s *Server) backupTargetName(r *http.Request, id string) string {
	var st *apiv1.GetBackupStatusResponse
	if s.do(r, func(ctx context.Context) (err error) { st, err = s.b.BackupStatus(ctx); return err }) != nil {
		return id
	}
	for _, t := range st.GetTargets() {
		for _, x := range []*raftv1.BackupTarget{t.GetTarget(), t.GetPending()} {
			if x.GetId() == id && x.GetName() != "" {
				return x.GetName()
			}
		}
	}
	return id
}

// backupPolicy sets the policy of the automatic backups (high; a shorter waiting time: a second owner).
func (s *Server) backupPolicy(w http.ResponseWriter, r *http.Request) {
	const back = "/advanced"
	if err := r.ParseForm(); err != nil {
		fail(w, r, back, errText(err))
		return
	}
	var ms [3]int64
	for i, k := range []string{"interval", "max_age", "waiting"} {
		d, err := admin.ParseDuration(strings.TrimSpace(r.PostFormValue(k)))
		if err != nil {
			fail(w, r, back, "The "+strings.ReplaceAll(k, "_", " ")+": a duration (for example 24h or 30d); nothing changed.")
			return
		}
		ms[i] = d.Milliseconds()
	}
	s.change(w, r, back, "Apply", "The policy of the automatic backups", "A shorter waiting time needs a second owner.",
		admin.Op(&raftv1.SetBackupPolicy{Enabled: r.PostFormValue("enabled") == "on", IntervalMs: ms[0], MaxAgeMs: ms[1],
			WaitingMs: ms[2]}))
}

// backupRun asks the leader for a backup to each target now (an owner with a step-up).
func (s *Server) backupRun(w http.ResponseWriter, r *http.Request) {
	const back = "/advanced"
	if err := s.do(r, func(ctx context.Context) error { return s.b.RunBackup(ctx) }); err != nil {
		fail(w, r, back, withHint("Backup now: "+errText(err), " (an owner with a step-up: the page Account)"))
		return
	}
	redirect(w, r, back, "The leader makes a backup to each target in the next minute.")
}

// approvalForm is the form of one risk class with the values of the active table: a form that changes only one
// part (or only the waiting time) keeps the others (S-170).
type approvalForm struct {
	Class                                 string
	StepUp, Approvers, Role, ApproverStep []selOption
}

type selOption struct {
	Value    string
	Selected bool
}

func options(values []string, cur string) []selOption {
	out := make([]selOption, len(values))
	for i, v := range values {
		out[i] = selOption{Value: v, Selected: v == cur}
	}
	return out
}

func approvalForms(t *raftv1.ApprovalRequirements) []approvalForm {
	stepUps := []string{"none", "login", "each-change", "passkey"}
	var out []approvalForm
	for _, c := range []struct {
		name string
		q    *raftv1.ApprovalRequirement
	}{{"low", t.GetLow()}, {"medium", t.GetMedium()}, {"high", t.GetHigh()}, {"critical", t.GetCritical()}} {
		out = append(out, approvalForm{Class: c.name, StepUp: options(stepUps, c.q.GetStepUp()),
			Approvers:    options([]string{"0", "1", "2"}, strconv.Itoa(int(c.q.GetApprovers()))),
			Role:         options([]string{"admin-or-owner", "owner"}, c.q.GetApproverRole()),
			ApproverStep: options(stepUps, c.q.GetApproverStepUp())})
	}
	return out
}

// approvalsSet sets the requirement of one class (as magrathea admin approvals set; an owner; critical): the classes
// above it become at least as strong; a weaker table waits for the waiting time (plan 50).
func (s *Server) approvalsSet(w http.ResponseWriter, r *http.Request) {
	const back = "/advanced#approvals"
	if err := r.ParseForm(); err != nil {
		fail(w, r, back, errText(err))
		return
	}
	var cur *apiv1.GetApprovalsResponse
	if err := s.do(r, func(ctx context.Context) (err error) { cur, err = s.b.Approvals(ctx); return err }); err != nil {
		fail(w, r, back, "The approval requirements: "+errText(err))
		return
	}
	approvers, err := strconv.Atoi(r.PostFormValue("approvers"))
	if err != nil || approvers < 0 || approvers > 2 {
		fail(w, r, back, "The approvers: 0, 1 or 2; nothing changed.")
		return
	}
	class := r.PostFormValue("class")
	t, err := admin.EditApprovals(cur.GetActive(), class, func(q *raftv1.ApprovalRequirement) {
		q.StepUp, q.ApproverStepUp = r.PostFormValue("step_up"), r.PostFormValue("approver_step_up")
		q.Approvers, q.ApproverRole = uint32(approvers), r.PostFormValue("role")
	})
	if err != nil {
		fail(w, r, back, errText(err))
		return
	}
	if d, err := admin.ParseDuration(strings.TrimSpace(r.PostFormValue("waiting"))); err == nil {
		t.WaitingMs = d.Milliseconds()
	} else {
		fail(w, r, back, "The waiting time: a duration (for example 72h or 3d); nothing changed.")
		return
	}
	s.change(w, r, back, "Apply", "The approval requirements of the class "+class, "The classes above it become at "+
		"least as strong. A weaker table does not apply at once: it waits for the waiting time, and each owner or admin "+
		"can cancel it (Approval requirements, below).",
		admin.Op(&raftv1.SetApprovalRequirements{Requirements: t}))
}

// approvalsCancel cancels the lowering that waits (each owner or admin alone; medium).
func (s *Server) approvalsCancel(w http.ResponseWriter, r *http.Request) {
	s.change(w, r, "/advanced#approvals", "Cancel", "Cancel the lowering of the approval requirements",
		"Each owner or admin can cancel alone. The requirements that apply now stay.", admin.Op(&raftv1.CancelApprovalLowering{}))
}

// portField reads an optional port of a form (empty: 0, the current port).
func portField(v string) (int, error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 || n > 65535 {
		return 0, fmt.Errorf("port %q", v)
	}
	return n, nil
}

// shortKey is the short form of a long key for a title: the start and the end (GUI review 0.54, R4 M5).
func shortKey(k string) string {
	if r := []rune(k); len(r) > 24 {
		return string(r[:14]) + "…" + string(r[len(r)-8:])
	}
	return k
}
