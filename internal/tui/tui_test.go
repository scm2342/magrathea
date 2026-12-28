package tui

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"charm.land/bubbles/v2/textinput"
	tea "charm.land/bubbletea/v2"
	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/admin"
	"github.com/scm2342/magrathea/internal/fsm"
	"github.com/scm2342/magrathea/internal/testplatform"
	"google.golang.org/protobuf/proto"
	"rsc.io/qr"
)

var now = time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)

// fake is a Backend with fixed data. A call without a session returns Unauthenticated, as the server does.
type fake struct {
	devState      string                  // the device state of LocalStatus; "": active
	devCode       string                  // the verification code of LocalStatus
	dns           *localv1.LocalDNS       // the DNS of LocalStatus; nil: the mode split
	connects      []*localv1.LocalConnect // the new tunnels of LocalStatus (plan 65 step a)
	stepUpFor     []byte                  // the change set of the last step-up (F31)
	who           *apiv1.WhoAmIResponse
	session       *signv1.Session // after a valid login
	password      string
	code          string
	logins        int
	devices       []*apiv1.Device
	services      *apiv1.ListDeviceServicesResponse // plan 61 §10
	wireguard     *apiv1.ListWireGuardResponse      // the view of WireGuard (nil: no method WireGuard in effect)
	warnings      []string                          // the warnings of the review of Prepare
	changes       []*apiv1.GetChangeSetResponse
	nodes         *apiv1.ListNodesResponse
	users         []*apiv1.User
	groups        []*apiv1.Group
	calls         []string
	risk          apiv1.RiskClass     // of each review; default medium
	prepared      []*raftv1.Operation // the operations of the last Prepare
	submits       int                 // signed change sets
	propose       string              // if set: Submit returns this proposal (four-eyes)
	stepUps       int
	staged        int                // change sets signed before the step-up for them (question 141)
	prepBlock     chan struct{}      // Prepare waits until it is closed (plan 67 B9)
	critApprovers uint32             // the approvers of the requirement of a review (0: no requirement; question 581)
	exit          *localv1.LocalExit // the exit node of this device (plans/24); SetExit changes the selection
	decided       []string           // "approve chg_A", "reject chg_A"
	reviewed      [][]byte           // the hashes of the reviewed bodies (S-92)
	debug         *localv1.GetDebugResponse
	polls         int             // CompleteOidc calls (release 0.21)
	onPoll        func()          // runs at each CompleteOidc
	permitted     bool            // DisconnectPermitted of LocalStatus (release 0.33)
	offSince      int64           // DisconnectedMs of LocalStatus; SetConnected changes it
	approval      *apiv1.Document // the required attestation device-approval (plan 47 §7.5); nil: none
	// The answers of the agent for the attachments of the document doc_own (plan 60 §3.4); nil: no attachments.
	attach []*localv1.CheckAttachmentResponse
	// Plan 67 B4: whoBlock blocks WhoAmI (no server node answers) until it is closed; whoCalls counts the calls;
	// hostsErr is the error of Hosts.
	whoBlock chan struct{}
	whoCalls atomic.Int32
	onWho    func(context.Context) // runs at each WhoAmI
	hostsErr error
	whoErr   error // the error of WhoAmI (plan 67 B8)
	// Plan 68 §4.5, §4.6: access changes the status of LocalStatus; confirmation is the confirmation of the device at
	// the login.
	access       func(*localv1.GetStatusResponse)
	confirmation *apiv1.DeviceConfirmation
	// Plan 67 B12: the documents of LocalStatus, and the answer of Forget with the name "home" (nil: no node answers).
	docsWaiting    uint32
	docsRestricted bool
	forgot         *localv1.ForgetResponse
}

func (f *fake) ApprovalAttestation(context.Context) (*apiv1.Document, error) { return f.approval, nil }

func (f *fake) BeginOidc(_ context.Context, req *apiv1.BeginOidcLoginRequest) (*apiv1.BeginOidcLoginResponse, error) {
	f.calls = append(f.calls, fmt.Sprintf("begin oidc %s %s %v", req.GetIdp(), req.GetFlow(), req.GetStepUp()))
	return &apiv1.BeginOidcLoginResponse{Challenge: &signv1.Signed{}, UserCode: "WDJB-MJHT",
		VerificationUri: "https://idp.example.com/device", IntervalMs: 10, ExpiresMs: time.Now().Add(time.Minute).UnixMilli()}, nil
}

func (f *fake) CompleteOidc(context.Context, *apiv1.CompleteOidcLoginRequest) (bool, error) {
	f.polls++
	if f.onPoll != nil {
		f.onPoll()
	}
	if f.polls == 1 {
		return true, nil
	}
	f.logins++
	f.session = &signv1.Session{UserId: f.who.GetUserId(), ExpiresMs: now.Add(12 * time.Hour).UnixMilli(),
		StepUpUntilMs: now.Add(10 * time.Minute).UnixMilli(), Auth: []string{"oidc:corp"}}
	return false, nil
}

func (f *fake) LocalDebug(context.Context) (*localv1.GetDebugResponse, error) {
	if f.debug == nil {
		return &localv1.GetDebugResponse{}, nil
	}
	return f.debug, nil
}

func (f *fake) SetLocalDebug(_ context.Context, req *localv1.SetDebugRequest) (*localv1.GetDebugResponse, error) {
	f.debug = &localv1.GetDebugResponse{}
	if req.GetOn() {
		f.debug = &localv1.GetDebugResponse{UntilMs: now.Add(time.Duration(req.GetForMs()) * time.Millisecond).UnixMilli(),
			Scopes: []string{"logs", "metrics", "network", "state"}, Queries: []*localv1.LocalDebugQuery{{Scope: "logs",
				Debugger: "carol", TimeMs: now.UnixMilli()}}}
	}
	return f.debug, nil
}

// joinText is an MGJ1 text of a typical size (plans/13: about 400 bytes, 600 base45 characters).
var joinText = "MGJ1:" + strings.Repeat("6BFOXN*TS0BI$ZD.", 38)[:600]

func (f *fake) Invitation(context.Context) (string, error) {
	return "https://join.example.org/n/home/j", nil
}

func (f *fake) PrepareAddDevice(_ context.Context, valid time.Duration) (*apiv1.Effects, string, func(context.Context) (string, error), error) {
	if err := f.auth("add device"); err != nil {
		return nil, "", nil, err
	}
	mode := "approval"
	if canRead(f.who.GetRoles()) && f.who.GetRoles()[0] != "viewer" {
		mode = "auto"
	}
	return &apiv1.Effects{RiskClass: apiv1.RiskClass_RISK_CLASS_LOW}, mode, func(context.Context) (string, error) {
		f.submits++
		return joinText, nil
	}, nil
}

func (f *fake) JoinTexts(_ context.Context, d *admin.Decoded) map[string]string {
	out := map[string]string{}
	for _, op := range d.CS.GetOperations() {
		if t := op.GetCreateToken(); t != nil {
			out[t.GetId()] = joinText
		}
	}
	return out
}

func (f *fake) DecideReviewed(_ context.Context, id string, reviewed []byte, approve bool) (*apiv1.ApproveChangeSetResponse, error) {
	if err := f.auth("decide"); err != nil {
		return nil, err
	}
	f.reviewed = append(f.reviewed, reviewed)
	if !approve {
		f.decided = append(f.decided, "reject "+id)
		return &apiv1.ApproveChangeSetResponse{State: apiv1.ChangeSetState_CHANGE_SET_STATE_REJECTED}, nil
	}
	if time.UnixMilli(f.session.GetStepUpUntilMs()).Before(now) {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("needs a step-up"))
	}
	f.decided = append(f.decided, "approve "+id)
	return &apiv1.ApproveChangeSetResponse{State: apiv1.ChangeSetState_CHANGE_SET_STATE_APPLIED, Revision: 9}, nil
}

func (f *fake) Prepare(ctx context.Context, ops ...*raftv1.Operation) (*apiv1.Effects, Pending, error) {
	if f.prepBlock != nil { // plan 67 B9: a slow server node
		select {
		case <-f.prepBlock:
		case <-ctx.Done():
			return nil, nil, ctx.Err()
		}
	}
	if err := f.auth("prepare"); err != nil {
		return nil, nil, err
	}
	f.prepared = ops
	if p := ops[0].GetSetPolicy(); p != nil && strings.Contains(p.GetText(), "garbage") {
		return nil, nil, connect.NewError(connect.CodeInvalidArgument, errors.New("policy line 1: unknown keyword \"garbage\""))
	}
	risk := f.risk
	if risk == apiv1.RiskClass_RISK_CLASS_UNSPECIFIED {
		risk = apiv1.RiskClass_RISK_CLASS_MEDIUM
	}
	e := &apiv1.Effects{RiskClass: risk, ChangedHosts: []string{"new-phone.carol"}, Warnings: f.warnings}
	if f.critApprovers > 0 {
		e.Requirement = &raftv1.ApprovalRequirement{StepUp: "login", Approvers: f.critApprovers}
	}
	return e, fakePending{f}, nil
}

type fakePending struct{ f *fake }

func (p fakePending) Submit(context.Context) (uint64, error) {
	f := p.f
	risk := f.risk
	if risk == apiv1.RiskClass_RISK_CLASS_UNSPECIFIED {
		risk = apiv1.RiskClass_RISK_CLASS_MEDIUM
	}
	// As the FSM: medium or higher needs a valid step-up.
	if risk >= apiv1.RiskClass_RISK_CLASS_MEDIUM && time.UnixMilli(f.session.GetStepUpUntilMs()).Before(now) {
		return 0, connect.NewError(connect.CodeFailedPrecondition, errors.New("needs a step-up"))
	}
	f.submits++
	if f.propose != "" {
		return 0, &admin.ProposedError{ID: f.propose}
	}
	return 8, nil
}

func (f *fake) StepUp(ctx context.Context, password, code string) error {
	return f.StepUpFor(ctx, nil, password, code)
}

func (f *fake) StepUpFor(_ context.Context, hash []byte, password, code string) error {
	f.stepUpFor = hash
	if password != f.password || code != f.code {
		return connect.NewError(connect.CodeUnauthenticated, errors.New("wrong credentials"))
	}
	f.stepUps++
	f.session.StepUpUntilMs = now.Add(10 * time.Minute).UnixMilli()
	return nil
}

func (f *fake) WhoAmI(ctx context.Context) (*apiv1.WhoAmIResponse, error) {
	f.whoCalls.Add(1)
	if f.onWho != nil {
		f.onWho(ctx)
	}
	if f.whoErr != nil {
		return nil, f.whoErr
	}
	if f.whoBlock != nil {
		select {
		case <-f.whoBlock:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	w := proto.Clone(f.who).(*apiv1.WhoAmIResponse)
	w.Session = f.session
	return w, nil
}

func (f *fake) Login(_ context.Context, login, password, code, recovery string) error {
	f.calls = append(f.calls, "login "+login)
	if password != f.password || code != f.code || recovery != "" {
		return connect.NewError(connect.CodeUnauthenticated, errors.New("wrong credentials"))
	}
	f.logins++
	f.session = &signv1.Session{UserId: f.who.GetUserId(), ExpiresMs: now.Add(12 * time.Hour).UnixMilli(),
		StepUpUntilMs: now.Add(10 * time.Minute).UnixMilli()}
	return nil
}

func (f *fake) LocalStatus(context.Context) (*localv1.GetStatusResponse, error) {
	state := f.devState
	if state == "" {
		state = "active"
	}
	st := &localv1.GetStatusResponse{DeviceId: "dev_1", DeviceName: "laptop", NetworkName: "home",
		DeviceState: state, VerificationCode: f.devCode, NetworkFingerprint: "00112233445566778899aabbccddeeff", NebulaRunning: true,
		Certificates: []*localv1.LocalCertificate{{Kind: "operational", Addresses: []string{"10.87.0.2"},
			NotAfterMs: now.Add(30 * time.Hour).UnixMilli(), InUse: true}},
		Tunnels: []*localv1.LocalTunnel{{Name: "lighthouse", OverlayAddresses: []string{"10.87.0.1"},
			UnderlayAddress: "192.0.2.1:4242"}},
		Dns: f.dnsOrSplit(), Exit: f.exit, DisconnectPermitted: f.permitted, DisconnectedMs: f.offSince,
		DisconnectedBy: "alice", NebulaError: "connection refused", Connects: f.connects,
		DocumentsWaiting: f.docsWaiting, DocumentsRestricted: f.docsRestricted}
	if f.access != nil {
		f.access(st)
	}
	return st, nil
}

// WireGuard is the view of the WireGuard peers of the user (the gallery review M6).
func (f *fake) WireGuard(context.Context) (*apiv1.ListWireGuardResponse, error) {
	return f.wireguard, nil
}

// LoginConfirmation and RenewNow: the confirmation of this device at the login, and the renewal at once (plan 68).
func (f *fake) LoginConfirmation() *apiv1.DeviceConfirmation { return f.confirmation }

func (f *fake) RenewNow(context.Context) (bool, error) {
	f.calls = append(f.calls, "renew-now")
	return false, nil
}

func (f *fake) dnsOrSplit() *localv1.LocalDNS {
	if f.dns != nil {
		return f.dns
	}
	return &localv1.LocalDNS{Mode: "split", Zone: "home.internal", Names: 3, Listen: []string{"10.87.0.2:53"},
		Resolved: true, ResolvedDetail: "systemd-resolved sends home.internal to the stub resolver"}
}

func (f *fake) SetExit(_ context.Context, selection string) (*localv1.LocalExit, error) {
	if f.exit == nil {
		return nil, errors.New("no offer")
	}
	if selection == "off" && f.exit.GetMode() == "required" {
		return nil, errors.New("the exit mode is required")
	}
	f.exit.Selection = map[string]string{"default": ""}[selection]
	if selection != "default" {
		f.exit.Selection = selection
	}
	f.exit.Active = map[string]string{"": "eu-1", "off": ""}[f.exit.GetSelection()]
	if f.exit.Active == "" && f.exit.GetSelection() != "off" {
		f.exit.Active = f.exit.GetSelection()
	}
	return f.exit, nil
}

func (f *fake) auth(what string) error {
	f.calls = append(f.calls, what)
	if f.session == nil {
		return connect.NewError(connect.CodeUnauthenticated, errors.New("no session"))
	}
	return nil
}

func (f *fake) Hosts(context.Context) ([]*apiv1.Device, error) {
	if f.hostsErr != nil {
		return nil, f.hostsErr
	}
	return f.devices, f.auth("devices")
}

func (f *fake) DeviceServices(context.Context, bool) (*apiv1.ListDeviceServicesResponse, error) {
	return f.services, nil
}
func (f *fake) Users(context.Context) ([]*apiv1.User, error)   { return f.users, f.auth("users") }
func (f *fake) Groups(context.Context) ([]*apiv1.Group, error) { return f.groups, f.auth("groups") }
func (f *fake) Policy(context.Context) (*apiv1.GetPolicyResponse, error) {
	return &apiv1.GetPolicyResponse{Text: "allow group:eng -> group:servers port 22\n", Revision: 7}, f.auth("policy")
}
func (f *fake) AuditEvents(context.Context, time.Time) ([]*apiv1.AuditEvent, error) {
	return []*apiv1.AuditEvent{{TimeMs: now.Add(-time.Hour).UnixMilli(), Action: "alert.break_glass", Actor: "alice"}},
		f.auth("audit")
}
func (f *fake) ChangeSets(context.Context, apiv1.ChangeSetState) ([]*apiv1.GetChangeSetResponse, error) {
	return f.changes, f.auth("change sets")
}
func (f *fake) Approvals(context.Context) (*apiv1.GetApprovalsResponse, error) {
	t := fsm.FloorTable()
	return &apiv1.GetApprovalsResponse{Active: t, Enabled: true}, nil
}

func (f *fake) BackupStatus(context.Context) (*apiv1.GetBackupStatusResponse, error) {
	return &apiv1.GetBackupStatusResponse{Enabled: true, IntervalMs: 86400_000, MaxAgeMs: 172800_000, WaitingMs: 259200_000,
			Targets: []*apiv1.BackupTargetStatus{{State: "pending", PendingUntilMs: 1, PendingChangeSetId: "chg_X",
				Pending:  &raftv1.BackupTarget{Name: "offsite", Kind: "webdav", Endpoint: "https://dav.example.org/b/", AccessKey: "mg"},
				Warnings: []string{"the credentials of the nodes can delete and change the backups on this WebDAV target"}}}},
		f.auth("backups")
}
func (f *fake) Features(context.Context) (*apiv1.ListFeaturesResponse, error) {
	return &apiv1.ListFeaturesResponse{QuotaPercent: 90, ActiveDevices: 2,
		NodeFeatures:  []*apiv1.NodeFeature{{Name: "cmd/39/1", Enabled: true}, {Name: "op/60", LackingNodes: []string{"n2 (0.18.0)"}}},
		NodeVersions:  []*apiv1.VersionCount{{Version: "0.19.0", Count: 1}, {Version: "0.18.0", Count: 1}},
		AgentVersions: []*apiv1.VersionCount{{Version: "0.19.0", Count: 2}}}, f.auth("features")
}

func (f *fake) Paths(context.Context) (*apiv1.ListPathsResponse, error) {
	ms := now.UnixMilli()
	return &apiv1.ListPathsResponse{Paths: []*apiv1.LivePath{
		{From: "laptop", To: "nas", Kind: "relay", Relay: "n1", Source: "node", Reporter: "n1", SeenMs: ms - 40_000},
		{From: "phone", To: "web", Kind: "direct", Source: "device", Reporter: "n1", SeenMs: ms - 15*60_000, Stale: true},
	}}, f.auth("paths")
}

func (f *fake) Nodes(context.Context) (*apiv1.ListNodesResponse, error) {
	if f.nodes == nil {
		return &apiv1.ListNodesResponse{}, f.auth("nodes")
	}
	return f.nodes, f.auth("nodes")
}

// run feeds msg into the model, runs the commands that it returns (not the timers), and feeds their messages back.
func run(t *testing.T, m *model, msg tea.Msg) {
	t.Helper()
	queue := []tea.Msg{msg}
	for steps := 0; len(queue) > 0; steps++ {
		if steps > 100 {
			t.Fatal("too many messages")
		}
		msg, queue = queue[0], queue[1:]
		_, cmd := m.Update(msg)
		queue = append(queue, runCmd(cmd)...)
	}
}

func runCmd(cmd tea.Cmd) []tea.Msg {
	if cmd == nil {
		return nil
	}
	done := make(chan tea.Msg, 1)
	go func() { done <- cmd() }()
	select {
	case msg := <-done:
		switch msg := msg.(type) {
		case tea.BatchMsg:
			var out []tea.Msg
			for _, c := range msg {
				out = append(out, runCmd(c)...)
			}
			return out
		case refreshMsg, busyDoneMsg, loginDoneMsg, preparedMsg, submittedMsg, stagedMsg, stepUpDoneMsg, editorDoneMsg, debugSetMsg, oidcBegunMsg,
			tunnelClosedMsg, localMsg, invitedMsg, connectedMsg, forgotMsg, readDoneMsg, execDoneMsg, screenOutMsg, attachMsg:
			return []tea.Msg{msg}
		}
	case <-time.After(200 * time.Millisecond): // a timer (cursor blink)
	}
	return nil
}

func keys(t *testing.T, m *model, ks ...string) {
	t.Helper()
	for _, k := range ks {
		run(t, m, keyMsg(k))
	}
}

// keyMsg is the key event of a key name (enter, esc, tab, up, down, ctrl+<letter>) or of a typed text.
func keyMsg(k string) tea.KeyPressMsg {
	switch k {
	case "enter":
		return tea.KeyPressMsg{Code: tea.KeyEnter}
	case "esc":
		return tea.KeyPressMsg{Code: tea.KeyEscape}
	case "tab":
		return tea.KeyPressMsg{Code: tea.KeyTab}
	case "up":
		return tea.KeyPressMsg{Code: tea.KeyUp}
	case "down":
		return tea.KeyPressMsg{Code: tea.KeyDown}
	case "space":
		return tea.KeyPressMsg{Code: tea.KeySpace, Text: " "}
	}
	if c, ok := strings.CutPrefix(k, "ctrl+"); ok && len(c) == 1 {
		return tea.KeyPressMsg{Code: rune(c[0]), Mod: tea.ModCtrl}
	}
	return tea.KeyPressMsg{Code: []rune(k)[0], Text: k}
}

var ansi = regexp.MustCompile("\x1b\\[[0-9;?]*[a-zA-Z]")

func screen(m *model) string { return ansi.ReplaceAllString(m.view(), "") }

func start(t *testing.T, f *fake) *model {
	t.Helper()
	m := newModel(context.Background(), f, Options{Now: func() time.Time { return now }})
	run(t, m, tea.WindowSizeMsg{Width: 120, Height: 30})
	for _, c := range runCmd(m.Init()) {
		run(t, m, c)
	}
	return m
}

func wantScreen(t *testing.T, m *model, parts ...string) {
	t.Helper()
	s := screen(m)
	for _, p := range parts {
		if !strings.Contains(s, p) {
			t.Fatalf("screen without %q:\n%s", p, s)
		}
	}
}

func dontWantScreen(t *testing.T, m *model, parts ...string) {
	t.Helper()
	s := screen(m)
	for _, p := range parts {
		if strings.Contains(s, p) {
			t.Fatalf("screen with %q:\n%s", p, s)
		}
	}
}

func proposal(t *testing.T, id, author string, risk apiv1.RiskClass, approvers ...string) *apiv1.GetChangeSetResponse {
	t.Helper()
	body, _ := proto.Marshal(&raftv1.ChangeSet{Id: id, AuthorUserId: author, ExpiresMs: now.Add(48 * time.Hour).UnixMilli(),
		Operations: []*raftv1.Operation{{Op: &raftv1.Operation_SetUserState{SetUserState: &raftv1.SetUserState{
			UserId: "usr_carol", State: "disabled"}}}}})
	g := &apiv1.GetChangeSetResponse{ChangeSet: &signv1.Signed{Body: body},
		State:   apiv1.ChangeSetState_CHANGE_SET_STATE_PROPOSED,
		Effects: &apiv1.Effects{RiskClass: risk, ReachabilityDiff: []string{"- laptop.carol -> server port 22"}}}
	for _, a := range approvers {
		b, _ := proto.Marshal(&raftv1.Approval{UserId: a, Decision: raftv1.Approval_DECISION_APPROVE})
		g.Approvals = append(g.Approvals, &signv1.Signed{Body: b})
	}
	return g
}

func adminFake(t *testing.T) *fake {
	return &fake{
		who:      &apiv1.WhoAmIResponse{UserId: "usr_bob", Login: "bob", Roles: []string{"admin"}, HasCredentials: true},
		password: "a long password", code: "123456",
		devices: []*apiv1.Device{
			{Name: "new-phone", State: apiv1.DeviceState_DEVICE_STATE_PENDING, Owner: "carol", VerificationCode: "4711"},
			{Name: "laptop", State: apiv1.DeviceState_DEVICE_STATE_ACTIVE, Owner: "bob", Ip4: "10.87.0.2",
				OperationalNotAfterMs: now.Add(30 * time.Hour).UnixMilli(), LastSeenMs: now.UnixMilli(), SeenVia: []string{"n1"}},
			{Name: "server", State: apiv1.DeviceState_DEVICE_STATE_ACTIVE, Owner: "bob", Ip4: "10.87.0.1",
				OperationalNotAfterMs: now.Add(5 * time.Hour).UnixMilli()},
			{Name: "old-tablet", State: apiv1.DeviceState_DEVICE_STATE_REVOKED, Owner: "bob"},
		},
		changes: []*apiv1.GetChangeSetResponse{
			proposal(t, "chg_A", "usr_alice", apiv1.RiskClass_RISK_CLASS_HIGH, "usr_alice"),
			proposal(t, "chg_B", "usr_bob", apiv1.RiskClass_RISK_CLASS_CRITICAL, "usr_bob"),
		},
		users: []*apiv1.User{{Id: "usr_alice", Login: "alice", State: "active", Roles: []string{"owner"}},
			{Id: "usr_bob", Login: "bob", State: "active", Roles: []string{"admin"}}},
	}
}

// TestUserWithoutRole: a user without a role sees only the client view, without a login form, and the TUI asks the
// API for nothing but the identity (plans/20).
func TestUserWithoutRole(t *testing.T) {
	f := &fake{who: &apiv1.WhoAmIResponse{UserId: "usr_carol", Login: "carol", HasCredentials: true}}
	m := start(t, f)
	wantScreen(t, m, "carol (no role)", "1 This device", "laptop (dev_1)", "network home", "operational",
		"in use", "lighthouse", "192.0.2.1:4242", "running, 1 tunnel", "split, zone home.internal, 3 names",
		"stub resolver on 10.87.0.2:53", "systemd-resolved sends home.internal to the stub resolver")
	dontWantScreen(t, m, "2 Devices", "Log in as", "pending")
	keys(t, m, "2")
	wantScreen(t, m, "laptop (dev_1)")
	keys(t, m, "tab") // the settings of this device (plan 55 §4): no API call
	wantScreen(t, m, "[Settings]", "dns.mode")
	if len(f.calls) != 0 {
		t.Errorf("API calls without a read role: %v", f.calls)
	}
}

// TestLoginAndBadge: an admin without a session gets the login form; after the login, the badge shows the pending
// device and the proposal of another author (question 80), and the views have data.
func TestLoginAndBadge(t *testing.T) {
	f := adminFake(t)
	m := start(t, f)
	wantScreen(t, m, "Log in as bob", "Password:", "TOTP code:")
	// A wrong code: an error, and the form stays.
	keys(t, m, "a long password", "enter", "000000", "enter")
	wantScreen(t, m, "wrong credentials", "Log in as bob")
	if strings.Contains(screen(m), "a long password") {
		t.Fatal("the password is visible")
	}
	keys(t, m, "123456", "enter")
	if f.logins != 1 {
		t.Fatalf("%d logins", f.logins)
	}
	m.w = 160 // the names of the numbered tabs; the key screens short (plan 55 §4)
	wantScreen(t, m, "bob (admin)", "session 12h0m · step-up 10m", "● 1 waiting device · 1 proposal", "8 Changes", "9 Features",
		" Mon ", " Set ")
	m.w = 120 // a common terminal: the inactive numbered tabs keep the start of their names
	wantScreen(t, m, "2 Devi", "8 Chan", "9 Feat", " Mon ", " Set ")
	m.w = 160
	// Release 0.19 (plan 33): the versions and the feature gate.
	keys(t, m, "9")
	wantScreen(t, m, "server nodes: 0.19.0 ×1, 0.18.0 ×1", "agents: 0.19.0 ×2", "enabled  cmd/39/1",
		"waits    op/60 (lacking: n2 (0.18.0))", "none in this release")
	// Release 0.37 (plan 44 §3.10): the backups and the notice of a target that waits.
	wantScreen(t, m, "BACKUPS", "Automatic backups: on (interval 24 h", "Target offsite (webdav https://dav.example.org/b/",
		"NOTICE: a change waits until", "Warning: the credentials of the nodes can delete")
	// Plan 67 B1 (TUI-01): the approval requirements of plan 50 are in Features, as in the CLI and the web GUI.
	wantScreen(t, m, "APPROVALS", "magrathea admin approval")
	// Release 0.27 (plan 34, level 4): the live paths, the key 0.
	wantScreen(t, m, "0 Paths")
	keys(t, m, "0")
	wantScreen(t, m, "FROM", "SOURCE", "via n1", "node n1", "device, not verified", "40s", "15m, stale")
	keys(t, m, "/", "phone", "enter")
	dontWantScreen(t, m, "via n1")
	keys(t, m, "esc")
	keys(t, m, "1")

	keys(t, m, "2")
	wantScreen(t, m, "NAME", "new-phone", "pending", "4711", "laptop", "10.87.0.2", "SEEN", "online via n1")
	keys(t, m, "/")
	run(t, m, tea.PasteMsg{Content: "lap"}) // a paste is not a key event
	keys(t, m, "enter")
	wantScreen(t, m, "laptop")
	dontWantScreen(t, m, "new-phone")
	keys(t, m, "esc")
	wantScreen(t, m, "new-phone")
	// Release 0.27: the state filter; the revoked devices are hidden by default.
	wantScreen(t, m, "1 revoked hidden (s: next state)", "state: current")
	dontWantScreen(t, m, "old-tablet")
	keys(t, m, "s")
	wantScreen(t, m, "new-phone", "3 hidden by state waiting")
	dontWantScreen(t, m, "laptop")
	keys(t, m, "s")
	wantScreen(t, m, "old-tablet")
	dontWantScreen(t, m, "new-phone")
	keys(t, m, "s") // release 0.47: the proxies of the Kubernetes Services (none here)
	wantScreen(t, m, "hidden by state service")
	dontWantScreen(t, m, "laptop")
	keys(t, m, "s")
	wantScreen(t, m, "old-tablet", "new-phone", "laptop")
	keys(t, m, "s")
	dontWantScreen(t, m, "old-tablet")

	// Certificates: the earliest end first.
	keys(t, m, "6")
	s := screen(m)
	if strings.Index(s, "server") > strings.Index(s, "laptop") || !strings.Contains(s, "5h0m") {
		t.Fatalf("certificates:\n%s", s)
	}

	// Changes: the proposal of Alice waits for Bob, his own does not; the details show the review.
	keys(t, m, "8")
	wantScreen(t, m, "› chg_A  ▲ HIGH      alice   -", "waits for you", "chg_B  ◆ CRITICAL  bob")
	keys(t, m, "enter")
	wantScreen(t, m, "Change set chg_A", "By alice; 1 operation", "Review: risk high", "- laptop.carol -> server port 22",
		`"setUserState"`, `"usr_carol"`, "alice approve") // protojson varies the spaces on purpose
	keys(t, m, "esc", "5")
	wantScreen(t, m, "# revision 7", "allow group:eng")
	keys(t, m, "7")
	wantScreen(t, m, "alert.break_glass", "alice")
}

// TestSkipLogin: esc closes the login form; the admin views say how to log in, and L opens the form again.
func TestSkipLogin(t *testing.T) {
	f := adminFake(t)
	m := start(t, f)
	keys(t, m, "esc")
	wantScreen(t, m, "not logged in (L)", "laptop (dev_1)")
	keys(t, m, "2")
	wantScreen(t, m, "Not logged in. Press L to log in.")
	keys(t, m, "L")
	wantScreen(t, m, "Log in as bob")
}

// TestExpiredSession: the server refuses the session; the TUI shows the error and the login form.
func TestExpiredSession(t *testing.T) {
	f := adminFake(t)
	f.session = &signv1.Session{UserId: "usr_bob", ExpiresMs: now.Add(time.Hour).UnixMilli()}
	m := start(t, f)
	wantScreen(t, m, "session 1h0m", "1 waiting device")
	f.session = nil
	f.who.Session = nil
	// The session file still has the old session: WhoAmI reports it, the server refuses it.
	f.who = proto.Clone(f.who).(*apiv1.WhoAmIResponse)
	expired := &signv1.Session{UserId: "usr_bob", ExpiresMs: now.Add(-time.Minute).UnixMilli()}
	m.b = &staleSession{f, expired}
	keys(t, m, "r")
	wantScreen(t, m, "Log in as bob", "unauthenticated")
}

// staleSession reports a session that the server does not accept.
type staleSession struct {
	*fake
	s *signv1.Session
}

func (s *staleSession) WhoAmI(ctx context.Context) (*apiv1.WhoAmIResponse, error) {
	w, err := s.fake.WhoAmI(ctx)
	w.Session = s.s
	return w, err
}

func TestShort(t *testing.T) {
	for d, want := range map[time.Duration]string{-time.Second: "expired", 30 * time.Second: "30s",
		5 * time.Minute: "5m", 90 * time.Minute: "1h30m", 50 * time.Hour: "2d2h"} {
		if got := short(d); got != want {
			t.Errorf("short(%v) = %q, want %q", d, got, want)
		}
	}
}

// TestApproveWithAttestation (plan 55 §5): with a required attestation device-approval, the TUI asks for the
// verification code and sends it with the hash of the attestation; else the state machine refuses the approval.
func TestApproveWithAttestation(t *testing.T) {
	f := adminFake(t)
	f.approval = &apiv1.Document{Title: "I compared the verification code with the person", Hash: []byte("hash-v1")}
	m := loggedIn(t, f)
	keys(t, m, "2", "a")
	wantScreen(t, m, "Verification code of new-phone", "4711")
	keys(t, m, "4", "7", "1", "1", "enter")
	op := f.prepared[0].GetApproveDevice()
	if op == nil || string(op.GetAttestationHash()) != "hash-v1" || op.GetVerificationCode() != "4711" {
		t.Fatalf("operations %v", f.prepared)
	}
	wantScreen(t, m, "Approve device new-phone", "Apply this change? y yes · n no")
}

func loggedIn(t *testing.T, f *fake) *model {
	t.Helper()
	m := start(t, f)
	keys(t, m, f.password, "enter", f.code, "enter")
	if f.logins != 1 {
		t.Fatalf("%d logins", f.logins)
	}
	return m
}

// TestDeviceActions: approve with the review and the verification code; the step-up in the TUI when it is not
// valid; cancel; reject a pending device; rename (plans/20, step 0.3b).
func TestDeviceActions(t *testing.T) {
	f := adminFake(t)
	m := loggedIn(t, f)
	keys(t, m, "2")
	wantScreen(t, m, "a approve   x reject   R revoke   n rename")

	// Approve new-phone (the first row): the review, then y; the step-up of the login is valid.
	keys(t, m, "a")
	wantScreen(t, m, "Approve device new-phone", "Review: risk medium", "NEW CONFIGURATION  1 host", "new-phone.carol",
		"verification code with the code on the device: 4711", "Apply this change? y yes · n no")
	if op := f.prepared[0].GetApproveDevice(); op == nil {
		t.Fatalf("operations %v", f.prepared)
	}
	keys(t, m, "y")
	wantScreen(t, m, "Approve device new-phone: applied, revision 8.")
	if f.submits != 1 || f.stepUps != 0 {
		t.Fatalf("%d submits, %d step-ups", f.submits, f.stepUps)
	}

	// The step-up expired: y asks for it; a wrong code keeps the form; then the change is applied.
	f.session.StepUpUntilMs = 0
	keys(t, m, "r", "x")
	wantScreen(t, m, "Reject device new-phone", "A rejection revokes the device", "asks for the step-up")
	if op := f.prepared[0].GetSetDeviceState(); op.GetState() != "revoked" {
		t.Fatalf("operations %v", f.prepared)
	}
	keys(t, m, "y")
	wantScreen(t, m, "Step-up for bob", "Password:")
	keys(t, m, f.password, "enter", "000000", "enter")
	wantScreen(t, m, "wrong credentials")
	keys(t, m, "123456", "enter")
	wantScreen(t, m, "Reject device new-phone: applied, revision 8.")
	if f.submits != 2 || f.stepUps != 1 {
		t.Fatalf("%d submits, %d step-ups", f.submits, f.stepUps)
	}

	// n cancels: nothing is signed.
	keys(t, m, "j", "R")
	wantScreen(t, m, "Revoke device laptop", "can not be rolled back")
	keys(t, m, "n")
	wantScreen(t, m, "Cancelled; nothing changed.")
	if f.submits != 2 {
		t.Fatalf("%d submits after a cancel", f.submits)
	}

	// Rename laptop.
	keys(t, m, "n")
	wantScreen(t, m, "New name of laptop", "laptop")
	keys(t, m, "ctrl+u", "work-laptop", "enter")
	wantScreen(t, m, "Rename device laptop to work-laptop")
	if op := f.prepared[0].GetRenameDevice(); op.GetName() != "work-laptop" {
		t.Fatalf("operations %v", f.prepared)
	}
	keys(t, m, "y")
	wantScreen(t, m, "applied, revision 8")

	// Approve is only for devices that wait.
	keys(t, m, "a")
	wantScreen(t, m, "laptop does not wait for an approval.")
}

// TestUserActionProposed: a high change with a second admin becomes a proposal (four-eyes).
func TestUserActionProposed(t *testing.T) {
	f := adminFake(t)
	f.risk, f.propose = apiv1.RiskClass_RISK_CLASS_HIGH, "chg_X"
	m := loggedIn(t, f)
	keys(t, m, "3")
	wantScreen(t, m, "d disable   e enable   R remove", "alice")
	keys(t, m, "d")
	wantScreen(t, m, "Disable user alice", "Review: risk high")
	keys(t, m, "y")
	wantScreen(t, m, "Disable user alice: proposed as chg_X; it waits for a second approval.")
	keys(t, m, "e")
	wantScreen(t, m, "alice is active already.")
	// The removal (question 176): the review with the note, then RemoveUser.
	keys(t, m, "R")
	wantScreen(t, m, "Remove user alice", "The devices and open tokens")
	if op := f.prepared[0].GetRemoveUser(); op == nil {
		t.Fatalf("remove: %v", f.prepared)
	}
}

// TestNoActionWithoutSession: without a session, the action keys do nothing.
func TestNoActionWithoutSession(t *testing.T) {
	f := adminFake(t)
	m := start(t, f)
	keys(t, m, "esc", "2", "a", "R")
	if f.prepared != nil || strings.Contains(screen(m), "Review") {
		t.Fatalf("an action without a session:\n%s", screen(m))
	}
}

// TestDecideProposals: approve a proposal of another admin with the review (step-up valid), reject one without a
// step-up; the own proposal can not be decided again (plans/20, step 0.3c).
func TestDecideProposals(t *testing.T) {
	f := adminFake(t)
	m := loggedIn(t, f)
	keys(t, m, "8")
	wantScreen(t, m, "a approve   x reject")
	keys(t, m, "a")
	wantScreen(t, m, "Approve change set chg_A", "By alice; 1 operation", "Review: risk high",
		"- laptop.carol -> server port 22", "Approve this change set? y yes · n no")
	keys(t, m, "y")
	wantScreen(t, m, "Approve change set chg_A: applied, revision 9.")

	f.session.StepUpUntilMs = 0
	keys(t, m, "r", "x")
	// The rejection of a high proposal of another user needs a step-up (F17 of the security review).
	wantScreen(t, m, "Reject change set chg_A", "Reject this change set? y yes (asks for the step-up")
	keys(t, m, "y")
	wantScreen(t, m, "Step-up for bob", "Password:")
	keys(t, m, f.password, "enter", "123456", "enter")
	wantScreen(t, m, "Reject change set chg_A: rejected.")
	if strings.Join(f.decided, ",") != "approve chg_A,reject chg_A" || f.stepUps != 1 {
		t.Fatalf("decisions %v, %d step-ups", f.decided, f.stepUps)
	}
	// S-92: each decision names the body of the review.
	for i, h := range f.reviewed {
		if len(h) != 32 {
			t.Fatalf("decision %d without the hash of the review: %x", i, h)
		}
	}

	// The own proposal: the message tells how to withdraw it.
	keys(t, m, "j", "a")
	wantScreen(t, m, "You are the author of chg_B. To withdraw it: magrathea change reject chg_B")
}

// TestPolicyEdit: the policy goes into a file of mode 0600 for the editor; a rejected text can be edited again; an
// accepted text shows the review; the file is removed at the end.
func TestPolicyEdit(t *testing.T) {
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	t.Setenv("HOME", t.TempDir()) // macOS: the cache folder is in HOME (Library/Caches), not in XDG_CACHE_HOME
	f := adminFake(t)
	m := loggedIn(t, f)
	var texts = []string{"garbage\n", "allow from group:eng to group:servers tcp/22, tcp/443\n"}
	var path string
	m.o.RunEditor = func(p string) tea.Cmd {
		path = p
		st, err := os.Stat(p)
		if err != nil || (testplatform.UnixModes() && st.Mode().Perm() != 0o600) {
			t.Fatalf("file for the editor: %v %v", st, err)
		}
		old, _ := os.ReadFile(p)
		if len(texts) == 0 {
			return func() tea.Msg { return editorDoneMsg{} } // no change
		}
		if len(texts) == 2 && string(old) != "allow group:eng -> group:servers port 22\n" {
			t.Fatalf("the editor got %q", old)
		}
		if err := os.WriteFile(p, []byte(texts[0]), 0o600); err != nil {
			t.Fatal(err)
		}
		texts = texts[1:]
		return func() tea.Msg { return editorDoneMsg{} }
	}
	keys(t, m, "5")
	wantScreen(t, m, "e edit in $EDITOR")
	keys(t, m, "e")
	wantScreen(t, m, "The policy was not accepted:", `unknown keyword "garbage"`, "e edit again")
	keys(t, m, "e")
	wantScreen(t, m, "Set the policy", "Review: risk medium")
	if p := f.prepared[0].GetSetPolicy(); !strings.Contains(p.GetText(), "tcp/443") {
		t.Fatalf("operations %v", f.prepared)
	}
	keys(t, m, "y")
	wantScreen(t, m, "Set the policy: applied, revision 8.")
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("the temporary file stays: %v", err)
	}
	// After the edit, the keys work again (the VM test tui: 1 and : were ignored).
	m.o.Commands = testCommands
	keys(t, m, "1", ":")
	wantScreen(t, m, "Commands", "3 of 3")
	keys(t, m, "esc", "5")

	// No change in the editor: nothing to do.
	keys(t, m, "e")
	wantScreen(t, m, "The policy did not change.")
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("the temporary file stays: %v", err)
	}
}

// TestAddDevice (question 85): a user without a role logs in for "add device", sees the review (low, no step-up),
// then the QR code and the text; w writes the join file with mode 0600.
func TestAddDevice(t *testing.T) {
	t.Chdir(t.TempDir())
	f := &fake{who: &apiv1.WhoAmIResponse{UserId: "usr_carol", Login: "carol", HasCredentials: true},
		password: "a long password", code: "123456"}
	m := start(t, f)
	wantScreen(t, m, "a add device")
	keys(t, m, "a")
	wantScreen(t, m, "Log in as carol", `"Add device" needs a login.`)
	keys(t, m, f.password, "enter", f.code, "enter")
	keys(t, m, "a")
	wantScreen(t, m, "Add a device: a token for one new device of carol, valid 24 hours", "Review: risk low",
		"waits until an admin approves it (mode approval)", "Apply this change? y yes · n no")
	keys(t, m, "y")
	if f.submits != 1 {
		t.Fatalf("%d submits", f.submits)
	}
	// 30 lines are not enough for the QR code: a message, and the text.
	wantScreen(t, m, "The QR code needs", "Make the terminal larger", joinText[:100], "waits until an admin approves it")
	run(t, m, tea.WindowSizeMsg{Width: 120, Height: 60})
	wantScreen(t, m, "█▀", joinText[100:200])
	dontWantScreen(t, m, "The QR code needs")
	keys(t, m, "w")
	files, _ := filepath.Glob("add-device-*.mgjoin")
	if len(files) != 1 {
		t.Fatalf("join files %v", files)
	}
	b, err := os.ReadFile(files[0])
	st, _ := os.Stat(files[0])
	if err != nil || string(b) != joinText+"\n" || (testplatform.UnixModes() && st.Mode().Perm() != 0o600) {
		t.Fatalf("join file %q %v %v", b, st.Mode(), err)
	}
	wantScreen(t, m, "Join file: ")
	// S-326 (SR-2026-12-14): the file is new; a link with the name does not send the token to another file.
	if err := os.Remove(files[0]); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("victim", files[0]); err != nil {
		t.Fatal(err)
	}
	keys(t, m, "w")
	if _, err := os.Lstat("victim"); err == nil {
		t.Fatal("the join file followed a link")
	}
	keys(t, m, "esc")
	wantScreen(t, m, "Token created.", "1 This device")
}

// TestQRSize: the QR code of a typical MGJ1 text fits on 80 columns (plans/13, plans/20).
func TestQRSize(t *testing.T) {
	lines, err := qrLines(joinText)
	if err != nil {
		t.Fatal(err)
	}
	w := len([]rune(lines[0]))
	t.Logf("QR code of %d characters: %d columns, %d lines", len(joinText), w, len(lines))
	if w > 80 || len(lines) > 42 {
		t.Errorf("QR code %d columns, %d lines", w, len(lines))
	}
}

// TestQRRendering: the half blocks give back the modules of the code, with a light quiet zone.
func TestQRRendering(t *testing.T) {
	lines, err := qrLines(joinText)
	if err != nil {
		t.Fatal(err)
	}
	c, err := qr.Encode(joinText, qr.L)
	if err != nil {
		t.Fatal(err)
	}
	const quiet = 2
	for row, l := range lines {
		for col, r := range []rune(l) {
			x, y := col-quiet, 2*row-quiet
			top := r == '█' || r == '▀'
			bottom := r == '█' || r == '▄'
			if top != !c.Black(x, y) {
				t.Fatalf("module (%d,%d): light %v", x, y, top)
			}
			if y+1 < c.Size+quiet && bottom != !c.Black(x, y+1) {
				t.Fatalf("module (%d,%d): light %v", x, y+1, bottom)
			}
		}
	}
}

// TestApproveTokenProposal: the approval of an MCP proposal with a join token shows the join text (plans/22).
func TestApproveTokenProposal(t *testing.T) {
	f := adminFake(t)
	body, _ := proto.Marshal(&raftv1.ChangeSet{Id: "chg_T", AuthorUserId: "usr_bob", Origin: "mcp: Claude Code",
		ExpiresMs: now.Add(48 * time.Hour).UnixMilli(), Operations: []*raftv1.Operation{{Op: &raftv1.Operation_CreateToken{
			CreateToken: &raftv1.CreateToken{Id: "tok_X", Kind: "user", UserId: "usr_bob", ApprovalMode: "auto", MaxUses: 1}}}}})
	f.changes = []*apiv1.GetChangeSetResponse{{ChangeSet: &signv1.Signed{Body: body},
		State: apiv1.ChangeSetState_CHANGE_SET_STATE_PROPOSED, Effects: &apiv1.Effects{RiskClass: apiv1.RiskClass_RISK_CLASS_LOW}}}
	m := loggedIn(t, f)
	run(t, m, tea.WindowSizeMsg{Width: 120, Height: 60})
	keys(t, m, "8")
	wantScreen(t, m, "chg_T", "mcp: Claude Code", "waits for you")
	keys(t, m, "enter")
	wantScreen(t, m, `from "mcp: Claude Code" (set by the client, not verified)`)
	// F31: the approval of an MCP proposal needs a step-up for this change set, also for the risk low.
	keys(t, m, "esc", "a")
	wantScreen(t, m, "asks for the step-up")
	keys(t, m, "y")
	wantScreen(t, m, "Step-up for bob", "Password:")
	keys(t, m, f.password, "enter", f.code, "enter")
	wantScreen(t, m, "Add a device", "█", joinText[:50])
	if h := sha256.Sum256(body); !bytes.Equal(f.stepUpFor, h[:]) {
		t.Fatalf("the step-up for %x, want %x", f.stepUpFor, h)
	}
}

// TestBadgeRecommendation (question 98): the badge shows the recommendation of the voter management.
func TestBadgeRecommendation(t *testing.T) {
	f := adminFake(t)
	f.session = &signv1.Session{UserId: "usr_bob", ExpiresMs: now.Add(12 * time.Hour).UnixMilli()}
	f.devices, f.changes = nil, nil
	f.nodes = &apiv1.ListNodesResponse{Recommendation: &apiv1.VoterRecommendation{Promote: "n3", Reason: "2 voters, target 3"}}
	m := start(t, f)
	wantScreen(t, m, "● promote node n3")
}

// TestRecommendEachChange (S-03 of the review of 2026-11-29): an admin sees the recommendation of the step-up for each
// change set on This device.
func TestRecommendEachChange(t *testing.T) {
	f := adminFake(t)
	f.who.RecommendEachChange = true
	m := loggedIn(t, f)
	keys(t, m, "1", "pgdown") // the recommendations are in a box at the end of the view
	wantScreen(t, m, "Recommendation", "two or more owners and admins")
}

// TestExitNode (plans/24, question 104): the view This device shows the exit node; e selects the next one: the
// default, the offered exit nodes, off. x (reject in the lists) does not change it (question 430).
func TestExitNode(t *testing.T) {
	f := &fake{who: &apiv1.WhoAmIResponse{DeviceId: "dev_1"}, exit: &localv1.LocalExit{Mode: "default-on",
		ExitNodes: []string{"eu-1", "us-1"}, Active: "eu-1"}}
	m := start(t, f)
	wantScreen(t, m, "EXIT NODE", "in use:   eu-1", "offered:  eu-1, us-1 (mode default-on, selection default)",
		"e select the exit node")
	keys(t, m, "x")
	if sel := f.exit.GetSelection(); sel != "" {
		t.Fatalf("x changed the exit node: %q", sel)
	}
	wantScreen(t, m, "e selects the exit node.")
	// Plan 67 B23: e opens a list (TestExitChoice); the last choice is off.
	keys(t, m, "e", "j", "j", "j", "enter")
	if sel := f.exit.GetSelection(); sel != "off" {
		t.Fatalf("selection %q, want off", sel)
	}
	f.exit = &localv1.LocalExit{Mode: "required", ExitNodes: []string{"eu-1"}, Active: "eu-1", KillSwitch: true}
	keys(t, m, "r")
	wantScreen(t, m, "kill switch on")
}

// TestS266KillSwitchFirewallOff (SR-2026-12-12): with the firewall mode off, Magrathea does not enforce the kill
// switch; the TUI says so, as the CLI and the web GUI (S-248). Before the fix it said "kill switch on".
func TestS266KillSwitchFirewallOff(t *testing.T) {
	f := &fake{who: &apiv1.WhoAmIResponse{DeviceId: "dev_1"}, exit: &localv1.LocalExit{Mode: "required",
		ExitNodes: []string{"eu-1"}, Active: "eu-1", KillSwitch: true, FirewallMode: "off"}}
	m := start(t, f)
	wantScreen(t, m, "EXIT NODE", "kill switch not enforced by Magrathea")
	dontWantScreen(t, m, "kill switch on")
}

// TestDebugMode (release 0.17): D turns the debug session of this device on (4 hours) and off; the view shows it
// and the queries.
func TestDebugMode(t *testing.T) {
	f := &fake{who: &apiv1.WhoAmIResponse{DeviceId: "dev_1"}}
	m := start(t, f)
	wantScreen(t, m, "DEBUG MODE", "off (D: on for 4 hours", "D debug mode")
	// On asks first (question 430); n changes nothing.
	keys(t, m, "D")
	// S-467: the question names the data of each scope (the local networks, the lines of Nebula).
	wantScreen(t, m, "Turn on the debug mode for 4 hours?", "A debugger can read all scopes", "local", "Nebula", "y yes")
	if f.debug.GetUntilMs() != 0 {
		t.Fatal("D turned the debug mode on without the question")
	}
	keys(t, m, "n")
	wantScreen(t, m, "Debug mode: nothing changed.")
	if f.debug.GetUntilMs() != 0 {
		t.Fatal("n turned the debug mode on")
	}
	keys(t, m, "D", "y")
	wantScreen(t, m, "Debug mode: on for 4 hours, all scopes", "scopes logs, metrics, network, state", "carol")
	keys(t, m, "D")
	if f.debug.GetUntilMs() != 0 {
		t.Error("the second D did not turn it off")
	}
}

// TestLoginEcho: the TOTP code is visible in the login form (valid once, for 30 s); the password and a recovery
// code are not.
func TestLoginEcho(t *testing.T) {
	f := newLoginForm("alice", nil)
	if f.fields[0].EchoMode != textinput.EchoPassword || f.fields[1].EchoMode != textinput.EchoNormal {
		t.Errorf("echo: password %v, code %v", f.fields[0].EchoMode, f.fields[1].EchoMode)
	}
	m := newModel(context.Background(), &fake{who: &apiv1.WhoAmIResponse{}}, Options{Now: func() time.Time { return now }})
	m.formKey(f, keyMsg("ctrl+r"))
	if !f.recovery || f.fields[1].EchoMode != textinput.EchoPassword {
		t.Errorf("recovery code visible: %v %v", f.recovery, f.fields[1].EchoMode)
	}
}

// TestServerNodeRow (plan 26): the device tab shows a server node as a host; the device actions refuse it.
func TestServerNodeRow(t *testing.T) {
	f := adminFake(t)
	f.devices = append(f.devices, &apiv1.Device{Name: "n1", Id: "nod_1", State: apiv1.DeviceState_DEVICE_STATE_ACTIVE,
		Owner: "server node", Ip4: "10.87.0.1", ServerNode: true, Groups: []string{"mg:member"}})
	f.groups = []*apiv1.Group{{Id: "grp_web", Name: "web"}, {Id: "grp_backup", Name: "backup"}}
	m := loggedIn(t, f)
	keys(t, m, "2")
	wantScreen(t, m, "active, server node")
	keys(t, m, "j", "j", "j", "R")
	wantScreen(t, m, "n1 is a server node, not a device")
	if len(f.prepared) != 0 {
		t.Fatalf("operations for a server node: %v", f.prepared)
	}
	// m: the groups of the node (the IDs from the group list; not mg:member); an unknown group changes nothing.
	keys(t, m, "m")
	wantScreen(t, m, "Groups of the server node n1")
	keys(t, m, "ctrl+u", "web nope", "enter")
	wantScreen(t, m, "No group nope; nothing changed.")
	keys(t, m, "m", "ctrl+u", "web backup", "enter")
	wantScreen(t, m, "Groups of the server node n1", "Apply this change?")
	if op := f.prepared[0].GetSetNodeGroups(); op.GetNodeId() != "nod_1" || strings.Join(op.GetGroupIds(), ",") != "grp_web,grp_backup" {
		t.Fatalf("operations %v", f.prepared)
	}
	keys(t, m, "n")
	// o: strict outbound.
	keys(t, m, "o", "ctrl+u", "off", "enter")
	if op := f.prepared[0].GetSetNodeStrictOutbound(); op.GetNodeId() != "nod_1" || op.GetStrict() {
		t.Fatalf("operations %v", f.prepared)
	}
}

// TestGroupUsers (plan 26): u in the group tab sets the users of a group; the device members stay.
func TestGroupUsers(t *testing.T) {
	f := adminFake(t)
	f.devices[1].Id = "dev_laptop"
	f.groups = []*apiv1.Group{{Id: "grp_admins", Name: "admins", Users: []string{"alice"}, Devices: []string{"laptop"}}}
	m := loggedIn(t, f)
	keys(t, m, "4")
	wantScreen(t, m, "u users")
	keys(t, m, "u")
	wantScreen(t, m, "Users of the group admins", "alice")
	keys(t, m, "ctrl+u", "alice bob", "enter")
	op := f.prepared[0].GetSetGroupMembers()
	if op.GetGroupId() != "grp_admins" || strings.Join(op.GetUserIds(), ",") != "usr_alice,usr_bob" ||
		strings.Join(op.GetDeviceIds(), ",") != "dev_laptop" {
		t.Fatalf("operations %v", f.prepared)
	}
}

// TestPasskeyOnlyCritical: under auth.step_up.critical webauthn, a critical change needs a passkey in the
// approval (F21, question 150); the TUI has no passkeys: it names the web GUI and submits nothing, also after a
// passkey login.
func TestPasskeyOnlyCritical(t *testing.T) {
	f := adminFake(t)
	f.who.StepUpCritical = "webauthn"
	f.risk = apiv1.RiskClass_RISK_CLASS_CRITICAL
	m := loggedIn(t, f)
	keys(t, m, "2", "j", "R")
	wantScreen(t, m, "Revoke device laptop", "Review: risk critical")
	keys(t, m, "y")
	wantScreen(t, m, "needs a passkey in the approval", "approve it in magrathea gui")
	f.session.StepUpAuth = []string{"webauthn"} // a passkey login is not enough
	keys(t, m, "y")
	wantScreen(t, m, "approve it in magrathea gui")
	if f.submits != 0 || f.stepUps != 0 {
		t.Fatalf("%d submits, %d step-ups", f.submits, f.stepUps)
	}
}

// TestOidcDeviceLogin (release 0.21, plan 32): the login form offers the IdPs; ctrl+o begins the device grant, the
// form shows the user code and polls until the IdP confirms it.
func TestOidcDeviceLogin(t *testing.T) {
	f := adminFake(t)
	f.who.Idps = []string{"corp", "lab"}
	m := start(t, f)
	wantScreen(t, m, "Log in as bob", "ctrl+o: log in with corp", "ctrl+n: the next IdP")
	run(t, m, keyMsg("ctrl+n"))
	wantScreen(t, m, "ctrl+o: log in with lab")
	var shown string
	f.onPoll = func() {
		if shown == "" {
			shown = screen(m)
		}
	}
	run(t, m, keyMsg("ctrl+o"))
	if !strings.Contains(shown, "Open https://idp.example.com/device in a browser and type the code WDJB-MJHT") {
		t.Errorf("the screen during the device grant:\n%s", shown)
	}
	if f.logins != 1 || f.polls != 2 || !slices.Contains(f.calls, "begin oidc lab device false") {
		t.Fatalf("logins %d, polls %d, calls %v", f.logins, f.polls, f.calls)
	}
	wantScreen(t, m, "bob (admin)")
}

// TestReadOnlyDevice (release 0.27, bug report of 2026-12-01): a login on a device of another user can only read.
// The header says so, and each action gives the reason instead of a review.
func TestReadOnlyDevice(t *testing.T) {
	f := adminFake(t)
	f.who.ReadOnlyReason = "this device belongs to dana: a change of bob needs an active device of bob"
	m := loggedIn(t, f)
	wantScreen(t, m, "· read only")
	keys(t, m, "2", "a")
	wantScreen(t, m, "Read only: this device belongs to dana")
	keys(t, m, "4", "e")
	wantScreen(t, m, "Read only: this device belongs to dana")
	keys(t, m, "1", "a")
	wantScreen(t, m, "Read only: this device belongs to dana")
	if len(f.prepared) != 0 {
		t.Fatalf("operations on a read-only device: %v", f.prepared)
	}
}

// TestIdleServiceDevice (release 0.28, plan 35): an idle service device shows in the state, the badge counts it, and
// the key c confirms it with a review; c on a user device explains the login of the owner.
func TestIdleServiceDevice(t *testing.T) {
	f := adminFake(t)
	f.devices = append(f.devices, &apiv1.Device{Id: "dev_srv", Name: "srv-1", Owner: "profile:servers",
		State: apiv1.DeviceState_DEVICE_STATE_ACTIVE, IdleReason: "idle: no renewal for longer than 7 days; an admin must " +
			"confirm this device"})
	m := loggedIn(t, f)
	wantScreen(t, m, "1 idle service device")
	keys(t, m, "2", "/", "srv", "enter")
	wantScreen(t, m, "active, idle", "Limits    idle: no renewal for longer than 7 days", "(c: confirm)", "c confirm idle")
	keys(t, m, "c")
	wantScreen(t, m, "Confirm the device srv-1")
	if op := f.prepared[len(f.prepared)-1].GetConfirmDevice(); op.GetDeviceId() != "dev_srv" {
		t.Fatalf("operations %v", f.prepared)
	}
	keys(t, m, "n", "esc", "/", "laptop", "enter", "c")
	wantScreen(t, m, "laptop is a user device: a login of its owner on the device confirms it.")
}

func (f *fake) CloseTunnel(_ context.Context, peer string, all bool) ([]string, error) {
	f.calls = append(f.calls, fmt.Sprintf("close-tunnel %s %v", peer, all))
	if all {
		return []string{"laptop.bob", "nas.servers"}, nil
	}
	if peer != "laptop" {
		return nil, fmt.Errorf("no tunnel to %q (magrathea status -peers shows the tunnels)", peer)
	}
	return []string{"laptop.bob"}, nil
}

// TestCloseTunnelTUI (release 0.28, plan 36): t asks for the peer and closes its tunnel; T closes all; an unknown peer
// gives the error of the agent.
func TestCloseTunnelTUI(t *testing.T) {
	f := &fake{who: &apiv1.WhoAmIResponse{DeviceId: "dev_1"}}
	m := start(t, f)
	wantScreen(t, m, "t reconnect a tunnel")
	keys(t, m, "t", "laptop", "enter")
	wantScreen(t, m, "Closed: laptop.bob. The tunnel is built again at the next packet.")
	keys(t, m, "T")
	wantScreen(t, m, "Closed: laptop.bob, nas.servers.")
	keys(t, m, "t", "phone", "enter")
	wantScreen(t, m, `no tunnel to "phone"`)
}

func (f *fake) SetConnected(_ context.Context, on bool) error {
	f.calls = append(f.calls, fmt.Sprintf("set-connected %v", on))
	if on {
		f.offSince = 0
	} else {
		f.offSince = now.UnixMilli()
	}
	return nil
}

// TestConnectTUI (release 0.33, ADR-0066): C disconnects when the setting permits it, and connects a disconnected
// device; an always-on device refuses without a call.
func TestConnectTUI(t *testing.T) {
	f := &fake{who: &apiv1.WhoAmIResponse{DeviceId: "dev_1"}}
	m := start(t, f)
	keys(t, m, "C")
	wantScreen(t, m, "This device is always on")
	if slices.Contains(f.calls, "set-connected false") {
		t.Fatalf("a call on an always-on device: %v", f.calls)
	}
	f.permitted = true
	keys(t, m, "r")
	wantScreen(t, m, "C disconnect")
	keys(t, m, "C", "y") // plan 67 B23: a disconnect asks first
	wantScreen(t, m, "Disconnected: Nebula stopped")
	wantScreen(t, m, "disconnected by alice")
	wantScreen(t, m, "C connect")
	keys(t, m, "C")
	wantScreen(t, m, "Connected: the agent renews")
	if !slices.Contains(f.calls, "set-connected false") || !slices.Contains(f.calls, "set-connected true") {
		t.Errorf("calls: %v", f.calls)
	}
}

func (f *fake) Forget(_ context.Context, network string, localOnly bool) (*localv1.ForgetResponse, error) {
	f.calls = append(f.calls, fmt.Sprintf("forget %s %v", network, localOnly))
	if network != "home" {
		return nil, fmt.Errorf("agent: the name does not match the network of this device")
	}
	if localOnly {
		return &localv1.ForgetResponse{Deleted: true, Statement: "MGL1:abc"}, nil
	}
	if f.forgot != nil {
		return f.forgot, nil
	}
	return &localv1.ForgetResponse{Error: "no node answers", Statement: "MGL1:abc"}, nil
}

// TestForgetTUI (release 0.33, plan 41 §2.2): F asks for the name; a wrong name gives the error of the agent;
// without a node the TUI shows the text for an admin and asks again; "yes" deletes the state on this device only.
func TestForgetTUI(t *testing.T) {
	f := &fake{who: &apiv1.WhoAmIResponse{DeviceId: "dev_1"}}
	m := start(t, f)
	wantScreen(t, m, "F forget network")
	keys(t, m, "F", "other", "enter")
	wantScreen(t, m, "does not match")
	// "home" is also the name of the key Home: the name of the network in two parts.
	keys(t, m, "F", "h", "ome", "enter")
	wantScreen(t, m, "Delete the network on this device only?")
	keys(t, m, "esc")
	wantScreen(t, m, "SELF-REVOCATION", "MGL1:abc", "The revocation was not sent: no node answers")
	keys(t, m, "F", "h", "ome", "enter", "yes", "enter")
	wantScreen(t, m, "Deleted: the state of the network on this device")
	if !slices.Contains(f.calls, "forget home true") {
		t.Errorf("calls: %v", f.calls)
	}
}

// TestDebugKeyEndsAdminSession (S-200, SR-2026-12-09): during a session of an admin under the debug grant, D ends it;
// it does not turn on a session of the user (4 hours, all scopes) that replaces it.
func TestDebugKeyEndsAdminSession(t *testing.T) {
	f := &fake{who: &apiv1.WhoAmIResponse{DeviceId: "dev_1"}}
	f.debug = &localv1.GetDebugResponse{AdminUntilMs: now.Add(time.Hour).UnixMilli(), Admin: "alice"}
	m := start(t, f)
	keys(t, m, "D")
	if f.debug.GetUntilMs() != 0 || f.debug.GetAdminUntilMs() != 0 {
		t.Errorf("D during a session of an admin: %v", f.debug)
	}
}

// TestDebugKeyNoUserEnd (plan 65 §5): under a grant without the end by the user, D does not end the session of the
// admin; the screen names the withdrawal, and a session without an end shows no time.
func TestDebugKeyNoUserEnd(t *testing.T) {
	f := &fake{who: &apiv1.WhoAmIResponse{DeviceId: "dev_1"}}
	f.debug = &localv1.GetDebugResponse{AdminUntilMs: math.MaxInt64, Admin: "alice", Grant: &localv1.LocalGrant{
		Title: "Kiosk", Limits: &signv1.DebugGrant{NoSessionEnd: true, NoUserEnd: true, Scopes: []string{"state"}}}}
	m := start(t, f)
	keys(t, m, "D")
	if f.debug.GetAdminUntilMs() != math.MaxInt64 {
		t.Errorf("D ended the session of the admin: %v", f.debug)
	}
	text := screen(m)
	for _, want := range []string{"magrathea debug grant withdraw", "without an end"} {
		if !strings.Contains(text, want) {
			t.Errorf("the screen has no %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "292277026") {
		t.Errorf("the end as a time:\n%s", text)
	}
}

// TestReviewOfProposer (plan 43 §9): the review shows a proposer as the author, its withdrawal, and the network
// document with its object types.
func TestReviewOfProposer(t *testing.T) {
	body, _ := proto.Marshal(&raftv1.ChangeSet{Id: "chg_9", ProposerId: "prp_x", Origin: "ci: job 3",
		DocumentHash: bytes.Repeat([]byte{0xab}, 32), DocumentTypes: []string{"dns", "routes"},
		ExpiresMs: time.Now().Add(time.Hour).UnixMilli()})
	ap, _ := proto.Marshal(&raftv1.Approval{ProposerId: "prp_x", Decision: raftv1.Approval_DECISION_REJECT})
	d := admin.Decode(&apiv1.GetChangeSetResponse{ChangeSet: &signv1.Signed{Body: body},
		Approvals: []*signv1.Signed{{Body: ap}}})
	login := func(id string) string { return "login-of-" + id }
	text := strings.Join(append(changeMeta(d, login, time.Now()), approvalLines(d, login)...), "\n")
	for _, want := range []string{"By the proposer prp_x;", "network document abababababababab…, object types dns, routes",
		"the proposer prp_x reject"} {
		if !strings.Contains(text, want) {
			t.Errorf("the review has no %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "login-of-") {
		t.Errorf("a user as the author of a proposer document:\n%s", text)
	}
}

// TestS330Space (S-330, SR-2026-12-14): the space key pages down in the help (Bubble Tea v2 names it "space", not
// " ").
func TestS330Space(t *testing.T) {
	m := loggedIn(t, adminFake(t))
	run(t, m, tea.WindowSizeMsg{Width: 100, Height: 16})
	keys(t, m, "?")
	if !m.help || m.helpTop != 0 {
		t.Fatalf("help %v, top %d", m.help, m.helpTop)
	}
	keys(t, m, "space")
	if m.helpTop == 0 {
		t.Error("space did not page down")
	}
}

// TestServiceIdentityRows (plan 61 §10): the tab Devices lists the identities of the services after the devices, with
// the kind service and the host; an action of a device on an identity does nothing.
func TestServiceIdentityRows(t *testing.T) {
	f := adminFake(t)
	f.services = &apiv1.ListDeviceServicesResponse{Services: []*apiv1.DeviceServiceInfo{{Name: "wiki", State: "active",
		Groups: []string{"family"}, Identities: []*apiv1.ServiceIdentityInfo{{Name: "wiki.nas", HostName: "nas",
			Ip4: "10.87.0.40", Runs: true, SigningKey: true}}}}}
	m := loggedIn(t, f)
	keys(t, m, "2")
	wantScreen(t, m, "wiki.nas", "active, service wiki of nas, signing key", "10.87.0.40")
	keys(t, m, "G") // the last row: the identity
	if d := m.selectedDevice(); d != nil {
		t.Fatalf("the identity is a device: %v", d)
	}
	keys(t, m, "R")
	if len(f.prepared) != 0 {
		t.Errorf("an operation on an identity: %v", f.prepared)
	}
}

// TestK8sProxyIdentityRow (plan 66 §4): the device tab shows the effective identity of the caller of a proxy of a
// Kubernetes Service in its state, and nothing when it is off.
func TestK8sProxyIdentityRow(t *testing.T) {
	f := adminFake(t)
	f.devices = append(f.devices, &apiv1.Device{Name: "gitlab.tools.prod", Id: "dev_px", Owner: "profile:k8s-prod",
		State: apiv1.DeviceState_DEVICE_STATE_ACTIVE, Ip4: "10.87.0.30", K8SCluster: "prod", K8SService: "tools/gitlab",
		K8SIdentity: "active"}, &apiv1.Device{Name: "wiki.tools.prod", Id: "dev_px2", Owner: "profile:k8s-prod",
		State: apiv1.DeviceState_DEVICE_STATE_ACTIVE, Ip4: "10.87.0.31", K8SCluster: "prod", K8SService: "tools/wiki",
		K8SIdentity: "off"})
	m := loggedIn(t, f)
	keys(t, m, "2")
	rows := m.buildRows()
	var got []string
	for _, r := range rows {
		if d, ok := r.item.(*apiv1.Device); ok && d.GetK8SService() != "" {
			got = append(got, r.cells[1])
		}
	}
	if len(got) != 2 || !strings.HasSuffix(got[0], ", identity on (active)") || strings.Contains(got[1], "identity") {
		t.Errorf("the states of the proxies: %q", got)
	}
}

// TestNetworkAccessTUI (plan 68 §4.1, §4.5, §4.6): the limits of a group and the effective limits of a user in the
// previews; This device shows the network access with "L: log in"; a login shows the confirmation and renews at once.
func TestNetworkAccessTUI(t *testing.T) {
	f := adminFake(t)
	f.groups = []*apiv1.Group{{Id: "grp_dev", Name: "dev", Users: []string{"bob"}, IdleMs: -1, ConfirmMs: 8 * 3600_000}}
	f.users[1].EffectiveIdleMs, f.users[1].EffectiveIdleLayer = 30*86400_000, "network"
	f.users[1].EffectiveConfirmMs, f.users[1].EffectiveConfirmLayer = 8*3600_000, "group:dev"
	f.access = func(st *localv1.GetStatusResponse) {
		st.UserDevice, st.OwnerLogin, st.ConfirmLimitMs = true, "bob", 8*3600_000
		st.ConfirmDueMs = now.Add(time.Hour).UnixMilli()
	}
	f.confirmation = &apiv1.DeviceConfirmation{Result: "confirmed", ConfirmLimitMs: 8 * 3600_000,
		ConfirmDueMs: now.Add(8 * time.Hour).UnixMilli()}
	m := loggedIn(t, f)
	wantScreen(t, m, "Network access until")
	if !slices.Contains(f.calls, "renew-now") {
		t.Errorf("the login did not renew at once: %v", f.calls)
	}
	keys(t, m, "1")
	wantScreen(t, m, "Access:", "Log in to continue.", "(L: log in)")
	keys(t, m, "4")
	wantScreen(t, m, "confirmation 8 h", "c limits")
	keys(t, m, "c")
	wantScreen(t, m, "Limits of the group dev", "inherit 8h")
	keys(t, m, "enter") // the old values stay valid
	if op := f.prepared[len(f.prepared)-1].GetSetIdleLimit(); op.GetConfirmMs() != 8*3600_000 {
		t.Fatalf("operations %v", f.prepared)
	}
	keys(t, m, "n", "esc", "c", "ctrl+u", "inherit 12h", "enter")
	if op := f.prepared[len(f.prepared)-1].GetSetIdleLimit(); op.GetSubjectId() != "grp_dev" || op.GetIdleMs() != -1 ||
		op.GetConfirmMs() != 12*3600_000 {
		t.Fatalf("operations %v", f.prepared)
	}
	keys(t, m, "n", "esc", "3", "j")
	wantScreen(t, m, "confirmation 8 h (group:dev)")
}

// TestLoginWithoutConfirmationTUI (S-550): a login whose answer has no confirmation (the confirmation limit is off)
// lets the agent renew at once (it removes the mark of connection.end_session).
func TestLoginWithoutConfirmationTUI(t *testing.T) {
	f := adminFake(t)
	f.confirmation = nil
	loggedIn(t, f)
	if !slices.Contains(f.calls, "renew-now") {
		t.Errorf("the login without a confirmation did not call RenewNow: %v", f.calls)
	}
}

// TestLoginFailedConfirmationTUI (gallery review H1): a failed confirmation of this device after a login is a
// warning in the status line, apart from "Logged in.".
func TestLoginFailedConfirmationTUI(t *testing.T) {
	f := adminFake(t)
	f.confirmation = &apiv1.DeviceConfirmation{Result: "failed", Reason: "no-quorum", ConfirmLimitMs: 8 * 3600_000}
	m := loggedIn(t, f)
	wantScreen(t, m, "Logged in. ⚠ The server nodes can not start your network access now")
	if m.notice == "" || m.warnNotice != m.notice {
		t.Errorf("the failure is not a warning: %q", m.notice)
	}
	if slices.Contains(f.calls, "renew-now") {
		t.Errorf("a renewal after a failed confirmation: %v", f.calls)
	}
}

// TestLoginPeersTUI (gallery review M6): a login that confirmed this device tells about the WireGuard peers that end
// with the network access, as the CLI does.
func TestLoginPeersTUI(t *testing.T) {
	f := adminFake(t)
	f.confirmation = &apiv1.DeviceConfirmation{Result: "confirmed", ConfirmLimitMs: 8 * 3600_000,
		ConfirmDueMs: now.Add(8 * time.Hour).UnixMilli()}
	f.wireguard = &apiv1.ListWireGuardResponse{Peers: []*apiv1.WireGuardPeerInfo{{Id: "wgp_1", Name: "phone",
		OwnerLogin: "bob", State: "active", AccessEndMs: now.Add(8 * time.Hour).UnixMilli()}}}
	m := loggedIn(t, f)
	wantScreen(t, m, "1 of your WireGuard peers ends with the network")
}

// TestReviewLocalTimesTUI (the gallery review M7): the review shows the UTC times of the warnings of the state
// machine in the local time.
func TestReviewLocalTimesTUI(t *testing.T) {
	f := adminFake(t)
	f.groups = []*apiv1.Group{{Id: "grp_dev", Name: "dev", IdleMs: -1, ConfirmMs: -1}}
	f.warnings = []string{"ends at 2026-12-26 23:30 UTC unless"}
	m := loggedIn(t, f)
	keys(t, m, "4", "c", "ctrl+u", "inherit 8h", "enter")
	local := time.Date(2026, 12, 26, 23, 30, 0, 0, time.UTC).Local().Format("2006-01-02 15:04")
	wantScreen(t, m, "ends at "+local+" unless")
	dontWantScreen(t, m, " UTC unless")
}
