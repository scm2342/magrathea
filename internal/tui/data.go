package tui

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/admin"
	"github.com/scm2342/magrathea/internal/errtext"
)

// Backend is the part of the client library (internal/admin) that the TUI uses. *admin.Client implements it; the
// tests use a fake.
type Backend interface {
	screensBackend // the key screens (plan 55 §4)
	WhoAmI(ctx context.Context) (*apiv1.WhoAmIResponse, error)
	Login(ctx context.Context, login, password, totpCode, recoveryCode string) error
	LocalStatus(ctx context.Context) (*localv1.GetStatusResponse, error)
	// SetExit selects the exit node of this device (plans/24, question 104): a name, off, or default.
	SetExit(ctx context.Context, selection string) (*localv1.LocalExit, error)
	// CloseTunnel closes a tunnel of this device, or all but the ones to the server nodes (release 0.28, plan 36).
	CloseTunnel(ctx context.Context, peer string, all bool) ([]string, error)
	// SetConnected connects or disconnects this device (release 0.33, ADR-0066).
	SetConnected(ctx context.Context, connected bool) error
	// Forget is "Forget network" of this device (release 0.33, plan 41 §2.2).
	Forget(ctx context.Context, network string, localOnly bool) (*localv1.ForgetResponse, error)
	// LocalDebug and SetLocalDebug: the debug session of this device (release 0.17, plans/29).
	LocalDebug(ctx context.Context) (*localv1.GetDebugResponse, error)
	SetLocalDebug(ctx context.Context, req *localv1.SetDebugRequest) (*localv1.GetDebugResponse, error)
	Hosts(ctx context.Context) ([]*apiv1.Device, error) // the devices and the server nodes (plan 26)
	// DeviceServices: the identities of the services of devices in the tab Devices (plan 61 §10).
	DeviceServices(ctx context.Context, removed bool) (*apiv1.ListDeviceServicesResponse, error)
	Users(ctx context.Context) ([]*apiv1.User, error)
	Groups(ctx context.Context) ([]*apiv1.Group, error)
	Policy(ctx context.Context) (*apiv1.GetPolicyResponse, error)
	AuditEvents(ctx context.Context, since time.Time) ([]*apiv1.AuditEvent, error)
	ChangeSets(ctx context.Context, state apiv1.ChangeSetState) ([]*apiv1.GetChangeSetResponse, error)
	// Nodes returns the server nodes with the recommendation of the voter management (plans/23, question 98).
	Nodes(ctx context.Context) (*apiv1.ListNodesResponse, error)
	// Features returns the feature gate, the device features and the versions (release 0.19, plan 33).
	Features(ctx context.Context) (*apiv1.ListFeaturesResponse, error)
	BackupStatus(ctx context.Context) (*apiv1.GetBackupStatusResponse, error) // release 0.37 (plan 44 §3.10)
	Approvals(ctx context.Context) (*apiv1.GetApprovalsResponse, error)       // release 0.38 (plan 50)
	// Paths returns the live paths between the hosts (release 0.27, plan 34, level 4).
	Paths(ctx context.Context) (*apiv1.ListPathsResponse, error)
	// ApprovalAttestation is the required attestation device-approval (nil: none; plan 47 §7.5, plan 55 §5).
	ApprovalAttestation(ctx context.Context) (*apiv1.Document, error)
	// Prepare asks the node for the review of the operations (PreviewChangeSet).
	Prepare(ctx context.Context, ops ...*raftv1.Operation) (*apiv1.Effects, Pending, error)
	StepUp(ctx context.Context, password, totpCode string) error
	// BeginOidc and CompleteOidc: the login and the step-up with an IdP, the device grant (release 0.21, plan 32).
	BeginOidc(ctx context.Context, req *apiv1.BeginOidcLoginRequest) (*apiv1.BeginOidcLoginResponse, error)
	CompleteOidc(ctx context.Context, req *apiv1.CompleteOidcLoginRequest) (bool, error)
	// StepUpFor is a step-up for one change set (F31: the approval of an MCP proposal).
	StepUpFor(ctx context.Context, changeSetHash []byte, password, totpCode string) error
	// Decide approves or rejects a proposed change set (ApproveChangeSet).
	// DecideReviewed signs the decision of the change set that the review showed: reviewed is the SHA-256 of its body
	// (S-92); another body for the ID is refused.
	DecideReviewed(ctx context.Context, id string, reviewed []byte, approve bool) (*apiv1.ApproveChangeSetResponse, error)
	// PrepareAddDevice prepares a single-use token for the own user (question 85): the review, the approval mode,
	// and the function that creates the token and returns its join text.
	PrepareAddDevice(ctx context.Context, valid time.Duration) (*apiv1.Effects, string, func(context.Context) (string, error), error)
	// Invitation returns the invitation without a token (plan 40 §3.5): the invitation link of the edge, or the join
	// descriptor of the first IdP.
	Invitation(ctx context.Context) (string, error)
	// JoinTexts returns the join texts of the tokens of the change set whose values are on this device (an MCP
	// proposal of this user, plans/22).
	JoinTexts(ctx context.Context, d *admin.Decoded) map[string]string
}

// tab is one view of the TUI (plans/20).
type tab int

const (
	tabDevice tab = iota // the client view
	tabDevices
	tabUsers
	tabGroups
	tabPolicy
	tabCerts
	tabAudit
	tabChanges
	tabFeatures // release 0.19 (plan 33): the versions and the feature gate
	tabPaths    // release 0.27 (plan 34, level 4): the live paths (the key 0)
	// The key screens of plan 55 §4 (screens.go): no number key; tab and shift+tab select them.
	tabMonitor
	tabDebug
	tabDocs
	tabConfig
	tabSettings
	numTabs
)

var tabNames = [numTabs]string{"This device", "Devices", "Users", "Groups", "Policy", "Certificates", "Audit",
	"Changes", "Features", "Paths", "Monitor", "Debug", "Documents", "Configuration", "Settings"}

// readRoles are the roles that can read the network (the server checks the same list).
var readRoles = []string{"owner", "admin", "approver", "viewer"}

func canRead(roles []string) bool {
	for _, r := range roles {
		if slices.Contains(readRoles, r) {
			return true
		}
	}
	return false
}

// snapshot is the data of one refresh. A nil field was not fetched; the model keeps its old value.
type snapshot struct {
	at        time.Time
	local     bool // the local part of a refresh (fetchLocal)
	who       *apiv1.WhoAmIResponse
	status    *localv1.GetStatusResponse
	debug     *localv1.GetDebugResponse
	devices   []*apiv1.Device
	services  *apiv1.ListDeviceServicesResponse // the identities of the services (plan 61 §10)
	svcErr    error                             // the error of DeviceServices (admin.ServiceIdentitiesOf decides)
	nodes     *apiv1.ListNodesResponse
	changes   []*admin.Decoded
	users     []*apiv1.User
	groups    []*apiv1.Group
	policy    *apiv1.GetPolicyResponse
	feats     *apiv1.ListFeaturesResponse
	backups   *apiv1.GetBackupStatusResponse // the tab Features (plan 44 §3.10)
	approvals *apiv1.GetApprovalsResponse    // the tab Features (plan 50)
	paths     *apiv1.ListPathsResponse
	approval  *apiv1.Document // the required attestation device-approval (the tab Devices; plan 55 §5)
	audit     []*apiv1.AuditEvent
	top       []topRow                     // the screen Monitor (plan 55 §4)
	sessions  []*apiv1.DebugSessionInfo    // the screen Debug
	docs      []*apiv1.DocumentSummary     // the screen Documents: the documents of the network (a read role)
	ownDocs   []*apiv1.WaitingDocument     // the screen Documents: the documents of the user
	config    *apiv1.StatusResponse        // the screen Configuration
	settings  *localv1.GetSettingsResponse // the screen Settings
	fetched   map[string]bool              // the names of the fetched lists (an empty list is also fetched)
	err       error                        // the first error
	noAuth    bool                         // the server wants a (new) login
}

// auditSpan is the time span of the audit view.
const auditSpan = 24 * time.Hour

// fetch gets the identity, the local status, the badge data (devices and proposals) and the data of the visible
// tab. It asks the API only for data that the roles of the user can read.
// noter returns the function note of a fetch: it records the fetched names and the error of each part. The parts
// of a remote fetch run at the same time; errs keeps the first error of each part, so that the line shows the same
// error as a sequential fetch.
func noter(s *snapshot, mu *sync.Mutex, errs []error, i int) func(string, error) {
	return func(what string, err error) {
		mu.Lock()
		defer mu.Unlock()
		if err == nil {
			s.fetched[what] = true
			return
		}
		if c := connect.CodeOf(err); c == connect.CodeUnauthenticated {
			s.noAuth = true
		}
		if errs[i] == nil {
			errs[i] = fmt.Errorf("%s: %w", what, err)
		}
	}
}

// fetchLocal reads the state of this device from the agent: no server node is necessary (plan 67 B4, R1).
func fetchLocal(ctx context.Context, b Backend, t tab, now time.Time) *snapshot {
	s := &snapshot{at: now, fetched: map[string]bool{}, local: true}
	var mu sync.Mutex
	errs := make([]error, 1)
	note := noter(s, &mu, errs, 0)
	var err error
	s.status, err = b.LocalStatus(ctx)
	note("status", err)
	s.debug, err = b.LocalDebug(ctx)
	note("debug mode", err)
	if t == tabSettings { // the settings of this device: no session necessary
		s.settings, err = b.LocalSettings(ctx)
		note("local settings", err)
	}
	s.err = errs[0]
	return s
}

// fetchRemote reads the data of the server nodes: first the identity, then the lists of the tab at the same time
// (plan 67 B4).
func fetchRemote(ctx context.Context, b Backend, t tab, now time.Time) *snapshot {
	s := &snapshot{at: now, fetched: map[string]bool{}}
	var mu sync.Mutex
	parts := []func(note func(string, error)){
		func(note func(string, error)) { fetchScreen(ctx, b, t, s, note) }, // the key screens (plan 55 §4)
	}
	var err error
	s.who, err = b.WhoAmI(ctx)
	if s.who != nil && s.who.GetSession() != nil && canRead(s.who.GetRoles()) {
		parts = append(parts, func(note func(string, error)) {
			var err error
			s.devices, err = b.Hosts(ctx)
			note("devices", err)
			s.services, s.svcErr = b.DeviceServices(ctx, false) // with the devices: the tab Devices (plan 61 §10)
		}, func(note func(string, error)) {
			cs, err := b.ChangeSets(ctx, apiv1.ChangeSetState_CHANGE_SET_STATE_PROPOSED)
			note("change sets", err)
			for _, g := range cs {
				s.changes = append(s.changes, admin.Decode(g))
			}
		}, func(note func(string, error)) {
			var err error
			s.nodes, err = b.Nodes(ctx)
			note("nodes", err)
		}, func(note func(string, error)) { fetchTab(ctx, b, t, s, now, note) })
	}
	errs := make([]error, len(parts)+1)
	noter(s, &mu, errs, 0)("identity", err)
	if s.who != nil && s.who.GetSession() != nil {
		var wg sync.WaitGroup
		for i, p := range parts {
			wg.Go(func() { p(noter(s, &mu, errs, i+1)) })
		}
		wg.Wait()
	}
	for _, err := range errs {
		if err != nil {
			s.err = err
			break
		}
	}
	return s
}

// fetchTab reads the lists of the tab for the read roles.
func fetchTab(ctx context.Context, b Backend, t tab, s *snapshot, now time.Time, note func(string, error)) {
	var err error
	switch t {
	case tabUsers, tabChanges: // the changes show the logins of the authors
		s.users, err = b.Users(ctx)
		note("users", err)
		if t == tabChanges { // release 0.28: the names of the groups in the operations
			s.groups, err = b.Groups(ctx)
			note("groups", err)
		}
	case tabGroups: // the users: for the key u (plan 26)
		s.groups, err = b.Groups(ctx)
		note("groups", err)
		s.users, err = b.Users(ctx)
		note("users", err)
	case tabDevices: // the groups: for the key g of a server node (plan 26)
		s.groups, err = b.Groups(ctx)
		note("groups", err)
		// The key a asks for the verification code (plan 55 §5). Quiet, as the backups: a role that can not read the
		// documents, or an older server node, gets no error line; then the state machine refuses a required approval.
		if a, err := b.ApprovalAttestation(ctx); err == nil {
			s.approval = a
			note("approval attestation", nil)
		}
	case tabPolicy:
		s.policy, err = b.Policy(ctx)
		note("policy", err)
	case tabAudit:
		s.audit, err = b.AuditEvents(ctx, now.Add(-auditSpan))
		note("audit", err)
	case tabFeatures:
		s.feats, err = b.Features(ctx)
		note("features", err)
		s.backups, _ = b.BackupStatus(ctx) // older server nodes: no section
		s.approvals, _ = b.Approvals(ctx)  // older server nodes: no section
	case tabPaths:
		s.paths, err = b.Paths(ctx)
		note("paths", err)
	}
}

// errText is the text of an error for the user of the TUI (internal/errtext, plan 67 B8).
func errText(err error) string { return errtext.Text(err, errtext.TUI) }

func stateName(s apiv1.DeviceState) string {
	return strings.ToLower(strings.TrimPrefix(s.String(), "DEVICE_STATE_"))
}

// short formats a duration for the screen: 3d4h, 5h20m, 12m, 40s; negative: "expired".
func short(d time.Duration) string {
	switch {
	case d < 0:
		return "expired"
	case d >= 48*time.Hour:
		return fmt.Sprintf("%dd%dh", int(d.Hours())/24, int(d.Hours())%24)
	case d >= time.Hour:
		return fmt.Sprintf("%dh%dm", int(d.Hours()), int(d.Minutes())%60)
	case d >= time.Minute:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	}
	return fmt.Sprintf("%ds", int(d.Seconds()))
}
