// Package gui is `magrathea gui` (plans/29, ADR-0025, ADR-0041): a local web server on the loopback addresses with
// pages that the Go server makes, on the client library (internal/admin). The GUI adds no control; the server node
// and the FSM check each request (ADR-0014).
//
// The protections of the local web server (plans/13, ADR-0027): a single-use secret in the URL fragment (60 s)
// that the browser changes into a cookie (HttpOnly, SameSite=Strict); the Host check (DNS rebinding); the Origin
// check of each POST (CSRF); a strict Content Security Policy; no frames. All pages are below a random path (the
// base, /s/<random>/), and the cookie has this path: a browser sends the cookie of localhost to each port, thus
// another local web server gets it only when it knows the base (F40 of the security review). A second use of the
// secret is a theft: the GUI stops (F41).
package gui

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/admin"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/proto"
)

// Backend is the part of the client library (internal/admin) that the GUI uses. The command adapts *admin.Client;
// the tests use a fake.
type Backend interface {
	WhoAmI(ctx context.Context) (*apiv1.WhoAmIResponse, error)
	Login(ctx context.Context, login, password, totpCode, recoveryCode string) error
	// Logout ends the session of the user on this device (magrathea logout; plan 55 §6).
	Logout(ctx context.Context) error
	StepUp(ctx context.Context, password, totpCode string) error
	// StepUpFor is a step-up for one change set (F31: the approval of an MCP proposal).
	StepUpFor(ctx context.Context, changeSetHash []byte, password, totpCode string) error
	LocalStatus(ctx context.Context) (*localv1.GetStatusResponse, error)
	// LocalServices and LocalServiceCall: the services of this device (plan 61 §8; admin.Client).
	LocalServices(ctx context.Context) (*localv1.ListServicesResponse, error)
	LocalServiceCall(ctx context.Context, req proto.Message) (proto.Message, error)
	// SetExit selects the exit node of this device (plans/24): a name, off, or default.
	SetExit(ctx context.Context, selection string) (*localv1.LocalExit, error)
	// CloseTunnel closes a tunnel of this device, or all but the ones to the server nodes (release 0.28, plan 36).
	CloseTunnel(ctx context.Context, peer string, all bool) ([]string, error)
	// SetConnected connects or disconnects this device (release 0.33, ADR-0066).
	SetConnected(ctx context.Context, connected bool) error
	// Forget is "Forget network" of this device (release 0.33, plan 41 §2.2).
	Forget(ctx context.Context, network string, localOnly bool) (*localv1.ForgetResponse, error)
	// Webhook is the webhook of the network; WebhookOp seals the secret to the credential key (release 0.33).
	Webhook(ctx context.Context) (*apiv1.GetWebhookResponse, error)
	// The documents (release 0.35, plan 47): the own documents, a version (its hash checked), the acceptance or the
	// withdrawal, and for the reading roles the list and the records.
	OwnDocuments(ctx context.Context) ([]*apiv1.WaitingDocument, error)
	Document(ctx context.Context, id string, hash []byte) (*apiv1.Document, error)
	Consent(ctx context.Context, id string, hash []byte, withdraw bool) error
	Documents(ctx context.Context, retired bool) ([]*apiv1.DocumentSummary, error)
	DocumentStatus(ctx context.Context, id string, version uint32) (*apiv1.GetDocumentStatusResponse, error)
	// CheckAttachment asks the agent of this device to check an attachment of the document (plan 60 §3.4); the page
	// shows and saves only its answer.
	CheckAttachment(ctx context.Context, d *apiv1.Document, index int) (*localv1.CheckAttachmentResponse, error)
	WebhookOp(ctx context.Context, url string, events []string, secret []byte) (*raftv1.Operation, error)
	// The automatic backups (release 0.37, plan 44 §3.10): the status, the operation of a target (it seals the
	// secret to the credential key), and a backup now.
	BackupStatus(ctx context.Context) (*apiv1.GetBackupStatusResponse, error)
	BackupTargetOp(ctx context.Context, t *raftv1.BackupTarget, secret []byte) (*raftv1.Operation, error)
	RunBackup(ctx context.Context) error
	// The approval requirements of each risk class (release 0.38, plan 50).
	Approvals(ctx context.Context) (*apiv1.GetApprovalsResponse, error)
	// SendLeave sends the self-revocation text of a device (P-12); alreadyRevoked: nothing changed.
	SendLeave(ctx context.Context, text string) (alreadyRevoked bool, err error)
	// The debug mode (release 0.17): the session of this device, and the queries of a debugger.
	LocalDebug(ctx context.Context) (*localv1.GetDebugResponse, error)
	SetLocalDebug(ctx context.Context, req *localv1.SetDebugRequest) (*localv1.GetDebugResponse, error)
	// The local diagnostic capture of this device (plan 75).
	LocalCapture(ctx context.Context) (*localv1.CaptureStatus, error)
	StartLocalCapture(ctx context.Context, d time.Duration) (*localv1.CaptureStatus, error)
	StopLocalCapture(ctx context.Context) (*localv1.CaptureStatus, error)
	DeleteLocalCapture(ctx context.Context) error
	ExportLocalCapture(ctx context.Context, w io.Writer) (int64, error)
	// The client settings of this device (magrathea settings; plan 55 §6).
	LocalSettings(ctx context.Context) (*localv1.GetSettingsResponse, error)
	SetLocalOverride(ctx context.Context, key, value string, all bool) (*localv1.GetSettingsResponse, error)
	SetLocalAdvanced(ctx context.Context, on bool) (*localv1.GetSettingsResponse, error)
	// The debug grant of this device (release 0.40, plan 47 §6.1).
	LocalGrants(ctx context.Context) ([]*localv1.LocalGrant, error)
	SetLocalGrant(ctx context.Context, id string, hash []byte, accept bool) (*localv1.GetDebugResponse, error)
	DebugSessions(ctx context.Context) ([]*apiv1.DebugSessionInfo, error)
	// The reports of the devices (release 0.53, plan 65 §4, §7): the statistics, a read of identified values (an
	// audit event), the reads and the values of the own devices, and the reports that this device sent.
	ReportWindows(ctx context.Context, fromDayMs int64, origin string) (*apiv1.ListReportWindowsResponse, error)
	DeviceReports(ctx context.Context, req *apiv1.StartReportReadRequest) (*admin.ReportsResult, error)
	OwnReports(ctx context.Context) (*apiv1.ListOwnReportsResponse, *admin.ReportsResult, error)
	LocalSentReports(ctx context.Context) ([]*localv1.SentReport, error)
	DebugQuery(ctx context.Context, device, scope, level, origin string, wait time.Duration) (*apiv1.GetDebugAnswerResponse, error)
	// PrepareAddDevice prepares a single-use token for the own user (plans/20): the review, the approval mode, and
	// the function that creates the token and returns its join text.
	PrepareAddDevice(ctx context.Context, valid time.Duration) (*apiv1.Effects, string, func(context.Context) (string, error), error)

	// The admin pages (0.11b): the lists that the roles of the user can read.
	Hosts(ctx context.Context) ([]*apiv1.Device, error) // the devices and the server nodes (plan 26)
	// RevokeDeviceLocal revokes a device on the node that answers, also without quorum (device revoke -local; the
	// step-up); committed: the cluster has it already.
	RevokeDeviceLocal(ctx context.Context, name string) (committed bool, err error)
	// RevokeWireGuardPeerLocal revokes a WireGuard peer on the node that answers, also without quorum (wireguard
	// revoke -local; the step-up).
	RevokeWireGuardPeerLocal(ctx context.Context, peerID string) (committed bool, err error)
	Users(ctx context.Context) ([]*apiv1.User, error)
	AllUsers(ctx context.Context) ([]*apiv1.User, error) // also the removed users (user list -removed)
	Groups(ctx context.Context) ([]*apiv1.Group, error)
	AuditEvents(ctx context.Context, since time.Time) ([]*apiv1.AuditEvent, error)
	ChangeSets(ctx context.Context, state apiv1.ChangeSetState) ([]*apiv1.GetChangeSetResponse, error)
	// Waiting gives the counts of the badge with one call (plan 67 B7); an older server node: from the lists.
	Waiting(ctx context.Context, userID string) (admin.Waiting, error)
	// Prepare asks the node for the review of the operations (PreviewChangeSet).
	Prepare(ctx context.Context, ops ...*raftv1.Operation) (*apiv1.Effects, Pending, error)

	// The pages Changes and Policy (0.11c).
	Policy(ctx context.Context) (*apiv1.GetPolicyResponse, error)
	// Decide approves or rejects a proposed change set (ApproveChangeSet).
	// DecideReviewed signs the decision of the change set that the review showed: reviewed is the SHA-256 of its body
	// (S-92); another body for the ID is refused.
	DecideReviewed(ctx context.Context, id string, reviewed []byte, approve bool) (*apiv1.ApproveChangeSetResponse, error)
	// PrepareDecision makes an approval whose passkey assertion comes later (F21: the policy webauthn).
	PrepareDecision(ctx context.Context, id string, reviewed []byte, approve bool) (Decision, error)
	// JoinTexts returns the join texts of the tokens of the change set whose values are on this device (an MCP
	// proposal of this user, plans/22).
	JoinTexts(ctx context.Context, d *admin.Decoded) map[string]string
	// JoinTextFor is the join text of a token whose value is on this device (token show; plan 55 §6).
	JoinTextFor(ctx context.Context, tokenID string) (string, error)

	// The daily admin pages (0.16, plans/29, question 157).
	NewID(prefix string) (string, error)
	DNSRecords(ctx context.Context) (string, []*apiv1.DNSRecord, error)
	Routes(ctx context.Context) ([]*apiv1.Route, error)
	Explain(ctx context.Context, from, to, proto string, port uint32) (*apiv1.ExplainReachabilityResponse, error)
	Paths(ctx context.Context) (*apiv1.ListPathsResponse, error) // the live paths (release 0.25)
	ExitNodes(ctx context.Context) (*apiv1.ListExitNodesResponse, error)
	// The Kubernetes clusters (release 0.47, plan 56).
	K8sClusters(ctx context.Context) (*apiv1.ListK8SClustersResponse, error)
	PutK8sClusterOp(ctx context.Context, s admin.K8sClusterSpec) (*raftv1.PutK8SCluster, error)
	K8sClusterRemoveOp(ctx context.Context, name string) (*raftv1.Operation, error)
	K8sServiceOp(ctx context.Context, cluster, service string, approve bool, request string) (*raftv1.Operation, error)
	// The workload classes of dark services (release 0.58, plan 73 §12).
	WorkloadClasses(ctx context.Context) (*apiv1.ListWorkloadClassesResponse, error)
	PutWorkloadClassOp(ctx context.Context, s admin.WorkloadClassSpec) (*raftv1.PutWorkloadClass, error)
	WorkloadClassRemoveOp(ctx context.Context, name string) (*raftv1.Operation, error)
	WorkloadStateOp(ctx context.Context, name, state string) (*raftv1.Operation, error)
	NewWorkloadToken(ctx context.Context, class, instance string, uses uint32, valid time.Duration) (*raftv1.CreateWorkloadToken, string, error)
	WorkloadTokenRevokeOp(ctx context.Context, class, token string) (*raftv1.Operation, error)
	WorkloadClassJoin(ctx context.Context, class string, valid time.Duration) (string, error)
	// The gatekeepers (release 0.60, plan 79 §4.10) and the exemptions of the devices.
	Gatekeepers(ctx context.Context) (*apiv1.ListGatekeepersResponse, error)
	Gatekeeper(ctx context.Context, ref string) (*apiv1.GatekeeperInfo, error)
	CreateGatekeeperOp(ctx context.Context, s admin.GatekeeperSpec) (*raftv1.CreateGatekeeper, []byte, error)
	GatekeeperToken(ctx context.Context, id string, seed []byte) (string, error)
	SetGatekeeperOp(ctx context.Context, ref string, s admin.GatekeeperSpec) (*raftv1.SetGatekeeper, error)
	RotateGatekeeperKeyOp(ctx context.Context, ref string) (*raftv1.RotateGatekeeperKey, []byte, error)
	GatekeeperOp(ctx context.Context, ref, action string) (*raftv1.Operation, error)
	ExemptDeviceOp(ctx context.Context, device string, d time.Duration, reason string) (*raftv1.ExemptDevice, error)
	UnexemptDeviceOp(ctx context.Context, device string) (*raftv1.ExemptDevice, error)
	// DeviceServices is the gate, the services of devices and the offers (plan 61); removed: also the removed services.
	DeviceServices(ctx context.Context, removed bool) (*apiv1.ListDeviceServicesResponse, error)
	// The WireGuard bridges (release 0.50, plan 58): the view of the user, the file of a peer, a new peer.
	WireGuard(ctx context.Context) (*apiv1.ListWireGuardResponse, error)
	WireGuardPeerFile(ctx context.Context, peerID string, private []byte) (string, error)
	AddWireGuardPeerOp(ctx context.Context, s admin.WireGuardPeerSpec) (*raftv1.AddWireGuardPeer, []byte, error)
	Profiles(ctx context.Context) ([]*apiv1.Profile, error)
	// NewJoinToken fills the ID, the hash, the proof key and the expiry of a token, keeps its value on this device,
	// and returns the value; JoinDescriptorWait gives its join text after the submit, and the server node whose
	// lease still has its fixed address (question 175).
	NewJoinToken(tok *raftv1.CreateToken, valid time.Duration) (string, error)
	JoinDescriptorWait(ctx context.Context, token string) (string, string, error)
	ReplacedDevice(ctx context.Context, ref string) (*apiv1.Device, error)
	// Revisions returns the newest revisions (with their undo operations); Rebase proposes an own change set in
	// conflict again at the current revision (plans/11).
	Revisions(ctx context.Context, limit uint32) ([]*apiv1.Revision, error)
	Rebase(ctx context.Context, id string) (string, *apiv1.Effects, error)
	// "Advanced" (0.16 step 2): the server nodes, and the operations that the client makes with the next manifest
	// (without the offline root: root nil).
	Nodes(ctx context.Context) (*apiv1.ListNodesResponse, error)
	// NodeMetrics, NodeLogs and NodeSpans are the MonitorService of one server node (monitor top, logs, traces).
	NodeMetrics(ctx context.Context, id string) (*apiv1.GetMetricsResponse, error)
	NodeLogs(ctx context.Context, id string, req *apiv1.StreamLogsRequest, fn func(*apiv1.LogEntry)) error
	NodeSpans(ctx context.Context, id string, req *apiv1.StreamSpansRequest, fn func(*apiv1.SpanEntry)) error
	AddNodeOp(ctx context.Context, requestText, role string, root sign.Signer) (proto.Message, error)
	SetNodeRoleOp(ctx context.Context, name, role string, root sign.Signer) (proto.Message, error)
	RemoveNodeOp(ctx context.Context, name string, root sign.Signer) (proto.Message, error)
	// The new public endpoints of a server node (node endpoints; plan 55 §6).
	EndpointsOfHosts(ctx context.Context, nodeID string, hosts []string, nebulaPort, apiPort int) ([]string, []string, error)
	SetNodeEndpointsOp(ctx context.Context, nodeID string, endpoints, apiEndpoints []string, overlap time.Duration,
		root sign.Signer) (proto.Message, error)
	SetConfigAgreementOp(ctx context.Context, enabled bool, root sign.Signer) (proto.Message, error)
	SetEntitlementsOp(ctx context.Context, required bool, root sign.Signer) (proto.Message, error)
	// ManifestSwitches: the agreement of a second node and the requirement of the entitlements in the manifest.
	ManifestSwitches(ctx context.Context) (agreement, entitlements bool, err error)
	SetNodeCredentialsOp(ctx context.Context, name string, on bool, root sign.Signer) (proto.Message, error)
	CredentialRolesOp(ctx context.Context, root sign.Signer) (proto.Message, []string, error)
	Features(ctx context.Context) (*apiv1.ListFeaturesResponse, error)
	IssueUnmanaged(ctx context.Context, device string) (*apiv1.IssueUnmanagedCertificateResponse, error)
	// The rest of the admin functions (release 0.16.1): the staged rollout, the backup.
	Rollout(ctx context.Context) (*apiv1.GetRolloutResponse, error)
	Backup(ctx context.Context) (*apiv1.BackupResponse, error)
	// SetCredentials sets the credentials of the own user (the first setup, or a change with a step-up).
	SetCredentials(ctx context.Context, cr admin.Credentials) ([]string, error)
	// Settings returns the entries of all layers, and with a device its effective settings (plans/24).
	Settings(ctx context.Context, device string) (*apiv1.ListSettingsResponse, error)

	// Passkeys (0.12, plans/29).
	BeginWebAuthn(ctx context.Context, kind, login, origin string) ([]byte, *signv1.Signed, error)
	LoginWebAuthn(ctx context.Context, challenge *signv1.Signed, response []byte) error
	StepUpWebAuthn(ctx context.Context, challenge *signv1.Signed, response []byte) error
	StepUpWebAuthnFor(ctx context.Context, changeSetHash []byte, challenge *signv1.Signed, response []byte) error
	RegisterPasskey(ctx context.Context, name string, challenge *signv1.Signed, response []byte) error
	RemovePasskey(ctx context.Context, id string) error
	OwnCredentials(ctx context.Context) ([]*apiv1.OwnCredential, error)

	// OIDC (release 0.21, plan 32): the login, the identity providers, the IdP account of a user.
	BeginOidc(ctx context.Context, req *apiv1.BeginOidcLoginRequest) (*apiv1.BeginOidcLoginResponse, error)
	CompleteOidc(ctx context.Context, req *apiv1.CompleteOidcLoginRequest) (bool, error)
	ListIdps(ctx context.Context) ([]*apiv1.Idp, error)
	IdentityRules(ctx context.Context) (string, error)
	ListIdpsFull(ctx context.Context) (*apiv1.ListIdpsResponse, error) // the setting oidc.role_device (S-16)
	IdpDescriptor(ctx context.Context, idp string, valid time.Duration) (string, error)
	IdpGroups(ctx context.Context, idp string) (*apiv1.ListIdpGroupsResponse, error)
	Edges(ctx context.Context) ([]*apiv1.EdgeAttachment, error)
	AccessRequests(ctx context.Context) (*apiv1.ListAccessRequestsResponse, error)
	ScimState(ctx context.Context, idp string) (*apiv1.GetScimStateResponse, error)
	AccessDecisionOp(ctx context.Context, ref string, owner *admin.AccessOwner) (*raftv1.DecideAccessRequest, error)
	GroupIdpOp(ctx context.Context, group, idp, value string) (*raftv1.SetGroupIdp, error)
	PutIdpOp(ctx context.Context, spec admin.IdpSpec) (*raftv1.PutIdp, error)
	LinkUserIdpOp(ctx context.Context, login, idp, key string) (*raftv1.SetUserIdp, error)

	// The network document (release 0.40, plan 43 §9): the page Configuration.
	ConfigStatus(ctx context.Context) (*apiv1.StatusResponse, error)
	// ExportDocument, PlanDocument, SealIdpSecrets and ProposeDocument are config export, plan and propose (plan 55 §6).
	ExportDocument(ctx context.Context, types []string) (*apiv1.ExportResponse, error)
	PlanDocument(ctx context.Context, document []byte, secrets ...string) (*apiv1.PlanResponse, error)
	SealIdpSecrets(ctx context.Context, plan *apiv1.PlanResponse, secrets map[string]string) error
	ProposeDocument(ctx context.Context, plan *apiv1.PlanResponse, origin string, replace bool) (*apiv1.ProposeResponse, error)
	// ApprovalAttestation is the required attestation device-approval (nil: none; plan 47 §7.5).
	ApprovalAttestation(ctx context.Context) (*apiv1.Document, error)
	Proposers(ctx context.Context) ([]*apiv1.Proposer, error)
	ProposerTargets(ctx context.Context) ([]byte, []*apiv1.ProposerTarget, error)
	NetworkID() string
}

// Asserted is an own change set whose approval gets a passkey assertion (admin.PreparedSubmit, F21).
type Asserted interface {
	Challenge() []byte
	ChangeSetHash() []byte // the step-up for this change set (auth.step_up.each_change, question 141)
	Submit(ctx context.Context, assertion *raftv1.PasskeyAssertion) (uint64, error)
}

// PasskeyPending is a Pending that can wait for a passkey assertion in its approval (the policy webauthn).
type PasskeyPending interface {
	Begin(ctx context.Context) (Asserted, error)
}

// Decision is an approval before its signature, with the challenge of its passkey (admin.PendingDecision).
type Decision interface {
	Challenge() []byte
	Submit(ctx context.Context, assertion *raftv1.PasskeyAssertion) (*apiv1.ApproveChangeSetResponse, error)
}

// Pending is a change set after the review of the node and before the signature (admin.Prepared).
type Pending interface {
	Submit(ctx context.Context) (uint64, error)
}

// Options configure the GUI.
type Options struct {
	// RulesTest tests identity rules with the claims of an ID token, local (idp rules test; plan 55 §6). It needs
	// CEL: the magrathea binary gives it; nil (the Android app): the page shows the CLI command.
	RulesTest   func(rules, idp string, claims map[string]any, login string) (string, error)
	OnLogin     func() error     // stores the new session (the session file of the CLI and the TUI)
	Now         func() time.Time // default time.Now
	Timeout     time.Duration    // of each call of the backend; default 20 s
	PageTimeout time.Duration    // of all calls of one page or one update (plan 67 R3); default 10 s
	IdleStop    time.Duration    // the GUI stops after this time without a request; default 12 h; negative: never
	// StopHint is the next step after a stop, for the message of an open page (GUI-10): each host has its own step
	// (the tray: "Open Magrathea"; the app: the item of its settings). Default: start magrathea gui again.
	StopHint string
	Log      *slog.Logger
	// LoginOnly: `magrathea login -webauthn`: the start goes to the login, and Done is called after the login.
	LoginOnly bool
	Done      func()
	// Desktop: the GUI runs inside magrathea tray (release 0.29, plan 37): the page "Desktop" with the switches of
	// the notifications. nil: no such page.
	Desktop *Desktop
	// Onboard: the device did not join (plan 40 step e): the GUI serves only the page "Join a network"; Joined is
	// called after a successful join (the caller starts the GUI of the joined device).
	Onboard Onboard
	Joined  func()
	// InApp: the GUI runs in the Android app (plan 46, ADR-0076). It has no routes of "This device" (the native tabs
	// have them), no passkeys, no OIDC login, no page "Desktop" and no onboarding (HTTP 404); a 404 outside the base
	// has no text.
	InApp bool
	// Host is the host of the link and of the listener: "" is localhost (127.0.0.1 and [::1]); "127.0.0.1" binds only
	// 127.0.0.1 and accepts only that Host header (plan 46 §4.3).
	Host string
	// Save, when set, gets each download (the name, the type, the bytes) instead of the browser; the page then shows
	// "Choose where to save <name>" (plan 46 §3.7: the file picker of the app).
	Save func(name, mime string, data []byte) error
	// Stopping is called once when the GUI stops, before the listeners close (the end of the context, the idle stop,
	// the stop after a theft): the app closes its gate first (plan 46 §3.5).
	Stopping func()
}

// Desktop is the link to the preferences of the tray.
type Desktop struct {
	Get func() []DesktopEvent
	Set func(on map[string]bool) error
	// Menu and SetMenu: what a disconnect in the network menu does (ADR-0084): switch or ignore. nil: no profile of
	// NetworkManager on this platform.
	Menu    func() string
	SetMenu func(mode string) error
}

// DesktopEvent is a notification of the tray and its switch.
type DesktopEvent struct {
	Key, Label string
	On         bool
}

const (
	cookieName  = "magrathea_gui"
	secretValid = 60 * time.Second
)

//go:embed templates static
var files embed.FS

// Server is the local web server of the GUI.
type Server struct {
	b Backend
	o Options

	call      sync.Mutex // one call of a server node at a time: the client library keeps one session
	localCall sync.Mutex // one call of the agent of this device at a time; never behind a server node (plan 67 B3)

	whoMu   sync.Mutex
	who     *apiv1.WhoAmIResponse // the last identity from a server node (plan 67 B3, GUI-03)
	whoAt   time.Time             // the time of who
	whoBusy bool                  // a WhoAmI runs in the background
	join    joinState             // plan 40 step e: the guided onboarding (Options.Onboard)

	mu           sync.Mutex
	hosts        map[string]bool // the permitted Host headers: localhost, 127.0.0.1 and [::1] with the port
	port         int
	prefix       string    // the path of the pages: /s/<random>/
	instance     string    // the key of this start of the server (S-110), in the pages and in each answer; never in a request
	secret       string    // the single-use secret of the URL; empty after its use
	used         string    // the secret after its use: a second use is a theft (F41)
	stopServe    func()    // stops Serve
	secretEnd    time.Time // the end of the validity of the secret
	cookies      map[string]bool
	reviews      map[string]*review
	sessionGen   uint64                         // the session of the reviews: a logout or another user ends it (S-536)
	pendingCreds map[string]*pendingCredentials // new TOTP secrets that wait for the code (release 0.16.1)
	ceremonies   map[string]*ceremony           // the passkey ceremonies between begin and finish
	oidc         *oidcPending                   // the OIDC login between the begin and the redirect (release 0.21)
	landingT     *landingTicket                 // the target of the landing page after the IdP (S-307)
	lastAccess   atomic.Int64                   // unix ms of the last request with the cookie or the secret (S-39)

	pages *pageSet
}

// New makes the GUI server. Listen binds it.
func New(b Backend, o Options) (*Server, error) {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Timeout == 0 {
		o.Timeout = 20 * time.Second
	}
	if o.PageTimeout == 0 {
		o.PageTimeout = 10 * time.Second
	}
	if o.IdleStop == 0 {
		o.IdleStop = 12 * time.Hour
	}
	if o.StopHint == "" {
		o.StopHint = "start magrathea gui again for a new link"
	}
	if o.Log == nil {
		o.Log = slog.New(slog.DiscardHandler)
	}
	base := "/s/" + randomToken()[:22] + "/"
	instance := randomToken()
	p, err := parsePages(base, instance, o.StopHint, o.InApp, o.RulesTest != nil)
	if err != nil {
		return nil, err
	}
	return &Server{b: b, o: o, cookies: map[string]bool{}, reviews: map[string]*review{}, ceremonies: map[string]*ceremony{},
		pages: p, prefix: base, instance: instance}, nil
}

// listen is net.Listen; a test replaces it.
var listen = net.Listen

// Listen binds 127.0.0.1 on a random port, and [::1] on the same port (a browser can resolve localhost to either).
// When another process holds [::1] on that port, it takes another port (S-109): else a browser that tries ::1 first
// gets the page of the other process, and its script reads the secret from the fragment. A host without the IPv6
// loopback continues with 127.0.0.1 only. It makes the single-use secret.
func (s *Server) Listen() ([]net.Listener, error) {
	var ls []net.Listener
	var port int
	if s.o.Host == "127.0.0.1" { // plan 46 §4.3: only the IPv4 loopback, no name
		l, err := listen("tcp", "127.0.0.1:0")
		if err != nil {
			return nil, err
		}
		ls, port = []net.Listener{l}, l.Addr().(*net.TCPAddr).Port
	}
	for try := 0; ls == nil; try++ {
		l4, err := listen("tcp", "127.0.0.1:0")
		if err != nil {
			return nil, err
		}
		port = l4.Addr().(*net.TCPAddr).Port
		l6, err := listen("tcp", net.JoinHostPort("::1", strconv.Itoa(port)))
		switch {
		case err == nil:
			ls = []net.Listener{l4, l6}
		case addrInUse(err):
			l4.Close()
			if try == 9 {
				return nil, fmt.Errorf("gui: another process holds [::1] on each port that the GUI tried: %w", err)
			}
		default: // no IPv6 loopback on this host
			ls = []net.Listener{l4}
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.port = port
	s.hosts = map[string]bool{}
	names := []string{"localhost", "127.0.0.1", "[::1]"}
	if s.o.Host == "127.0.0.1" {
		names = names[1:2]
	}
	for _, h := range names {
		s.hosts[h+":"+strconv.Itoa(port)] = true
	}
	s.secret = randomToken()
	s.secretEnd = s.o.Now().Add(secretValid)
	return ls, nil
}

// NewLink makes a new single-use secret (60 s) and returns the address for the browser with it; page is the page
// after the start (for example "account"; "" or an invalid name: the start page). The tray makes a new link for each
// "Open" (release 0.29, plan 37 §3.5); an older secret that is used again is still a theft (F41).
func (s *Server) NewLink(page string) string {
	s.mu.Lock()
	s.secret = randomToken()
	s.secretEnd = s.o.Now().Add(secretValid)
	s.mu.Unlock()
	u := s.URL()
	if pageRE.MatchString(page) {
		u += "|" + page
	}
	return u
}

// pageRE is a page that a link can open.
var pageRE = regexp.MustCompile(`^[a-z][a-z/-]{0,40}$`)

// URL is the address for the browser, with the secret in the fragment (the browser does not send the fragment to
// the server; the script of the start page changes it into the cookie). The host is localhost: the RP ID of the
// passkeys (plans/13); Options.Host in the app.
func (s *Server) URL() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	host := s.o.Host
	if host == "" {
		host = "localhost"
	}
	return fmt.Sprintf("http://%s:%d%s#%s", host, s.port, s.prefix, s.secret)
}

// Serve serves on the listeners until ctx ends or the GUI was idle for IdleStop.
func (s *Server) Serve(ctx context.Context, ls []net.Listener) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	s.mu.Lock()
	s.stopServe = cancel
	s.mu.Unlock()
	hs := &http.Server{Handler: s.Handler(), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute,
		BaseContext: func(net.Listener) context.Context { return ctx }}
	s.lastAccess.Store(s.o.Now().UnixMilli())
	errs := make(chan error, len(ls))
	for _, l := range ls {
		go func() { errs <- hs.Serve(l) }()
	}
	if s.o.IdleStop > 0 {
		go func() {
			t := time.NewTicker(min(s.o.IdleStop/4, time.Minute))
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
					if s.o.Now().Sub(time.UnixMilli(s.lastAccess.Load())) >= s.o.IdleStop {
						s.o.Log.Info("no request for a long time: the GUI stops", "idle", s.o.IdleStop)
						cancel()
						return
					}
				}
			}
		}()
	}
	var err error
	select {
	case <-ctx.Done():
	case err = <-errs:
	}
	if s.o.Stopping != nil { // plan 46 §3.5: before the listeners close
		s.o.Stopping()
	}
	sctx, scancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer scancel()
	_ = hs.Shutdown(sctx)
	if errors.Is(err, http.ErrServerClosed) {
		err = nil
	}
	return err
}

// Handler is the HTTP handler with all checks.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	static, _ := fs.Sub(files, "static")
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServerFS(static)))
	mux.HandleFunc("POST /auth", s.auth)
	mux.Handle("/", s.withCookie(s.routes()))
	inner := s.below(mux)
	return s.checks(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == admin.OidcCallbackPath && r.Method == http.MethodGet && !s.o.InApp { // the redirect of the IdP (plan 32)
			s.oidcCallback(w, r)
			return
		}
		inner.ServeHTTP(w, r)
	}))
}

// below serves the pages below the base (F40): the handlers see the paths without it, and a redirect to a path
// gets it again.
func (s *Server) below(next http.Handler) http.Handler {
	inner := http.StripPrefix(strings.TrimSuffix(s.prefix, "/"), next)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, s.prefix) {
			if s.o.InApp { // plan 46 §4.3: no sign of Magrathea for a scan of the ports
				w.WriteHeader(http.StatusNotFound)
				return
			}
			http.Error(w, "magrathea gui: not found; open the link that magrathea gui printed", http.StatusNotFound)
			return
		}
		inner.ServeHTTP(&baseWriter{ResponseWriter: w, base: s.prefix}, r)
	})
}

// baseWriter puts the base before the path of a redirect.
type baseWriter struct {
	http.ResponseWriter
	base  string
	wrote bool
}

func (b *baseWriter) WriteHeader(code int) {
	if !b.wrote {
		b.wrote = true
		h := b.Header()
		if loc := h.Get("Location"); strings.HasPrefix(loc, "/") && !strings.HasPrefix(loc, "//") &&
			!strings.HasPrefix(loc, b.base) {
			h.Set("Location", b.base+loc[1:])
		}
	}
	b.ResponseWriter.WriteHeader(code)
}

func (b *baseWriter) Write(p []byte) (int, error) {
	if !b.wrote {
		b.WriteHeader(http.StatusOK)
	}
	return b.ResponseWriter.Write(p)
}

// url is path below the base (for the script of the GUI).
func (s *Server) url(path string) string { return s.prefix + strings.TrimPrefix(path, "/") }

// checks: the Host header, the security headers of each answer, and the Origin of each POST.
func (s *Server) checks(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "+
			"connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
		h.Set("X-Frame-Options", "DENY")
		h.Set("X-Content-Type-Options", "nosniff")
		// same-origin, not no-referrer: with no-referrer, a browser sends "Origin: null" on a form POST (Fetch
		// standard), and the Origin check would refuse each form. No referrer goes to other sites.
		h.Set("Referrer-Policy", "same-origin")
		h.Set("Cache-Control", "no-store")
		s.mu.Lock()
		okHost := s.hosts[r.Host]
		s.mu.Unlock()
		if !okHost {
			// DNS rebinding: a page of another name that resolves to the loopback address.
			s.refuse(w, "magrathea gui: wrong host", http.StatusMisdirectedRequest)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			if r.Header.Get("Origin") != "http://"+r.Host {
				s.refuse(w, "magrathea gui: wrong origin", http.StatusForbidden)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// refuse answers a refused request: with the text, or in the mode of the app without a text (S-120: another app that
// scans the ports does not find Magrathea, plan 46 §3.2).
func (s *Server) refuse(w http.ResponseWriter, text string, code int) {
	if s.o.InApp {
		w.WriteHeader(code)
		return
	}
	http.Error(w, text, code)
}

// auth changes the single-use secret into the cookie. The secret is valid once and for 60 s (ADR-0027: other
// local users can read the arguments of the process that opens the browser).
func (s *Server) auth(w http.ResponseWriter, r *http.Request) {
	given := r.PostFormValue("secret")
	s.mu.Lock()
	ok := s.secret != "" && s.o.Now().Before(s.secretEnd) &&
		subtle.ConstantTimeCompare([]byte(given), []byte(s.secret)) == 1
	var c string
	theft := false
	if ok {
		s.used, s.secret = s.secret, "" // single use
		c = randomToken()
		s.cookies[c] = true
	} else if s.used != "" && subtle.ConstantTimeCompare([]byte(given), []byte(s.used)) == 1 {
		// A second use (F41): another program used the link first, or this browser repeats it. Each session of
		// the GUI ends, and the GUI stops.
		theft = true
		s.cookies = map[string]bool{}
	}
	stop := s.stopServe
	s.mu.Unlock()
	if theft {
		s.o.Log.Error("alert: the link of the GUI was used twice; possibly another program used it first. The GUI stops; " +
			"start it again")
		http.Error(w, "magrathea gui: this link was used before, possibly by another program on this computer. "+
			"The GUI stops; start magrathea gui again", http.StatusForbidden)
		if stop != nil {
			go stop()
		}
		return
	}
	if !ok {
		http.Error(w, "magrathea gui: the link is not valid (used or older than 60 s); start magrathea gui again",
			http.StatusForbidden)
		return
	}
	s.lastAccess.Store(s.o.Now().UnixMilli())
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: c, Path: s.prefix, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	w.WriteHeader(http.StatusNoContent)
}

// withCookie lets only requests with the cookie through. Without it, GET / is the start page (its script changes
// the secret of the fragment into the cookie), and all other requests are refused.
// download matches the GET paths of a file (an export, a download, an attachment): they have no page deadline.
var download = regexp.MustCompile(`/(export|download|attachments/[^/]+|join|file/[^/]+)$`)

func (s *Server) withCookie(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// The landing page after the IdP: with or without the cookie (a browser may send it).
		if r.Method == http.MethodGet && r.URL.Path == landingPath && !s.o.InApp {
			s.landing(w, r)
			return
		}
		if c, err := r.Cookie(cookieName); err == nil {
			s.mu.Lock()
			ok := s.cookies[c.Value]
			s.mu.Unlock()
			if ok {
				// S-113: the check of a page is not a use (the idle stop); GUI-10: a check after new input on the page
				// is a use, so that a long edit (the policy, a document) does not end in the idle stop.
				if r.URL.Path != "/alive" || r.URL.Query().Get("input") == "1" {
					s.lastAccess.Store(s.o.Now().UnixMilli()) // S-39: only a request with the cookie is a use
				}
				// The key of this start (S-110): gui.js uses an update only with the key of its page. After a stop,
				// another server on the port does not know it: no request contains it, and only an answer to a
				// request with the cookie has it (S-112).
				w.Header().Set("X-Magrathea-Instance", s.instance)
				if r.Method == http.MethodGet && !download.MatchString(r.URL.Path) {
					// Plan 67 B3 (the target R3): one deadline for all calls of a page or an update.
					ctx, cancel := context.WithTimeout(r.Context(), s.o.PageTimeout)
					defer cancel()
					r = r.WithContext(ctx)
				}
				next.ServeHTTP(w, r)
				return
			}
		}
		if r.Method == http.MethodGet && r.URL.Path == "/" {
			s.pages.render(w, "start", &pageData{Title: "Start"})
			return
		}
		http.Error(w, "magrathea gui: not authorized; open the link that magrathea gui printed", http.StatusForbidden)
	})
}

func randomToken() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err) // crypto/rand does not fail on the supported systems
	}
	return base64.RawURLEncoding.EncodeToString(b)
}
