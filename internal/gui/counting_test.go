package gui

// Generated once from the interface Backend (plan 67 R6): a backend that counts the calls of the server nodes (each
// method except the calls of the local agent). A new method of Backend is not counted until it gets a line here.

import (
	"context"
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

// counting is a Backend that counts the calls of the server nodes.
type counting struct {
	Backend
	n atomic.Int64
}

func (c *counting) WhoAmI(ctx context.Context) (*apiv1.WhoAmIResponse, error) {
	c.n.Add(1)
	return c.Backend.WhoAmI(ctx)
}

func (c *counting) Login(ctx context.Context, login, password, totpCode, recoveryCode string) error {
	c.n.Add(1)
	return c.Backend.Login(ctx, login, password, totpCode, recoveryCode)
}

func (c *counting) Logout(ctx context.Context) error {
	c.n.Add(1)
	return c.Backend.Logout(ctx)
}

func (c *counting) StepUp(ctx context.Context, password, totpCode string) error {
	c.n.Add(1)
	return c.Backend.StepUp(ctx, password, totpCode)
}

func (c *counting) StepUpFor(ctx context.Context, changeSetHash []byte, password, totpCode string) error {
	c.n.Add(1)
	return c.Backend.StepUpFor(ctx, changeSetHash, password, totpCode)
}

func (c *counting) LocalStatus(ctx context.Context) (*localv1.GetStatusResponse, error) {
	return c.Backend.LocalStatus(ctx)
}

func (c *counting) LocalServices(ctx context.Context) (*localv1.ListServicesResponse, error) {
	return c.Backend.LocalServices(ctx)
}

func (c *counting) LocalServiceCall(ctx context.Context, req proto.Message) (proto.Message, error) {
	return c.Backend.LocalServiceCall(ctx, req)
}

func (c *counting) SetExit(ctx context.Context, selection string) (*localv1.LocalExit, error) {
	return c.Backend.SetExit(ctx, selection)
}

func (c *counting) CloseTunnel(ctx context.Context, peer string, all bool) ([]string, error) {
	return c.Backend.CloseTunnel(ctx, peer, all)
}

func (c *counting) SetConnected(ctx context.Context, connected bool) error {
	return c.Backend.SetConnected(ctx, connected)
}

func (c *counting) Forget(ctx context.Context, network string, localOnly bool) (*localv1.ForgetResponse, error) {
	return c.Backend.Forget(ctx, network, localOnly)
}

func (c *counting) Webhook(ctx context.Context) (*apiv1.GetWebhookResponse, error) {
	c.n.Add(1)
	return c.Backend.Webhook(ctx)
}

func (c *counting) OwnDocuments(ctx context.Context) ([]*apiv1.WaitingDocument, error) {
	c.n.Add(1)
	return c.Backend.OwnDocuments(ctx)
}

func (c *counting) Document(ctx context.Context, id string, hash []byte) (*apiv1.Document, error) {
	c.n.Add(1)
	return c.Backend.Document(ctx, id, hash)
}

func (c *counting) Consent(ctx context.Context, id string, hash []byte, withdraw bool) error {
	c.n.Add(1)
	return c.Backend.Consent(ctx, id, hash, withdraw)
}

func (c *counting) Documents(ctx context.Context, retired bool) ([]*apiv1.DocumentSummary, error) {
	c.n.Add(1)
	return c.Backend.Documents(ctx, retired)
}

func (c *counting) DocumentStatus(ctx context.Context, id string, version uint32) (*apiv1.GetDocumentStatusResponse, error) {
	c.n.Add(1)
	return c.Backend.DocumentStatus(ctx, id, version)
}

func (c *counting) CheckAttachment(ctx context.Context, d *apiv1.Document, index int) (*localv1.CheckAttachmentResponse, error) {
	return c.Backend.CheckAttachment(ctx, d, index)
}

func (c *counting) WebhookOp(ctx context.Context, url string, events []string, secret []byte) (*raftv1.Operation, error) {
	c.n.Add(1)
	return c.Backend.WebhookOp(ctx, url, events, secret)
}

func (c *counting) BackupStatus(ctx context.Context) (*apiv1.GetBackupStatusResponse, error) {
	c.n.Add(1)
	return c.Backend.BackupStatus(ctx)
}

func (c *counting) BackupTargetOp(ctx context.Context, t *raftv1.BackupTarget, secret []byte) (*raftv1.Operation, error) {
	c.n.Add(1)
	return c.Backend.BackupTargetOp(ctx, t, secret)
}

func (c *counting) RunBackup(ctx context.Context) error {
	c.n.Add(1)
	return c.Backend.RunBackup(ctx)
}

func (c *counting) Approvals(ctx context.Context) (*apiv1.GetApprovalsResponse, error) {
	c.n.Add(1)
	return c.Backend.Approvals(ctx)
}

func (c *counting) SendLeave(ctx context.Context, text string) (alreadyRevoked bool, err error) {
	c.n.Add(1)
	return c.Backend.SendLeave(ctx, text)
}

func (c *counting) LocalDebug(ctx context.Context) (*localv1.GetDebugResponse, error) {
	return c.Backend.LocalDebug(ctx)
}

func (c *counting) SetLocalDebug(ctx context.Context, req *localv1.SetDebugRequest) (*localv1.GetDebugResponse, error) {
	return c.Backend.SetLocalDebug(ctx, req)
}

func (c *counting) LocalSettings(ctx context.Context) (*localv1.GetSettingsResponse, error) {
	return c.Backend.LocalSettings(ctx)
}

func (c *counting) SetLocalOverride(ctx context.Context, key, value string, all bool) (*localv1.GetSettingsResponse, error) {
	return c.Backend.SetLocalOverride(ctx, key, value, all)
}

func (c *counting) SetLocalAdvanced(ctx context.Context, on bool) (*localv1.GetSettingsResponse, error) {
	return c.Backend.SetLocalAdvanced(ctx, on)
}

func (c *counting) LocalGrants(ctx context.Context) ([]*localv1.LocalGrant, error) {
	return c.Backend.LocalGrants(ctx)
}

func (c *counting) SetLocalGrant(ctx context.Context, id string, hash []byte, accept bool) (*localv1.GetDebugResponse, error) {
	return c.Backend.SetLocalGrant(ctx, id, hash, accept)
}

func (c *counting) DebugSessions(ctx context.Context) ([]*apiv1.DebugSessionInfo, error) {
	c.n.Add(1)
	return c.Backend.DebugSessions(ctx)
}

func (c *counting) ReportWindows(ctx context.Context, fromDayMs int64, origin string) (*apiv1.ListReportWindowsResponse, error) {
	c.n.Add(1)
	return c.Backend.ReportWindows(ctx, fromDayMs, origin)
}

func (c *counting) DeviceReports(ctx context.Context, req *apiv1.StartReportReadRequest) (*admin.ReportsResult, error) {
	c.n.Add(1)
	return c.Backend.DeviceReports(ctx, req)
}

func (c *counting) OwnReports(ctx context.Context) (*apiv1.ListOwnReportsResponse, *admin.ReportsResult, error) {
	c.n.Add(1)
	return c.Backend.OwnReports(ctx)
}

func (c *counting) LocalSentReports(ctx context.Context) ([]*localv1.SentReport, error) {
	return c.Backend.LocalSentReports(ctx)
}

func (c *counting) DebugQuery(ctx context.Context, device, scope, level, origin string, wait time.Duration) (*apiv1.GetDebugAnswerResponse, error) {
	c.n.Add(1)
	return c.Backend.DebugQuery(ctx, device, scope, level, origin, wait)
}

func (c *counting) PrepareAddDevice(ctx context.Context, valid time.Duration) (*apiv1.Effects, string, func(context.Context) (string, error), error) {
	c.n.Add(1)
	return c.Backend.PrepareAddDevice(ctx, valid)
}

func (c *counting) Hosts(ctx context.Context) ([]*apiv1.Device, error) {
	c.n.Add(1)
	return c.Backend.Hosts(ctx)
}

func (c *counting) RevokeDeviceLocal(ctx context.Context, name string) (committed bool, err error) {
	c.n.Add(1)
	return c.Backend.RevokeDeviceLocal(ctx, name)
}

func (c *counting) RevokeWireGuardPeerLocal(ctx context.Context, peerID string) (committed bool, err error) {
	c.n.Add(1)
	return c.Backend.RevokeWireGuardPeerLocal(ctx, peerID)
}

func (c *counting) Users(ctx context.Context) ([]*apiv1.User, error) {
	c.n.Add(1)
	return c.Backend.Users(ctx)
}

func (c *counting) AllUsers(ctx context.Context) ([]*apiv1.User, error) {
	c.n.Add(1)
	return c.Backend.AllUsers(ctx)
}

func (c *counting) Groups(ctx context.Context) ([]*apiv1.Group, error) {
	c.n.Add(1)
	return c.Backend.Groups(ctx)
}

func (c *counting) AuditEvents(ctx context.Context, since time.Time) ([]*apiv1.AuditEvent, error) {
	c.n.Add(1)
	return c.Backend.AuditEvents(ctx, since)
}

func (c *counting) Waiting(ctx context.Context, userID string) (admin.Waiting, error) {
	c.n.Add(1)
	return c.Backend.Waiting(ctx, userID)
}

func (c *counting) ChangeSets(ctx context.Context, state apiv1.ChangeSetState) ([]*apiv1.GetChangeSetResponse, error) {
	c.n.Add(1)
	return c.Backend.ChangeSets(ctx, state)
}

func (c *counting) Prepare(ctx context.Context, ops ...*raftv1.Operation) (*apiv1.Effects, Pending, error) {
	c.n.Add(1)
	return c.Backend.Prepare(ctx, ops...)
}

func (c *counting) Policy(ctx context.Context) (*apiv1.GetPolicyResponse, error) {
	c.n.Add(1)
	return c.Backend.Policy(ctx)
}

func (c *counting) DecideReviewed(ctx context.Context, id string, reviewed []byte, approve bool) (*apiv1.ApproveChangeSetResponse, error) {
	c.n.Add(1)
	return c.Backend.DecideReviewed(ctx, id, reviewed, approve)
}

func (c *counting) PrepareDecision(ctx context.Context, id string, reviewed []byte, approve bool) (Decision, error) {
	c.n.Add(1)
	return c.Backend.PrepareDecision(ctx, id, reviewed, approve)
}

func (c *counting) JoinTexts(ctx context.Context, d *admin.Decoded) map[string]string {
	c.n.Add(1)
	return c.Backend.JoinTexts(ctx, d)
}

func (c *counting) JoinTextFor(ctx context.Context, tokenID string) (string, error) {
	c.n.Add(1)
	return c.Backend.JoinTextFor(ctx, tokenID)
}

func (c *counting) NewID(prefix string) (string, error) {
	return c.Backend.NewID(prefix)
}

func (c *counting) DNSRecords(ctx context.Context) (string, []*apiv1.DNSRecord, error) {
	c.n.Add(1)
	return c.Backend.DNSRecords(ctx)
}

func (c *counting) Routes(ctx context.Context) ([]*apiv1.Route, error) {
	c.n.Add(1)
	return c.Backend.Routes(ctx)
}

func (c *counting) Explain(ctx context.Context, from, to, proto string, port uint32) (*apiv1.ExplainReachabilityResponse, error) {
	c.n.Add(1)
	return c.Backend.Explain(ctx, from, to, proto, port)
}

func (c *counting) Paths(ctx context.Context) (*apiv1.ListPathsResponse, error) {
	c.n.Add(1)
	return c.Backend.Paths(ctx)
}

func (c *counting) ExitNodes(ctx context.Context) (*apiv1.ListExitNodesResponse, error) {
	c.n.Add(1)
	return c.Backend.ExitNodes(ctx)
}

func (c *counting) K8sClusters(ctx context.Context) (*apiv1.ListK8SClustersResponse, error) {
	c.n.Add(1)
	return c.Backend.K8sClusters(ctx)
}

func (c *counting) PutK8sClusterOp(ctx context.Context, s admin.K8sClusterSpec) (*raftv1.PutK8SCluster, error) {
	c.n.Add(1)
	return c.Backend.PutK8sClusterOp(ctx, s)
}

func (c *counting) K8sClusterRemoveOp(ctx context.Context, name string) (*raftv1.Operation, error) {
	c.n.Add(1)
	return c.Backend.K8sClusterRemoveOp(ctx, name)
}

func (c *counting) K8sServiceOp(ctx context.Context, cluster, service string, approve bool, request string) (*raftv1.Operation, error) {
	c.n.Add(1)
	return c.Backend.K8sServiceOp(ctx, cluster, service, approve, request)
}

func (c *counting) DeviceServices(ctx context.Context, removed bool) (*apiv1.ListDeviceServicesResponse, error) {
	c.n.Add(1)
	return c.Backend.DeviceServices(ctx, removed)
}

func (c *counting) WireGuard(ctx context.Context) (*apiv1.ListWireGuardResponse, error) {
	c.n.Add(1)
	return c.Backend.WireGuard(ctx)
}

func (c *counting) WireGuardPeerFile(ctx context.Context, peerID string, private []byte) (string, error) {
	c.n.Add(1)
	return c.Backend.WireGuardPeerFile(ctx, peerID, private)
}

func (c *counting) AddWireGuardPeerOp(ctx context.Context, s admin.WireGuardPeerSpec) (*raftv1.AddWireGuardPeer, []byte, error) {
	c.n.Add(1)
	return c.Backend.AddWireGuardPeerOp(ctx, s)
}

func (c *counting) Profiles(ctx context.Context) ([]*apiv1.Profile, error) {
	c.n.Add(1)
	return c.Backend.Profiles(ctx)
}

func (c *counting) NewJoinToken(tok *raftv1.CreateToken, valid time.Duration) (string, error) {
	c.n.Add(1)
	return c.Backend.NewJoinToken(tok, valid)
}

func (c *counting) JoinDescriptorWait(ctx context.Context, token string) (string, string, error) {
	c.n.Add(1)
	return c.Backend.JoinDescriptorWait(ctx, token)
}

func (c *counting) ReplacedDevice(ctx context.Context, ref string) (*apiv1.Device, error) {
	c.n.Add(1)
	return c.Backend.ReplacedDevice(ctx, ref)
}

func (c *counting) Revisions(ctx context.Context, limit uint32) ([]*apiv1.Revision, error) {
	c.n.Add(1)
	return c.Backend.Revisions(ctx, limit)
}

func (c *counting) Rebase(ctx context.Context, id string) (string, *apiv1.Effects, error) {
	c.n.Add(1)
	return c.Backend.Rebase(ctx, id)
}

func (c *counting) Nodes(ctx context.Context) (*apiv1.ListNodesResponse, error) {
	c.n.Add(1)
	return c.Backend.Nodes(ctx)
}

func (c *counting) NodeMetrics(ctx context.Context, id string) (*apiv1.GetMetricsResponse, error) {
	c.n.Add(1)
	return c.Backend.NodeMetrics(ctx, id)
}

func (c *counting) NodeLogs(ctx context.Context, id string, req *apiv1.StreamLogsRequest, fn func(*apiv1.LogEntry)) error {
	c.n.Add(1)
	return c.Backend.NodeLogs(ctx, id, req, fn)
}

func (c *counting) NodeSpans(ctx context.Context, id string, req *apiv1.StreamSpansRequest, fn func(*apiv1.SpanEntry)) error {
	c.n.Add(1)
	return c.Backend.NodeSpans(ctx, id, req, fn)
}

func (c *counting) AddNodeOp(ctx context.Context, requestText, role string, root sign.Signer) (proto.Message, error) {
	c.n.Add(1)
	return c.Backend.AddNodeOp(ctx, requestText, role, root)
}

func (c *counting) SetNodeRoleOp(ctx context.Context, name, role string, root sign.Signer) (proto.Message, error) {
	c.n.Add(1)
	return c.Backend.SetNodeRoleOp(ctx, name, role, root)
}

func (c *counting) RemoveNodeOp(ctx context.Context, name string, root sign.Signer) (proto.Message, error) {
	c.n.Add(1)
	return c.Backend.RemoveNodeOp(ctx, name, root)
}

func (c *counting) EndpointsOfHosts(ctx context.Context, nodeID string, hosts []string, nebulaPort, apiPort int) ([]string, []string, error) {
	c.n.Add(1)
	return c.Backend.EndpointsOfHosts(ctx, nodeID, hosts, nebulaPort, apiPort)
}

func (c *counting) SetConfigAgreementOp(ctx context.Context, enabled bool, root sign.Signer) (proto.Message, error) {
	c.n.Add(1)
	return c.Backend.SetConfigAgreementOp(ctx, enabled, root)
}

func (c *counting) SetEntitlementsOp(ctx context.Context, required bool, root sign.Signer) (proto.Message, error) {
	c.n.Add(1)
	return c.Backend.SetEntitlementsOp(ctx, required, root)
}

func (c *counting) ManifestSwitches(ctx context.Context) (agreement, entitlements bool, err error) {
	c.n.Add(1)
	return c.Backend.ManifestSwitches(ctx)
}

func (c *counting) SetNodeCredentialsOp(ctx context.Context, name string, on bool, root sign.Signer) (proto.Message, error) {
	c.n.Add(1)
	return c.Backend.SetNodeCredentialsOp(ctx, name, on, root)
}

func (c *counting) CredentialRolesOp(ctx context.Context, root sign.Signer) (proto.Message, []string, error) {
	c.n.Add(1)
	return c.Backend.CredentialRolesOp(ctx, root)
}

func (c *counting) Features(ctx context.Context) (*apiv1.ListFeaturesResponse, error) {
	c.n.Add(1)
	return c.Backend.Features(ctx)
}

func (c *counting) IssueUnmanaged(ctx context.Context, device string) (*apiv1.IssueUnmanagedCertificateResponse, error) {
	c.n.Add(1)
	return c.Backend.IssueUnmanaged(ctx, device)
}

func (c *counting) Rollout(ctx context.Context) (*apiv1.GetRolloutResponse, error) {
	c.n.Add(1)
	return c.Backend.Rollout(ctx)
}

func (c *counting) Backup(ctx context.Context) (*apiv1.BackupResponse, error) {
	c.n.Add(1)
	return c.Backend.Backup(ctx)
}

func (c *counting) SetCredentials(ctx context.Context, cr admin.Credentials) ([]string, error) {
	c.n.Add(1)
	return c.Backend.SetCredentials(ctx, cr)
}

func (c *counting) Settings(ctx context.Context, device string) (*apiv1.ListSettingsResponse, error) {
	c.n.Add(1)
	return c.Backend.Settings(ctx, device)
}

func (c *counting) BeginWebAuthn(ctx context.Context, kind, login, origin string) ([]byte, *signv1.Signed, error) {
	c.n.Add(1)
	return c.Backend.BeginWebAuthn(ctx, kind, login, origin)
}

func (c *counting) LoginWebAuthn(ctx context.Context, challenge *signv1.Signed, response []byte) error {
	c.n.Add(1)
	return c.Backend.LoginWebAuthn(ctx, challenge, response)
}

func (c *counting) StepUpWebAuthn(ctx context.Context, challenge *signv1.Signed, response []byte) error {
	c.n.Add(1)
	return c.Backend.StepUpWebAuthn(ctx, challenge, response)
}

func (c *counting) StepUpWebAuthnFor(ctx context.Context, changeSetHash []byte, challenge *signv1.Signed, response []byte) error {
	c.n.Add(1)
	return c.Backend.StepUpWebAuthnFor(ctx, changeSetHash, challenge, response)
}

func (c *counting) RegisterPasskey(ctx context.Context, name string, challenge *signv1.Signed, response []byte) error {
	c.n.Add(1)
	return c.Backend.RegisterPasskey(ctx, name, challenge, response)
}

func (c *counting) RemovePasskey(ctx context.Context, id string) error {
	c.n.Add(1)
	return c.Backend.RemovePasskey(ctx, id)
}

func (c *counting) OwnCredentials(ctx context.Context) ([]*apiv1.OwnCredential, error) {
	c.n.Add(1)
	return c.Backend.OwnCredentials(ctx)
}

func (c *counting) BeginOidc(ctx context.Context, req *apiv1.BeginOidcLoginRequest) (*apiv1.BeginOidcLoginResponse, error) {
	c.n.Add(1)
	return c.Backend.BeginOidc(ctx, req)
}

func (c *counting) CompleteOidc(ctx context.Context, req *apiv1.CompleteOidcLoginRequest) (bool, error) {
	c.n.Add(1)
	return c.Backend.CompleteOidc(ctx, req)
}

func (c *counting) ListIdps(ctx context.Context) ([]*apiv1.Idp, error) {
	c.n.Add(1)
	return c.Backend.ListIdps(ctx)
}

func (c *counting) IdentityRules(ctx context.Context) (string, error) {
	c.n.Add(1)
	return c.Backend.IdentityRules(ctx)
}

func (c *counting) ListIdpsFull(ctx context.Context) (*apiv1.ListIdpsResponse, error) {
	c.n.Add(1)
	return c.Backend.ListIdpsFull(ctx)
}

func (c *counting) IdpDescriptor(ctx context.Context, idp string, valid time.Duration) (string, error) {
	c.n.Add(1)
	return c.Backend.IdpDescriptor(ctx, idp, valid)
}

func (c *counting) IdpGroups(ctx context.Context, idp string) (*apiv1.ListIdpGroupsResponse, error) {
	c.n.Add(1)
	return c.Backend.IdpGroups(ctx, idp)
}

func (c *counting) Edges(ctx context.Context) ([]*apiv1.EdgeAttachment, error) {
	c.n.Add(1)
	return c.Backend.Edges(ctx)
}

func (c *counting) AccessRequests(ctx context.Context) (*apiv1.ListAccessRequestsResponse, error) {
	c.n.Add(1)
	return c.Backend.AccessRequests(ctx)
}

func (c *counting) ScimState(ctx context.Context, idp string) (*apiv1.GetScimStateResponse, error) {
	c.n.Add(1)
	return c.Backend.ScimState(ctx, idp)
}

func (c *counting) AccessDecisionOp(ctx context.Context, ref string, owner *admin.AccessOwner) (*raftv1.DecideAccessRequest, error) {
	c.n.Add(1)
	return c.Backend.AccessDecisionOp(ctx, ref, owner)
}

func (c *counting) GroupIdpOp(ctx context.Context, group, idp, value string) (*raftv1.SetGroupIdp, error) {
	c.n.Add(1)
	return c.Backend.GroupIdpOp(ctx, group, idp, value)
}

func (c *counting) PutIdpOp(ctx context.Context, spec admin.IdpSpec) (*raftv1.PutIdp, error) {
	c.n.Add(1)
	return c.Backend.PutIdpOp(ctx, spec)
}

func (c *counting) LinkUserIdpOp(ctx context.Context, login, idp, key string) (*raftv1.SetUserIdp, error) {
	c.n.Add(1)
	return c.Backend.LinkUserIdpOp(ctx, login, idp, key)
}

func (c *counting) ConfigStatus(ctx context.Context) (*apiv1.StatusResponse, error) {
	c.n.Add(1)
	return c.Backend.ConfigStatus(ctx)
}

func (c *counting) ExportDocument(ctx context.Context, types []string) (*apiv1.ExportResponse, error) {
	c.n.Add(1)
	return c.Backend.ExportDocument(ctx, types)
}

func (c *counting) PlanDocument(ctx context.Context, document []byte, secrets ...string) (*apiv1.PlanResponse, error) {
	c.n.Add(1)
	return c.Backend.PlanDocument(ctx, document, secrets...)
}

func (c *counting) SealIdpSecrets(ctx context.Context, plan *apiv1.PlanResponse, secrets map[string]string) error {
	c.n.Add(1)
	return c.Backend.SealIdpSecrets(ctx, plan, secrets)
}

func (c *counting) ProposeDocument(ctx context.Context, plan *apiv1.PlanResponse, origin string, replace bool) (*apiv1.ProposeResponse, error) {
	c.n.Add(1)
	return c.Backend.ProposeDocument(ctx, plan, origin, replace)
}

func (c *counting) ApprovalAttestation(ctx context.Context) (*apiv1.Document, error) {
	c.n.Add(1)
	return c.Backend.ApprovalAttestation(ctx)
}

func (c *counting) Proposers(ctx context.Context) ([]*apiv1.Proposer, error) {
	c.n.Add(1)
	return c.Backend.Proposers(ctx)
}

func (c *counting) ProposerTargets(ctx context.Context) ([]byte, []*apiv1.ProposerTarget, error) {
	c.n.Add(1)
	return c.Backend.ProposerTargets(ctx)
}

func (c *counting) NetworkID() string {
	c.n.Add(1)
	return c.Backend.NetworkID()
}
