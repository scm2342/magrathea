package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/user"
	"slices"
	"strconv"
	"strings"
	"time"

	"connectrpc.com/connect"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	"github.com/scm2342/magrathea/gen/magrathea/local/v1/localv1connect"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/polkit"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/proto"
)

type peerKey struct{}

type peerUIDKey struct{}

// withPeer is the context of a call of the user name with the uid.
func withPeer(ctx context.Context, name string, uid uint32) context.Context {
	return context.WithValue(context.WithValue(ctx, peerKey{}, name), peerUIDKey{}, uid)
}

// settingsCaller checks the right to change the settings of this host (F26 of the security review): root, the user
// of the agent, or a member of the settings group. The socket group gives only the signatures.
func (a *Agent) settingsCaller(ctx context.Context) error {
	if granted(ctx, actionSettings) {
		return nil // the check of the call (authorizeCalls: the groups or polkit, ADR-0069)
	}
	uid, ok := ctx.Value(peerUIDKey{}).(uint32)
	if !ok {
		return connect.NewError(connect.CodePermissionDenied, errors.New("unknown caller"))
	}
	if uid == 0 || int(uid) == a.ownUID {
		return nil
	}
	if g := a.opt.SettingsGroup; g != "" {
		if grp, err := user.LookupGroup(g); err == nil {
			if u, err := user.LookupId(strconv.FormatUint(uint64(uid), 10)); err == nil {
				if gids, err := u.GroupIds(); err == nil && slices.Contains(gids, grp.Gid) {
					return nil
				}
			}
		}
	}
	return connect.NewError(connect.CodePermissionDenied, fmt.Errorf("the settings of this host need root (sudo) or "+
		"the group %s", cmpOr(a.opt.SettingsGroup, "of the settings")))
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// ServeSocket serves the agent socket (plans/13, ADR-0027) at path until ctx ends. The socket has mode 0660 and the
// group group (only its members can use it). The agent learns the calling user from the kernel (SO_PEERCRED).
func (a *Agent) ServeSocket(ctx context.Context, path, group string) error {
	_, h := localv1connect.NewLocalAgentServiceHandler(&localService{a})
	return a.serveHandler(ctx, path, group, h)
}

// serveHandler serves h on the socket at path (mode 0660, the group group) with the caller of each connection.
func (a *Agent) serveHandler(ctx context.Context, path, group string, h http.Handler) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	l, err := net.Listen("unix", path)
	if err != nil {
		return err
	}
	a.probePolkit(ctx)
	// ADR-0069: with polkit, each local user can reach the socket, and the check of each call decides.
	mode := os.FileMode(socketModeGroupOnly)
	if a.authz.pk != nil {
		mode = socketModeOpen
	}
	if err := os.Chmod(path, mode); err != nil {
		l.Close()
		return err
	}
	if group != "" {
		g, err := user.LookupGroup(group)
		if err != nil {
			l.Close()
			return err
		}
		gid, _ := strconv.Atoi(g.Gid)
		// On macOS the socket has the group of its folder (the supervisor makes the folder with the group admin), and
		// a process may only chown to its own groups (plan 51).
		if groupIs(path, gid) {
			gid = -1
		}
		if err := os.Chown(path, -1, gid); err != nil {
			l.Close()
			return fmt.Errorf("agent: socket group %s: %w", group, err)
		}
	}
	if pc, ok := a.authz.pk.(*polkit.Checker); ok {
		// P-15: the kept answers end when the authorizations of polkit change.
		if ch, err := pc.Changed(ctx); err == nil {
			go func() {
				for range ch {
					a.authz.clearCache()
				}
			}()
		} else {
			a.log.Warn("polkit: no signal Changed; the kept answers end after their time", "error", err)
		}
	}
	srv := &http.Server{
		Handler:           a.authorizeCalls(h),
		ReadHeaderTimeout: 10 * time.Second,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			name := ""
			pid, uid, err := peerCred(c)
			if err != nil {
				return context.WithValue(ctx, peerKey{}, name)
			}
			name = "uid:" + strconv.FormatUint(uint64(uid), 10)
			if u, err := user.LookupId(strconv.FormatUint(uint64(uid), 10)); err == nil {
				name = u.Username
			}
			// P-04: the process of the connection, once at the accept (its start time: 0 when /proc hides it).
			start, puid, err := a.authz.procStart(pid)
			if err != nil || puid != uid {
				start = 0
			}
			return context.WithValue(withPeer(ctx, name, uid), callerKey{}, caller{pid: pid, uid: uid, start: start})
		},
	}
	go func() {
		<-ctx.Done()
		// The answers in progress first (for example the result of the guided onboarding), at most 2 s.
		sctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if srv.Shutdown(sctx) != nil {
			srv.Close()
		}
	}()
	a.log.Info("agent socket", "path", path, "group", group)
	if err := srv.Serve(newUIDLimitListener(l, connLimitPerUID)); err != nil && !errors.Is(err, http.ErrServerClosed) { // S-80
		return err
	}
	return nil
}

type localService struct{ a *Agent }

func peer(ctx context.Context) (string, error) {
	p, _ := ctx.Value(peerKey{}).(string)
	if p == "" {
		return "", connect.NewError(connect.CodePermissionDenied, errors.New("unknown caller"))
	}
	return p, nil
}

func (l *localService) GetIdentity(ctx context.Context, _ *connect.Request[localv1.GetIdentityRequest]) (*connect.Response[localv1.GetIdentityResponse], error) {
	p, err := peer(ctx)
	if err != nil {
		return nil, err
	}
	a := l.a
	targets := a.targets()
	a.mu.RLock()
	defer a.mu.RUnlock()
	resp := &localv1.GetIdentityResponse{DeviceId: a.state.DeviceID, NetworkId: a.chain.Current().GetNetworkId(),
		NetworkName: a.state.NetworkName, NodeId: a.state.NodeID, Pins: a.state.Pins, OsUser: p}
	resp.NetworkFingerprint, _ = hex.DecodeString(a.state.Fingerprint) // release 0.40: the token of a proposer
	for _, t := range targets {
		resp.Targets = append(resp.Targets, &localv1.Target{Base: t.base, NodeId: t.node, Pins: t.pins, Overlay: t.overlay})
		if t.node == a.state.NodeID {
			resp.Bases = append(resp.Bases, t.base) // for older clients: the node of the join descriptor
		}
	}
	return connect.NewResponse(resp), nil
}

// SignRequestHeader signs an API request for the node of this device, with the caller as the operating-system user.
func (l *localService) SignRequestHeader(ctx context.Context, req *connect.Request[localv1.SignRequestHeaderRequest]) (*connect.Response[localv1.SignRequestHeaderResponse], error) {
	p, err := peer(ctx)
	if err != nil {
		return nil, err
	}
	m := req.Msg
	if !strings.HasPrefix(m.GetPath(), "/magrathea.api.v1.") || len(m.GetBodySha256()) != sha256.Size {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("only Magrathea API requests"))
	}
	// P-01 (ADR-0070): the self-revocation only through the call Forget.
	if m.GetPath() == apiv1connect.EnrollServiceLeaveNetworkProcedure {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("the self-revocation only through magrathea forget"))
	}
	// S-70 (SR-2026-12-03): only the services of the frontends; the AgentService is the device itself (its reports,
	// renewals and configuration), not a user of the host.
	if !frontendService(m.GetPath()) {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("the agent signs only the calls of the frontends"))
	}
	var hash [32]byte
	copy(hash[:], m.GetBodySha256())
	node := m.GetNodeId()
	if node == "" {
		node = l.a.state.NodeID
	} else if !l.a.isServerNode(node) {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("not a server node of the manifest"))
	}
	h, err := sign.SignRequestHash(l.a.signer(), m.GetMethod(), m.GetPath(), node, p, hash, l.a.opt.Now().Add(l.a.clock.Offset()), nil)
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	return connect.NewResponse(&localv1.SignRequestHeaderResponse{Header: h}), nil
}

// checkSession verifies a session of the caller: signed by a node of the verified manifest, for this device and
// the calling operating-system user, not expired. (The server also checks revocations.)
func (a *Agent) checkSession(s *signv1.Signed, osUser string) (*signv1.Session, error) {
	sess := &signv1.Session{}
	if s == nil || proto.Unmarshal(s.GetBody(), sess) != nil {
		return nil, errors.New("a session is necessary (magrathea login)")
	}
	a.mu.RLock()
	nodes := a.chain.Current().GetNodes()
	a.mu.RUnlock()
	for _, n := range nodes {
		if n.GetId() != sess.GetIssuerNodeId() {
			continue
		}
		key := sign.PublicKey{Algorithm: signv1.Algorithm_ALGORITHM_ED25519, Key: n.GetApiPubkey()}
		if err := sign.VerifyAll(sign.PurposeSession, s, key); err != nil {
			return nil, err
		}
		if sess.GetDeviceId() != a.state.DeviceID || sess.GetOsUser() != osUser || sess.GetExpiresMs() <= a.opt.Now().UnixMilli() {
			return nil, errors.New("the session is not for this device and user, or expired")
		}
		return sess, nil
	}
	return nil, errors.New("the session is not from a node of the network")
}

// Sign signs only bodies that the agent understands (plans/13): change sets and approvals of the user of the
// caller's session, the revocation of the caller's own session, and credential changes of this device (with the
// caller's session, or without a session for the first credentials; the FSM enforces that).
func (l *localService) Sign(ctx context.Context, req *connect.Request[localv1.SignRequest]) (*connect.Response[localv1.SignResponse], error) {
	osUser, err := peer(ctx)
	if err != nil {
		return nil, err
	}
	a := l.a
	m := req.Msg
	deny := func(format string, args ...any) error {
		return connect.NewError(connect.CodePermissionDenied, fmt.Errorf(format, args...))
	}
	purpose := sign.Purpose(m.GetPurpose())
	switch purpose {
	case sign.PurposeChangeSet:
		cs := &raftv1.ChangeSet{}
		if proto.Unmarshal(m.GetBody(), cs) != nil || cs.GetVersion() != 1 || cs.GetNetworkId() != a.chain.Current().GetNetworkId() {
			return nil, deny("not a change set of this network")
		}
		sess, err := a.checkSession(m.GetSession(), osUser)
		if err != nil || sess.GetUserId() != cs.GetAuthorUserId() {
			return nil, deny("change set: %v", orMismatch(err))
		}
	case sign.PurposeApproval:
		ap := &raftv1.Approval{}
		if proto.Unmarshal(m.GetBody(), ap) != nil || ap.GetVersion() != 1 {
			return nil, deny("not an approval")
		}
		sess, err := a.checkSession(m.GetSession(), osUser)
		if err != nil || sess.GetUserId() != ap.GetUserId() {
			return nil, deny("approval: %v", orMismatch(err))
		}
	case sign.PurposeLogout:
		r := &raftv1.SessionRevocation{}
		if proto.Unmarshal(m.GetBody(), r) != nil || r.GetVersion() != 1 || r.GetDeviceId() != a.state.DeviceID {
			return nil, deny("not a revocation for this device")
		}
		sess, err := a.checkSession(m.GetSession(), osUser)
		if err != nil || sess.GetSessionId() != r.GetSessionId() {
			return nil, deny("logout: %v", orMismatch(err))
		}
	case sign.PurposeCredential:
		c := &raftv1.CredentialChange{}
		if proto.Unmarshal(m.GetBody(), c) != nil || c.GetVersion() != 1 || c.GetDeviceId() != a.state.DeviceID {
			return nil, deny("not a credential change for this device")
		}
		if c.GetSession() != nil {
			sess, err := a.checkSession(c.GetSession(), osUser)
			if err != nil || sess.GetUserId() != c.GetUserId() {
				return nil, deny("credential change: %v", orMismatch(err))
			}
		} else if err := a.joinerRight(ctx, req.Header().Get(InteractiveHeader) == "1", actionCredentialOther); err != nil {
			// S-71 (SR-2026-12-03): the first credentials (no session) only for the user who joined the host, root
			// and the group; with polkit each user of an active local session reaches Sign.
			return nil, deny("the first credentials of a user: %v", err)
		}
	case sign.PurposeConsent: // release 0.35 (plan 47 §4.2): an acceptance of the user of the session on this device
		acc := &signv1.Acceptance{}
		if proto.Unmarshal(m.GetBody(), acc) != nil || acc.GetVersion() != 1 || acc.GetDeviceId() != a.state.DeviceID ||
			acc.GetNetworkId() != a.chain.Current().GetNetworkId() {
			return nil, deny("not an acceptance for this device")
		}
		sess, err := a.checkSession(m.GetSession(), osUser)
		if err != nil || sess.GetUserId() != acc.GetUserId() {
			return nil, deny("acceptance: %v", orMismatch(err))
		}
	default:
		return nil, deny("the agent does not sign for the purpose %q", purpose)
	}
	signed, err := sign.Sign(purpose, m.GetBody(), a.signer())
	if err != nil {
		return nil, err
	}
	a.log.Info("signed for a local frontend", "purpose", purpose, "os_user", osUser)
	return connect.NewResponse(&localv1.SignResponse{Signed: signed}), nil
}

func orMismatch(err error) error {
	if err != nil {
		return err
	}
	return errors.New("the session is for another user or session")
}

// isServerNode reports whether id is a server node of the current manifest.
func (a *Agent) isServerNode(id string) bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	for _, n := range a.chain.Current().GetNodes() {
		if n.GetId() == id {
			return true
		}
	}
	return false
}

// frontendServices are the services that a frontend calls through the agent socket (S-70).
var frontendServices = []string{"/magrathea.api.v1.AuthService/", "/magrathea.api.v1.AdminService/",
	"/magrathea.api.v1.ChangeService/", "/magrathea.api.v1.MonitorService/", "/magrathea.api.v1.EnrollService/",
	"/magrathea.api.v1.ConfigService/"} // plan 43

// frontendService reports whether path is a call of a service of the frontends.
func frontendService(path string) bool {
	for _, p := range frontendServices {
		if strings.HasPrefix(path, p) {
			return true
		}
	}
	return false
}
