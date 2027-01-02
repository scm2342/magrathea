package agent

// Who may do which call of the agent socket (ADR-0069, ADR-0070; plan 41 §2.7, §2.8). A table maps each call to a
// polkit action; a call without an entry is refused. Root, the user of the agent and the members of the groups get
// their actions from the agent itself, without D-Bus (P-08). Polkit decides only for the other callers, with the
// process of the connection (its PID and its start time at the accept, P-04). Each error of polkit is a refusal.

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"connectrpc.com/connect"
	"github.com/scm2342/magrathea/internal/polkit"
	"github.com/scm2342/magrathea/internal/ratelimit"
)

// The polkit actions of the agent (contrib/polkit/org.magrathea.agent.policy).
const (
	actionUse         = "org.magrathea.agent.use"
	actionJoin        = "org.magrathea.agent.join"
	actionSwitch      = "org.magrathea.agent.switch"
	actionSwitchOther = "org.magrathea.agent.switch-other"
	actionForget      = "org.magrathea.agent.forget"
	actionForgetOther = "org.magrathea.agent.forget-other"
	// actionCredentialOther: the first credentials of a user signed for a user who did not join the host (S-71).
	actionCredentialOther = "org.magrathea.agent.credential-other"
	actionSettings        = "org.magrathea.agent.settings"
	// actionGrant: the acceptance or the withdrawal of a grant of the host (release 0.40, plan 47 §6.1 to §6.3: the debug
	// grant, the carrier grant, the locked settings): the own password.
	actionGrant = "org.magrathea.agent.grant"
	// actionGrantOther: a grant of a host that another user joined (S-193, S-227): the password of an admin.
	actionGrantOther = "org.magrathea.agent.grant-other"
	// actionService: a change of the services of the host (release 0.51, plan 61 §8: the local backends): the own
	// password; actionServiceOther: of a host that another user joined: the password of an admin.
	actionService      = "org.magrathea.agent.service"
	actionServiceOther = "org.magrathea.agent.service-other"
	// actionProve: the consent to proofs of the device ID for an audience, and its withdrawal (release 0.60, plan 79
	// §4.11): the own password; actionProveOther: of a host that another user joined: the password of an admin.
	actionProve      = "org.magrathea.agent.prove"
	actionProveOther = "org.magrathea.agent.prove-other"
)

// callActions is the action of each call of the socket (P-03: the debug consent needs the settings right).
var callActions = map[string]string{
	"/magrathea.local.v1.LocalAgentService/GetIdentity":       actionUse,
	"/magrathea.local.v1.LocalAgentService/SignRequestHeader": actionUse,
	"/magrathea.local.v1.LocalAgentService/Sign":              actionUse,
	"/magrathea.local.v1.LocalAgentService/GetStatus":         actionUse,
	"/magrathea.local.v1.LocalAgentService/WatchStatus":       actionUse,
	"/magrathea.local.v1.LocalAgentService/GetSettings":       actionUse,
	"/magrathea.local.v1.LocalAgentService/GetDebug":          actionUse,
	"/magrathea.local.v1.LocalAgentService/SetExit":           actionSettings,
	"/magrathea.local.v1.LocalAgentService/CloseTunnel":       actionSettings,
	"/magrathea.local.v1.LocalAgentService/SetOverride":       actionSettings,
	"/magrathea.local.v1.LocalAgentService/SetAdvanced":       actionSettings,
	"/magrathea.local.v1.LocalAgentService/SetDebug":          actionSettings,
	"/magrathea.local.v1.LocalAgentService/ListGrants":        actionUse,
	"/magrathea.local.v1.LocalAgentService/ListSentReports":   actionUse,
	"/magrathea.local.v1.LocalAgentService/SetGrant":          actionGrant,
	"/magrathea.local.v1.LocalAgentService/EndDebug":          actionUse,
	"/magrathea.local.v1.LocalAgentService/SetConnected":      actionSwitch, // the handler asks switch-other
	"/magrathea.local.v1.LocalAgentService/Forget":            actionForget, // the handler asks forget-other
	"/magrathea.local.v1.LocalAgentService/StartOnboard":      actionJoin,
	"/magrathea.local.v1.LocalAgentService/WatchOnboard":      actionJoin,
	"/magrathea.local.v1.LocalAgentService/AnswerOnboard":     actionJoin,
	"/magrathea.local.v1.LocalAgentService/CancelOnboard":     actionJoin,
	// The checked credential key (ADR-0078): public, as the identity.
	"/magrathea.local.v1.LocalAgentService/GetCredentialKey": actionUse,
	// Plan 60 §3.4: the check of an attachment; public, as the identity (the frontend gives the document).
	"/magrathea.local.v1.LocalAgentService/CheckAttachment": actionUse,
	// Plan 61 §8: the services of the host; the handler asks service-other.
	"/magrathea.local.v1.LocalAgentService/ListServices":      actionUse,
	"/magrathea.local.v1.LocalAgentService/SetServiceBackend": actionService,
	// PublishService and StartService: inside the pre-approval the action use is enough; else the handler asks for
	// the action service (publishService). StopService is the safe direction.
	"/magrathea.local.v1.LocalAgentService/PublishService":  actionUse,
	"/magrathea.local.v1.LocalAgentService/StartService":    actionUse,
	"/magrathea.local.v1.LocalAgentService/StopService":     actionUse,
	"/magrathea.local.v1.LocalAgentService/StopAllServices": actionUse,
	"/magrathea.local.v1.LocalAgentService/SetServiceAllow": actionService,
	"/magrathea.local.v1.LocalAgentService/RemoveService":   actionService,
	// Plan 68 §4.6: a renewal at once after a login; the handler clears the mark of connection.end_session only for
	// the user who joined the host, root, the user of the agent and the socket group.
	"/magrathea.local.v1.LocalAgentService/RenewNow": actionUse,
	// Plan 75 (ADR-0103): the local diagnostic capture. The start and the export: the settings (the file has the DNS
	// names of all users of the host); the status, the stop and the delete: the use (the safe direction).
	"/magrathea.local.v1.LocalAgentService/StartCapture":  actionSettings,
	"/magrathea.local.v1.LocalAgentService/ExportCapture": actionSettings,
	"/magrathea.local.v1.LocalAgentService/GetCapture":    actionUse,
	"/magrathea.local.v1.LocalAgentService/StopCapture":   actionUse,
	"/magrathea.local.v1.LocalAgentService/DeleteCapture": actionUse,
	// Plan 79 §4.11: a proof for an audience with the consent of the user: the use; the handler asks for the action
	// prove (and prove-other) for a new consent and for its withdrawal, and for prove-other at each proof of a user who
	// did not join (S-675).
	"/magrathea.local.v1.LocalAgentService/ProveDevice":         actionUse,
	"/magrathea.local.v1.LocalAgentService/ForgetProofAudience": actionUse,
}

// callErrors writes the refusals of authorizeCalls in the protocol of the request (Connect, gRPC or gRPC-Web).
var callErrors = connect.NewErrorWriter()

// InteractiveHeader is the header of a frontend that lets polkit ask the user for a password (the tray, the web GUI,
// a terminal).
const InteractiveHeader = "Magrathea-Interactive"

// callerKey is the process of a connection: from SO_PEERCRED and /proc at the accept.
type callerKey struct{}

type caller struct {
	localUser
	pid   uint32
	start uint64 // the start time of the process at the accept; 0: unknown
}

// grantedKey is the action that the check of the call granted.
type grantedKey struct{}

// polkitChecker asks polkit (internal/polkit; a fake in the tests).
type polkitChecker interface {
	Check(ctx context.Context, s polkit.Subject, action string, interactive bool) (polkit.Result, error)
}

// authz is the state of the checks: polkit, its cache and the limit of checks for each user.
type authz struct {
	pk        polkitChecker // nil: no polkit (the groups only)
	procStart func(pid uint32) (uint64, uint32, error)
	mu        sync.Mutex
	cache     map[string]time.Time // pid:start:action -> the end of a "yes" without a password
	busy      map[string]int       // the checks in progress of each user
	now       func() time.Time
	refused   *ratelimit.Bucket // the log lines of refused calls, for each user (S-600)
	// joinedRule: the agent gives the user who joined the actions of joinedUserActions itself (Windows: no polkit and
	// no groups; plan 52 §4).
	joinedRule bool
}

const (
	polkitCacheFor      = 5 * time.Minute
	polkitMaxPerUser    = 4
	polkitWaitOf        = 5 * time.Second  // without a password dialog
	polkitWaitOfAsking  = 60 * time.Second // with a password dialog
	socketModeOpen      = 0o666
	socketModeGroupOnly = 0o660
)

// clearCache ends all kept answers (the signal Changed of polkit).
func (z *authz) clearCache() {
	z.mu.Lock()
	defer z.mu.Unlock()
	clear(z.cache)
}

// authorizeCalls wraps the handler of the socket: each call needs its action.
func (a *Agent) authorizeCalls(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r = r.WithContext(a.callerContext(r.Context())) // Windows: the user of the pipe client (ADR-0088)
		action, ok := callActions[r.URL.Path]
		if !ok {
			http.Error(w, "agent: an unknown call", http.StatusNotFound)
			return
		}
		r = r.WithContext(context.WithValue(r.Context(), callKey{}, r.URL.Path))
		if err := a.authorizeCall(r.Context(), action, r.Header.Get(InteractiveHeader) == "1"); err != nil {
			// A Connect error: the frontend shows the reason (not only "403 Forbidden").
			_ = callErrors.Write(w, r, connect.NewError(connect.CodePermissionDenied, err))
			return
		}
		h.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), grantedKey{}, action)))
	})
}

// callKey is the context key of the path of the call.
type callKey struct{}

// authorizeCall is authorize with a log line for a refusal. Each check of a call uses it: the first one for the action of
// the call, and the ones of the handlers for a second action (S-614: service, and the actions for another user).
func (a *Agent) authorizeCall(ctx context.Context, action string, interactive bool) error {
	err := a.authorize(ctx, action, interactive)
	if err != nil {
		a.logRefused(ctx, action, err)
	}
	return err
}

// logRefused logs a refused call of the socket (S-600), at most one line each 10 seconds for each user: a local user must
// not fill the journal.
func (a *Agent) logRefused(ctx context.Context, action string, err error) {
	path, _ := ctx.Value(callKey{}).(string)
	c, _ := ctx.Value(callerKey{}).(caller)
	if a.authz.refused.Allow(c.id, a.authz.now()) > 0 {
		return
	}
	a.log.Info("a call on the agent socket was refused", "call", path[strings.LastIndex(path, "/")+1:], "user", c.id,
		"pid", c.pid, "action", action, "error", err)
}

// granted reports whether the check of the call granted the action (the handlers that check again).
func granted(ctx context.Context, action string) bool {
	g, _ := ctx.Value(grantedKey{}).(string)
	return g == action
}

// authorize decides whether the caller of ctx may do the action.
func (a *Agent) authorize(ctx context.Context, action string, interactive bool) error {
	c, ok := ctx.Value(callerKey{}).(caller)
	if !ok {
		return errors.New("agent: unknown caller")
	}
	if a.privileged(c.localUser) {
		return nil
	}
	// P-08: the groups without D-Bus.
	group := a.opt.SocketGroup
	if action == actionSettings {
		group = a.opt.SettingsGroup
	}
	if action != actionSwitchOther && action != actionForgetOther && action != actionCredentialOther &&
		action != actionGrantOther && action != actionServiceOther && action != actionProveOther &&
		inGroup(c.localUser, group) {
		return nil
	}
	z := &a.authz
	if z.joinedRule && joinedUserActions[action] && a.joinedBy(c.localUser) {
		return nil
	}
	if z.pk == nil {
		if z.joinedRule {
			return fmt.Errorf("agent: %s needs an administrator (start the program with \"Run as administrator\")",
				action)
		}
		return fmt.Errorf("agent: %s needs root or the group %s", action, cmpOr(group, "of the socket"))
	}
	// P-04: the process of the call is the process of the accept (not a new one with the same PID).
	start, uid, err := z.procStart(c.pid)
	if err != nil || c.start == 0 || start != c.start || uid != c.uid {
		return errors.New("agent: the process of the call changed; try again")
	}
	key := fmt.Sprintf("%d:%d:%s", c.pid, c.start, action)
	now := z.now()
	z.mu.Lock()
	if end, ok := z.cache[key]; ok && now.Before(end) {
		z.mu.Unlock()
		return nil
	}
	if z.busy[c.id] >= polkitMaxPerUser {
		z.mu.Unlock()
		return errors.New("agent: too many checks of polkit at once for this user")
	}
	z.busy[c.id]++
	z.mu.Unlock()
	defer func() {
		z.mu.Lock()
		z.busy[c.id]--
		z.mu.Unlock()
	}()
	wait := polkitWaitOf
	if interactive {
		wait = polkitWaitOfAsking
	}
	cctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	res, err := z.pk.Check(cctx, polkit.Subject{PID: c.pid, StartTime: c.start, UID: c.uid}, action, interactive)
	switch {
	case err != nil:
		return fmt.Errorf("agent: polkit: %w", err)
	case !res.Authorized && res.Challenge:
		return fmt.Errorf("agent: %s needs a password (polkit) or the group %s: use a frontend in your desktop session, "+
			"or sudo", action, cmpOr(group, "of the socket"))
	case !res.Authorized:
		return fmt.Errorf("agent: polkit refused %s", action)
	}
	if !interactive {
		// Only a "yes" without a password is kept (P-15); polkit keeps the answers after a password itself.
		z.mu.Lock()
		z.cache[key] = now.Add(polkitCacheFor)
		z.mu.Unlock()
	}
	return nil
}

// probePolkit checks once that polkit answers and knows the actions of the agent (its policy file): a question for
// the agent itself. Without it, the agent uses the groups only, and the socket keeps the mode 0660.
func (a *Agent) probePolkit(ctx context.Context) {
	z := &a.authz
	if z.pk == nil {
		return
	}
	pid := uint32(os.Getpid())
	start, uid, err := z.procStart(pid)
	if err == nil {
		cctx, cancel := context.WithTimeout(ctx, polkitWaitOf)
		_, err = z.pk.Check(cctx, polkit.Subject{PID: pid, StartTime: start, UID: uid}, actionUse, false)
		cancel()
	}
	if err != nil {
		a.log.Warn("polkit does not answer, or does not know the actions of the agent: only root and the groups "+
			"can use the socket (ADR-0069)", "error", err)
		z.pk = nil
	}
}
