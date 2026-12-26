package server

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"

	"github.com/scm2342/magrathea/internal/textsafe"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/fsm"
	"github.com/scm2342/magrathea/internal/ids"
	"google.golang.org/protobuf/proto"
)

// Audit actions (plans/11, plans/15). The actor is a user ID, a device ID, a token ID, or "login:<name>" for an
// unknown login. Details are a small JSON object.
const (
	auditLogin               = "login"
	auditLoginFailed         = "login.failed"
	auditStepUp              = "step_up"
	auditStepUpFailed        = "step_up.failed"
	auditLogout              = "logout"
	auditLogoutUnmatched     = "logout.unmatched" // S-05: a back-channel logout token without a user
	auditCredentialSet       = "credential.set"
	auditChangeApplied       = "change_set.applied"
	auditChangeRejected      = "change_set.rejected"
	auditChangeProposed      = "change_set.proposed"
	auditChangeApproved      = "change_set.approved"
	auditChangeRejectedBy    = "change_set.rejected_by"
	auditBreakGlass          = "alert.break_glass"
	auditJoinDescriptor      = "join_descriptor.made"
	auditDeviceEnrolled      = "device.enrolled"
	auditAccessRequested     = "device.access_requested"
	auditKeysRotated         = "device.keys_rotated"
	auditDeviceLeft          = "device.left"           // release 0.33: "Forget network", the device revoked itself
	auditConsentAccept       = "consent.accept"        // release 0.35 (plan 47 §4.2): a user accepted a document
	auditConsentWithdraw     = "consent.withdraw"      // release 0.35: a user withdrew an acceptance
	auditConsentRestricted   = "consent.restricted"    // S-116: the step of the gate restricted a device
	auditWireGuardBridgeKeys = "wireguard.bridge_keys" // release 0.50 (plan 58 §9): the host recorded the keys of a bridge
	auditServiceKeys         = "service.keys"          // release 0.51 (plan 61 §5): the host recorded the key of a service
	auditServiceRequest      = "service.request"       // release 0.51 (plan 61 §4.3): a host published, changed or removed a service
	auditDeviceIdle          = "device.idle"           // release 0.28: a renewal refused by the idle or confirmation limit
	auditDeviceConfirmed     = "device.confirmed"      // release 0.28: a login of the owner confirmed the device
	auditIdpAuthTime         = "idp.auth_time"         // plan 68 §4.3: an IdP did not ask for the login again (a day)
	auditLimitLonger         = "device.limit_longer"   // plan 68 §4.1: a membership of an IdP made a limit longer
	auditConfigRollback      = "agent.config_rollback"
	auditUnmanagedCert       = "device.unmanaged_certificate"
	auditAlertLogins         = "alert.login_failures"
	auditAlertEnrollments    = "alert.enroll_failures"
	auditIdpFaulty           = "alert.idp_faulty"
	// Kubernetes Services (plan 56): the operator and the proxies, with the pod and the Kubernetes node.
	auditK8sLogin       = "k8s.login"
	auditK8sPublished   = "k8s.published"
	auditK8sUnpublished = "k8s.unpublished"
	auditK8sEnrolled    = "k8s.proxy_enrolled"
	auditK8sUnknownKey  = "alert.k8s_unknown_key" // a token with a key ID that the cluster object does not pin
	auditK8sRefused     = "k8s.token_refused"     // another refused token (S-341; at most 10 in an hour for each cluster)
	auditK8sIdentity    = "k8s.identity"          // plan 66 §4: a change set changed the field identity of a namespace entry
)

// audit writes an event into the local audit log (plans/07, plans/11). ReplicateLogs sends it to the cluster. The
// write does not need quorum. If the write fails, the event is in the operational log, and the metric
// magrathea_audit_events_total{result="error"} counts it; the request does not fail (the change is already
// committed).
func (s *Server) audit(ctx context.Context, actor, action, target string, details map[string]any) {
	now := s.cfg.Now()
	err := func() error {
		id, err := ids.New(ids.AuditEvent, now)
		if err != nil {
			return err
		}
		e := &raftv1.AuditEvent{Id: id, TimeMs: now.UnixMilli(), NodeId: s.cfg.NodeID, Actor: clip(textsafe.Clean(actor)),
			Action: action, Target: clip(textsafe.Clean(target))}
		if len(details) > 0 {
			b, err := json.Marshal(details)
			if err != nil {
				return err
			}
			if len(b) > fsm.MaxAuditDetails {
				b, _ = json.Marshal(map[string]any{"truncated": true})
			}
			e.Details = b
		}
		payload, err := proto.Marshal(e)
		if err != nil {
			return err
		}
		// A context that ends (for example, the client went away) must not lose the event.
		_, err = s.cfg.Local.ExecContext(context.WithoutCancel(ctx), `INSERT INTO local_audit_events VALUES (?, ?, ?, NULL)`,
			id, e.GetTimeMs(), payload)
		return err
	}()
	if err != nil {
		s.log.Error("audit event not written", "action", action, "actor", actor, "target", target, "details", details,
			"error", err)
		s.metrics.audit.WithLabelValues("error").Inc()
		return
	}
	s.metrics.audit.WithLabelValues("ok").Inc()
	s.kickLogs()
}

// clip shortens a field to the limit of the FSM, so that an event is not rejected for its length.
func clip(s string) string {
	if len(s) > 200 {
		return strings.ToValidUTF8(s[:200], "") + "…"
	}
	return s
}

// errText is the text of an error for the details of an event.
func errText(err error) string {
	var ce *connect.Error
	if errors.As(err, &ce) {
		return ce.Message()
	}
	return err.Error()
}

const (
	defaultAuditPage = 100
	maxAuditPage     = 1000
)

// ListAuditEvents lists the replicated audit events from the local replica (plans/11), the oldest first. The
// events of this node are in the list after the replication (some seconds).
func (a *adminService) ListAuditEvents(ctx context.Context, req *connect.Request[apiv1.ListAuditEventsRequest]) (*connect.Response[apiv1.ListAuditEventsResponse], error) {
	s := a.s
	if _, err := s.caller(ctx, readRoles); err != nil {
		return nil, err
	}
	size := int(req.Msg.GetPageSize())
	if size == 0 {
		size = defaultAuditPage
	}
	size = min(size, maxAuditPage)
	afterMs, afterID := req.Msg.GetSinceMs()-1, ""
	if t := req.Msg.GetPageToken(); t != "" {
		ms, id, ok := strings.Cut(t, "/")
		n, err := strconv.ParseInt(ms, 10, 64)
		if !ok || err != nil {
			return nil, invalid("malformed page token")
		}
		afterMs, afterID = n, id
	}
	rows, err := s.cfg.State.QueryContext(ctx, `SELECT id, time_ms, node_id, actor, action, target, coalesce(details, ''),
		coalesce(seq, 0), prev_hash, hash
		FROM audit_events WHERE (time_ms, id) > (?, ?) ORDER BY time_ms, id LIMIT ?`, afterMs, afterID, size+1)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	resp := &apiv1.ListAuditEventsResponse{}
	for rows.Next() {
		e := &apiv1.AuditEvent{}
		var details []byte
		if err := rows.Scan(&e.Id, &e.TimeMs, &e.NodeId, &e.Actor, &e.Action, &e.Target, &details, &e.Seq, &e.PrevHash,
			&e.Hash); err != nil {
			return nil, err
		}
		e.DetailsJson = string(details)
		resp.Events = append(resp.Events, e)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(resp.Events) > size {
		resp.Events = resp.Events[:size]
		last := resp.Events[size-1]
		resp.NextPageToken = strconv.FormatInt(last.GetTimeMs(), 10) + "/" + last.GetId()
	}
	return connect.NewResponse(resp), nil
}
