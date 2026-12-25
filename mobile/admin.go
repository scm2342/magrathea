package mobile

// The admin functions of the app (release 0.17, plan 29, question 134): the pending devices (approve or reject),
// the review and the decision of proposed change sets, and "add device" (a token for one new device of the own
// user, as a QR code). Each change shows the review of the server node first; the app confirms it, with a step-up
// (the password and the TOTP code) when the risk class needs one. The policy stays in the web GUI, the TUI and the
// CLI.

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/admin"
	"github.com/scm2342/magrathea/internal/errtext"
	"github.com/scm2342/magrathea/internal/labels"
)

// adminTimeout limits one admin call of the app.
const adminTimeout = time.Minute

// addDeviceValid is the validity of an "add device" token (as in the TUI and the web GUI).
const addDeviceValid = 24 * time.Hour

// pendingChange is the change of the last review: Confirm signs and submits it.
type pendingChange struct {
	mu     sync.Mutex
	title  string
	cl     *admin.Client // the client of the review: its prepared change set belongs to it
	submit func(ctx context.Context, cl *admin.Client) (changeResult, error)
	at     time.Time
}

// pendingLife is the time in which the user confirms a review.
const pendingLife = 10 * time.Minute

type changeResult struct {
	Notice   string `json:"notice"`
	JoinText string `json:"join_text,omitempty"` // add device: the MGJ1 text for the QR code
	Mode     string `json:"mode,omitempty"`      // add device: the approval mode of the new device
}

// reviewJSON is the JSON of a review for the app.
type reviewJSON struct {
	Title  string   `json:"title"`
	Note   string   `json:"note,omitempty"`
	Risk   string   `json:"risk"`
	Lines  []string `json:"lines"`
	StepUp bool     `json:"step_up"` // the confirmation needs the password and the TOTP code
}

// adminDevice is a device in the list of the app.
type adminDevice struct {
	ID               string `json:"id"`
	Name             string `json:"name"`
	Owner            string `json:"owner"`
	State            string `json:"state"` // pending, quarantined, active, suspended, revoked
	VerificationCode string `json:"verification_code,omitempty"`
	Restricted       bool   `json:"restricted,omitempty"` // auto-restricted: the approval promotes it
	Presence         string `json:"presence,omitempty"`   // "online via n1", "seen 3h ago" (release 0.19, plan 33)
	// Release 0.28 (plan 35): the state of the limits ("idle: ...", "confirmation due on ..."; empty: nothing to do), and
	// whether an admin confirms it (a service device).
	Idle        string `json:"idle,omitempty"`
	ConfirmIdle bool   `json:"confirm_idle,omitempty"`
	KillSwitch  string `json:"kill_switch,omitempty"` // release 0.35 (plan 28): "off", "always-on, not blocking"; empty: ok or unknown
	Firewall    string `json:"firewall,omitempty"`    // release 0.41 (plan 54): a gateway or an exit node; empty: managed, no warning
	Overlaps    string `json:"overlaps,omitempty"`    // questions 534, 535: the routes that overlap a local network of the device
}

// proposalJSON is a proposed change set in the list of the app.
type proposalJSON struct {
	ID         string   `json:"id"`
	Author     string   `json:"author"`
	Origin     string   `json:"origin,omitempty"`
	Risk       string   `json:"risk"`
	Lines      []string `json:"lines"`
	Operations []string `json:"operations"` // a short text of each operation
	Waits      bool     `json:"waits"`      // the decision of this user is missing
	Own        bool     `json:"own"`
}

func (c *Core) withClient(f func(ctx context.Context, cl *admin.Client) error) error {
	ctx, cancel := context.WithTimeout(context.Background(), adminTimeout)
	defer cancel()
	cl, err := c.client(ctx)
	if err != nil {
		return err
	}
	if err := f(ctx, cl); err != nil {
		return appText(err)
	}
	return c.saveSession(cl)
}

// appText is the error of a call of a server node for the app: the text of errtext with the next step in the app
// (plan 67 B8, ANDROID-07).
func appText(err error) error {
	if err == nil {
		return nil
	}
	return appError(errtext.Text(err, errtext.App))
}

func asJSON(v any) (string, error) {
	b, err := json.Marshal(v)
	return string(b), err
}

// Devices returns only the devices that wait for a decision of an admin (pending, quarantined, auto-restricted, an
// idle service device), without the server nodes, and the number of all devices (JSON: {"devices": [adminDevice],
// "total": n}). The Admin tab shows only these; a large network does not send all its devices to the app (plan 67
// B7, ANDROID-14).
func (c *Core) Devices() (string, error) {
	var out struct {
		Devices []adminDevice `json:"devices"`
		Total   int           `json:"total"`
	}
	out.Devices = []adminDevice{}
	err := c.withClient(func(ctx context.Context, cl *admin.Client) error {
		ds, err := cl.Devices(ctx)
		if err != nil {
			return err
		}
		out.Total = len(ds)
		for _, d := range ds {
			st := d.GetState()
			restricted := d.GetRestrictedUntilMs() > 0
			confirmIdle := admin.IdleText(d, time.Now()) != "" && strings.HasPrefix(d.GetOwner(), "profile:")
			if st != apiv1.DeviceState_DEVICE_STATE_PENDING && st != apiv1.DeviceState_DEVICE_STATE_QUARANTINED && !restricted && !confirmIdle {
				continue
			}
			out.Devices = append(out.Devices, adminDevice{ID: d.GetId(), Name: d.GetName(), Owner: d.GetOwner(),
				State: labels.State(st), VerificationCode: d.GetVerificationCode(), Restricted: restricted,
				Presence: admin.PresenceText(d, time.Now()), Idle: admin.IdleText(d, time.Now()), KillSwitch: admin.KillSwitchText(d), Firewall: admin.HostFirewallText(d),
				Overlaps:    admin.RouteOverlapText(d.GetRouteOverlaps()),
				ConfirmIdle: confirmIdle})
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	return asJSON(out)
}

// needsStepUp: a change of the risk class medium or higher needs a valid step-up (plans/19); each change set with
// auth.step_up.each_change (question 141).
func needsStepUp(e *apiv1.Effects, who *apiv1.WhoAmIResponse, now time.Time) bool {
	if who.GetStepUpEachChange() {
		return true
	}
	if e.GetRiskClass() < apiv1.RiskClass_RISK_CLASS_MEDIUM {
		return false
	}
	return time.UnixMilli(who.GetSession().GetStepUpUntilMs()).Before(now.Add(30 * time.Second))
}

func (c *Core) keep(title string, cl *admin.Client, submit func(ctx context.Context, cl *admin.Client) (changeResult, error)) {
	c.change.mu.Lock()
	c.change.title, c.change.cl, c.change.submit, c.change.at = title, cl, submit, time.Now()
	c.change.mu.Unlock()
}

// review asks the server node for the review of the operations and keeps the change for Confirm.
func (c *Core) review(title, note string, ops ...*raftv1.Operation) (string, error) {
	var r reviewJSON
	err := c.withClient(func(ctx context.Context, cl *admin.Client) error {
		who, err := cl.WhoAmI(ctx)
		if err != nil {
			return err
		}
		p, err := cl.Prepare(ctx, ops...)
		if err != nil {
			return err
		}
		r = reviewJSON{Title: title, Note: note, Risk: admin.RiskName(p.Effects), Lines: admin.ReviewLines(p.Effects)[1:],
			StepUp: needsStepUp(p.Effects, who, cl.Now())}
		c.keep(title, cl, func(ctx context.Context, _ *admin.Client) (changeResult, error) {
			rev, err := p.Submit(ctx)
			var pe *admin.ProposedError
			if errors.As(err, &pe) {
				return changeResult{Notice: fmt.Sprintf("%s: proposed as %s; it needs the approval of %s.",
					title, pe.ID, pe.Needs())}, nil
			}
			if err != nil {
				return changeResult{}, err
			}
			return changeResult{Notice: fmt.Sprintf("%s: applied, revision %d.", title, rev)}, nil
		})
		return nil
	})
	if err != nil {
		return "", err
	}
	return asJSON(r)
}

// ReviewDevice is the review of the approval (approve true; for an auto-restricted device the promotion) or the
// rejection of a pending or quarantined device. Confirm applies it.
func (c *Core) ReviewDevice(id, name string, approve bool, verificationCode string) (string, error) {
	if approve {
		note := ""
		if verificationCode != "" {
			note = "Compare the verification code with the code on the device: " + verificationCode
		}
		return c.review("Approve device "+name, note, admin.Op(&raftv1.ApproveDevice{DeviceId: id}))
	}
	return c.review("Reject device "+name, "A rejection revokes the device; it can not be rolled back.",
		admin.Op(&raftv1.SetDeviceState{DeviceId: id, State: "revoked"}))
}

// ReviewConfirmDevice is the review of the confirmation of an idle service device (release 0.28, plan 35; as admin
// device confirm-idle).
func (c *Core) ReviewConfirmDevice(id, name string) (string, error) {
	return c.review("Confirm the device "+name, "The idle time and the confirmation time start again. Confirm only a "+
		"device that is still in use and in its place.", admin.Op(&raftv1.ConfirmDevice{DeviceId: id}))
}

// ReviewAddDevice is the review of a single-use token for one new device of the own user, valid for 24 hours.
// Confirm creates it and returns its join text for the QR code.
func (c *Core) ReviewAddDevice() (string, error) {
	var r reviewJSON
	err := c.withClient(func(ctx context.Context, cl *admin.Client) error {
		who, err := cl.WhoAmI(ctx)
		if err != nil {
			return err
		}
		nd, err := cl.PrepareAddDevice(ctx, addDeviceValid)
		if err != nil {
			return err
		}
		note := map[string]string{"auto": "The new device is active at once.",
			"approval":        "The new device waits for the approval of an admin.",
			"auto-restricted": "The new device is restricted until an approver promotes it."}[nd.Mode]
		r = reviewJSON{Title: "Add a device", Note: note, Risk: admin.RiskName(nd.Effects), Lines: admin.ReviewLines(nd.Effects)[1:],
			StepUp: needsStepUp(nd.Effects, who, cl.Now())}
		c.keep(r.Title, cl, func(ctx context.Context, _ *admin.Client) (changeResult, error) {
			text, err := nd.Create(ctx)
			if err != nil {
				return changeResult{}, err
			}
			return changeResult{Notice: "A token for one new device, valid for 24 hours.", JoinText: text, Mode: nd.Mode}, nil
		})
		return nil
	})
	if err != nil {
		return "", err
	}
	return asJSON(r)
}

// ReviewDecision is the review of the decision on a proposed change set (approve or reject). Confirm signs it.
func (c *Core) ReviewDecision(id string, approve bool) (string, error) {
	var r reviewJSON
	err := c.withClient(func(ctx context.Context, cl *admin.Client) error {
		who, err := cl.WhoAmI(ctx)
		if err != nil {
			return err
		}
		g, err := cl.ChangeSet(ctx, id)
		if err != nil {
			return err
		}
		d := admin.Decode(g)
		title := "Approve change set " + id
		if !approve {
			title = "Reject change set " + id
		}
		r = reviewJSON{Title: title, Risk: admin.RiskName(d.GetEffects()), Lines: admin.ReviewLines(d.GetEffects())[1:],
			Note: fmt.Sprintf("%d operations: %s", len(d.CS.GetOperations()), strings.Join(opTexts(d.CS.GetOperations(), cl.Names(ctx)), "; "))}
		// The author rejects the own proposal without a step-up; another rejection of risk medium or higher needs one
		// (F17).
		r.StepUp = needsStepUp(d.GetEffects(), who, cl.Now()) && (approve || d.CS.GetAuthorUserId() != who.GetUserId())
		c.keep(title, cl, func(ctx context.Context, cl *admin.Client) (changeResult, error) {
			resp, err := cl.Decide(ctx, id, approve)
			if err != nil {
				return changeResult{}, err
			}
			switch resp.GetState() {
			case apiv1.ChangeSetState_CHANGE_SET_STATE_APPLIED:
				return changeResult{Notice: fmt.Sprintf("%s: applied, revision %d.", title, resp.GetRevision())}, nil
			case apiv1.ChangeSetState_CHANGE_SET_STATE_REJECTED:
				return changeResult{Notice: title + ": rejected."}, nil
			case apiv1.ChangeSetState_CHANGE_SET_STATE_SIGNING:
				return changeResult{Notice: title + ": approved; it waits for the signatures of the voter nodes."}, nil
			}
			if g := admin.GuardOf(d.GetEffects()); g != "" { // plan 43 §7, plan 50 §5
				return changeResult{Notice: title + ": recorded, but it does not apply: " + g + "."}, nil
			}
			return changeResult{Notice: title + ": recorded; it waits for more approvals."}, nil
		})
		return nil
	})
	if err != nil {
		return "", err
	}
	return asJSON(r)
}

// Confirm signs and submits the change of the last review. With a password and a TOTP code, it does the step-up
// first (also the step-up for this change set, auth.step_up.each_change). The result is JSON of changeResult.
func (c *Core) Confirm(password, totpCode string) (string, error) {
	c.change.mu.Lock()
	submit, cl, at := c.change.submit, c.change.cl, c.change.at
	c.change.submit, c.change.cl = nil, nil
	c.change.mu.Unlock()
	if submit == nil || time.Since(at) > pendingLife {
		return "", appError("No review to confirm, or the review is older than 10 minutes. Open the review again.")
	}
	ctx, cancel := context.WithTimeout(context.Background(), adminTimeout)
	defer cancel()
	if password != "" || totpCode != "" {
		if err := cl.StepUp(ctx, password, totpCode); err != nil {
			return "", err
		}
		cl.ChangeStepUp = func(context.Context) (string, string, error) { return password, totpCode, nil }
	}
	res, err := submit(ctx, cl)
	if serr := c.saveSession(cl); err == nil {
		err = serr
	}
	if err != nil {
		return "", appText(err)
	}
	return asJSON(res)
}

// Proposals returns the proposed change sets with their review (JSON: {"proposals": [proposalJSON]}), the ones that
// wait for this user first.
func (c *Core) Proposals() (string, error) {
	var out struct {
		Proposals []proposalJSON `json:"proposals"`
	}
	out.Proposals = []proposalJSON{}
	err := c.withClient(func(ctx context.Context, cl *admin.Client) error {
		who, err := cl.WhoAmI(ctx)
		if err != nil {
			return err
		}
		users, err := cl.Users(ctx)
		if err != nil {
			return err
		}
		login := map[string]string{}
		for _, u := range users {
			login[u.GetId()] = u.GetLogin()
		}
		cs, err := cl.ChangeSets(ctx, apiv1.ChangeSetState_CHANGE_SET_STATE_PROPOSED)
		if err != nil {
			return err
		}
		var wait, rest []proposalJSON
		names := cl.Names(ctx) // release 0.28: the names of the IDs in the operations
		for _, g := range cs {
			d := admin.Decode(g)
			// Plan 43: the author can be a proposer (a CI job); the network document is the first line of the review.
			author := admin.AuthorText(d.CS, func(id string) string { return cmp.Or(login[id], id) }, nil)
			p := proposalJSON{ID: d.CS.GetId(), Author: author, Origin: d.CS.GetOrigin(),
				Risk: admin.RiskName(d.GetEffects()), Lines: admin.ReviewLines(d.GetEffects())[1:],
				Operations: opTexts(d.CS.GetOperations(), names), Waits: d.WaitsFor(who.GetUserId()),
				Own: d.CS.GetAuthorUserId() == who.GetUserId()}
			if t := admin.DocumentText(d.CS); t != "" {
				p.Lines = append([]string{"A " + t}, p.Lines...)
			}
			if p.Waits {
				wait = append(wait, p)
			} else {
				rest = append(rest, p)
			}
		}
		out.Proposals = append(append(out.Proposals, wait...), rest...)
		return nil
	})
	if err != nil {
		return "", err
	}
	return asJSON(out)
}

// opTexts is a short text of each operation: its name and its first fields.
func opTexts(ops []*raftv1.Operation, names ...admin.Names) []string {
	out := []string{}
	for _, op := range ops {
		m := op.ProtoReflect()
		fd := m.WhichOneof(m.Descriptor().Oneofs().ByName("op"))
		if fd == nil {
			out = append(out, "unknown operation")
			continue
		}
		text := string(fd.Message().Name())
		inner := m.Get(fd).Message()
		var parts []string
		fields := inner.Descriptor().Fields()
		for i := 0; i < fields.Len() && len(parts) < 3; i++ {
			f := fields.Get(i)
			if !inner.Has(f) || f.Kind().String() == "bytes" || f.Kind().String() == "message" || f.IsList() || f.IsMap() {
				continue
			}
			v := fmt.Sprint(inner.Get(f).Interface())
			if len(names) > 0 && names[0][v] != "" { // release 0.28: the name of an ID
				v = names[0][v] + " (" + v + ")"
			}
			parts = append(parts, fmt.Sprintf("%s=%v", f.Name(), v))
		}
		if len(parts) > 0 {
			text += " (" + strings.Join(parts, ", ") + ")"
		}
		out = append(out, text)
	}
	return out
}
