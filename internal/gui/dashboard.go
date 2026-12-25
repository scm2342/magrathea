package gui

import (
	"net/http"
	"strings"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/internal/admin"
	"github.com/scm2342/magrathea/internal/labels"
)

// The dashboard (design option B, plans/29): the start page of the roles that can read the network. It shows the
// work that waits (pending devices, proposals), the warnings of the server nodes and the counts. Each item links
// to the page that has the action; the dashboard itself has no actions.

type dashboardView struct {
	Waiting    int // proposals that wait for this user
	Proposals  int // all proposals
	Pending    int // pending and quarantined devices
	Devices    int // all devices without the server nodes
	Active     int // active devices
	Users      int
	Nodes      int
	CertsSoon  int // certificates that end in the next 24 hours
	Work       []workRow
	Warnings   []string // of the server nodes (the cluster)
	NodeRows   []dashNode
	CertsFirst string // the device whose certificate ends first
}

// workRow is one item of the work that waits.
type workRow struct {
	Kind, What, Detail, Risk, From, Path, Action string
}

type dashNode struct {
	Name, Role, Version, Presence string
}

func (s *Server) dashboardPage(w http.ResponseWriter, r *http.Request) {
	d, l, ok := s.adminPage(w, r, "dashboard", "Dashboard")
	if !ok {
		return
	}
	d.Refresh = refreshOverview
	d.Page = s.dashboard(l, d.Who.GetUserId())
	s.pages.renderStatus(w, r, "dashboard", d, http.StatusOK)
}

func (s *Server) dashboard(l *lists, userID string) *dashboardView {
	v := &dashboardView{Users: len(l.users), Warnings: l.nodes.GetWarnings()}
	now := s.o.Now()
	login := loginOf(l.users)
	presence := map[string]string{}
	var soonest time.Time
	for _, dv := range l.devices {
		if ms := dv.GetOperationalNotAfterMs(); ms > 0 {
			end := time.UnixMilli(ms)
			if end.Sub(now) < 24*time.Hour {
				v.CertsSoon++
			}
			if soonest.IsZero() || end.Before(soonest) {
				soonest, v.CertsFirst = end, dv.GetName()+" ("+short(end.Sub(now))+")"
			}
		}
		if dv.GetServerNode() {
			presence[dv.GetName()] = admin.PresenceText(dv, now)
			continue
		}
		v.Devices++
		switch dv.GetState() {
		case apiv1.DeviceState_DEVICE_STATE_ACTIVE:
			v.Active++
		case apiv1.DeviceState_DEVICE_STATE_PENDING, apiv1.DeviceState_DEVICE_STATE_QUARANTINED:
			v.Pending++
			detail := "waits for an approval (" + labels.State(dv.GetState()) + "); owner " + dash(dv.GetOwner())
			if c := dv.GetVerificationCode(); c != "" {
				detail += ", verification code " + c
			}
			v.Work = append(v.Work, workRow{Kind: "Device", What: dv.GetName(), Detail: detail,
				From: dash(dv.GetOwner()), Path: "/devices?q=" + urlQuery(dv.GetName()), Action: "Open"})
		}
	}
	for _, c := range l.changes {
		v.Proposals++
		if !c.WaitsFor(userID) {
			continue
		}
		v.Waiting++
		from := admin.AuthorText(c.CS, login, nil)
		if o := c.CS.GetOrigin(); o != "" {
			from += " (" + o + ", not verified)"
		}
		v.Work = append(v.Work, workRow{Kind: "Proposal", What: c.CS.GetId(),
			Detail: plural(len(c.CS.GetOperations()), "operation", "operations") + ", expires in " +
				short(time.UnixMilli(c.CS.GetExpiresMs()).Sub(now)),
			Risk: admin.RiskName(c.GetEffects()), From: from, Action: "Review",
			Path: "/changes?open=" + urlQuery(c.CS.GetId()) + "#change-" + c.CS.GetId()})
	}
	// Plan 44 §3.3: a new or changed backup target, or new recipients, wait; each owner checks them and can cancel.
	for _, t := range l.backups.GetTargets() {
		if p := t.GetPending(); p != nil {
			v.Work = append(v.Work, workRow{Kind: "Backup target", What: p.GetName(), Detail: admin.TargetLocation(p) +
				", active after " + localTime(t.GetPendingUntilMs()), Risk: "critical",
				Path: "/advanced#backup", Action: "Check"})
		}
	}
	// Plan 50 §4: a lowering of the approval requirements waits; each owner or admin checks it and can cancel it.
	if until := l.approvals.GetPendingUntilMs(); l.approvals.GetPending() != nil {
		v.Work = append(v.Work, workRow{Kind: "Approval requirements", What: "a lowering", Detail: "weaker requirements " +
			"apply after " + localTime(until), Risk: "critical",
			Path: "/advanced#approvals", Action: "Check"})
	}
	if until := l.backups.GetRecipientsPendingUntilMs(); until > 0 {
		v.Work = append(v.Work, workRow{Kind: "Backup recipients", What: "new recipients", Detail: "the remote uploads " +
			"wait until " + localTime(until), Risk: "critical", Path: "/advanced#backup",
			Action: "Check"})
	}
	for _, n := range l.nodes.GetNodes() {
		role := n.GetRole()
		var extra []string
		if n.GetLeader() {
			extra = append(extra, "leader")
		}
		if n.GetRelay() {
			extra = append(extra, "relay")
		}
		if len(extra) > 0 {
			role += " (" + strings.Join(extra, ", ") + ")"
		}
		v.NodeRows = append(v.NodeRows, dashNode{Name: n.GetName(), Role: role, Version: dash(n.GetVersion()),
			Presence: dash(presence[n.GetName()])})
	}
	v.Nodes = len(v.NodeRows)
	return v
}
