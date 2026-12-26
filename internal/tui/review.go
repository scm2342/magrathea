package tui

import (
	"fmt"
	"strings"
	"time"

	"charm.land/lipgloss/v2"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/admin"
	"github.com/scm2342/magrathea/internal/textsafe"
)

// The review of a change (plans/19, plans/20) in sections: the risk class with what the approval needs, the effects,
// the new configuration and certificates, the warnings, and for a proposal the operations and the approvals. The
// review has the full width of the terminal and scrolls (j/k); the question or the step-up stays at the bottom.

// riskLines are the risk badge and the text of the review ("Review: risk high"), with what the approval needs; in
// a narrow terminal on two lines.
func riskLines(e *apiv1.Effects, w int) []string {
	name := admin.RiskName(e)
	line := riskBadge(name) + "  " + stTitle.Render("Review: risk "+name)
	n := riskNeeds(name)
	switch {
	case e.GetNeeds() != "": // plan 50: the requirement of the class from the node
		n = "needs: " + e.GetNeeds()
	case e.GetSecondOwner():
		n = "needs: step-up + a second owner"
	}
	switch {
	case n == "":
		return []string{line}
	case lipgloss.Width(line)+3+lipgloss.Width(n) <= w:
		return []string{line + stDim.Render(" · "+n)}
	}
	out := []string{line}
	indent := strings.Repeat(" ", lipgloss.Width(riskText(name))+2)
	for _, l := range wrap(n, w-len(indent)) {
		out = append(out, stDim.Render(indent+l))
	}
	return out
}

// effectSections are the sections EFFECTS, NEW CONFIGURATION, NEW CERTIFICATES and WARNINGS, for the width w. The
// lines wrap: the review shows each character.
func effectSections(e *apiv1.Effects, w int) []string {
	out := []string{section("EFFECTS", stDim.Render("(the reachability diff)"))}
	if len(e.GetReachabilityDiff()) == 0 {
		out = append(out, "  none")
	}
	for _, l := range e.GetReachabilityDiff() {
		for i, p := range wrap(textsafe.Clean(strings.TrimSpace(l)), w-4) {
			if i > 0 {
				p = "  " + p
			}
			out = append(out, "  "+p)
		}
	}
	hosts := cleanAll(e.GetChangedHosts())
	out = append(out, "")
	if len(hosts) == 0 {
		out = append(out, section("NEW CONFIGURATION", "none"))
	} else {
		out = append(out, section("NEW CONFIGURATION", plural(len(hosts), "host", "hosts")))
		for _, l := range wrapWords(hosts, w-4) {
			out = append(out, "  "+l)
		}
	}
	certs := cleanAll(e.GetNewCertificates())
	if len(certs) == 0 {
		out = append(out, section("NEW CERTIFICATES", "none"))
	} else {
		out = append(out, section("NEW CERTIFICATES", fmt.Sprint(len(certs))))
		for _, l := range wrapWords(certs, w-4) {
			out = append(out, "  "+l)
		}
	}
	if ws := e.GetWarnings(); len(ws) > 0 {
		out = append(out, "", section("WARNINGS"))
		for _, wl := range ws {
			// The gallery review M7: the local time, as in the other views of the TUI.
			for i, p := range wrap(textsafe.Clean(admin.LocalReviewTimes(wl, time.Local)), w-6) {
				prefix := "  ! "
				if i > 0 {
					prefix = "    "
				}
				out = append(out, stWarn.Render(prefix+p))
			}
		}
	}
	return out
}

func cleanAll(l []string) []string {
	out := make([]string, len(l))
	for i, s := range l {
		out[i] = textsafe.Clean(s)
	}
	return out
}

// changeMeta are the author, the number of operations, the base revision, the end and the origin of a proposal.
func changeMeta(d *admin.Decoded, login func(string) string, now time.Time) []string {
	exp := time.UnixMilli(d.CS.GetExpiresMs())
	out := []string{fmt.Sprintf("By %s; %s · base revision %d · expires %s (%s)",
		textsafe.Clean(admin.AuthorText(d.CS, login, nil)),
		plural(len(d.CS.GetOperations()), "operation", "operations"), d.CS.GetBaseRevision(),
		exp.Local().Format(time.DateTime), short(exp.Sub(now)))}
	if o := d.CS.GetOrigin(); o != "" {
		out = append(out, stWarn.Render(fmt.Sprintf("from %q (set by the client, not verified)", textsafe.Clean(o))))
	}
	if t := admin.DocumentText(d.CS); t != "" {
		out = append(out, "A "+t)
	}
	return out
}

// operationLines is the section OPERATIONS: each operation as JSON, wrapped (nothing is cut).
func operationLines(d *admin.Decoded, w int, names admin.Names) []string {
	out := []string{section("OPERATIONS", fmt.Sprint(len(d.CS.GetOperations())))}
	for _, op := range d.CS.GetOperations() {
		out = append(out, opLines(op, w, names)...)
	}
	return out
}

// opLines is the operation as JSON with "name (ID)" for the known IDs (release 0.28), wrapped.
func opLines(op *raftv1.Operation, w int, names admin.Names) []string {
	var out []string
	for i, p := range wrap(textsafe.Clean(admin.OpText(op, names)), w-4) {
		if i > 0 {
			p = "  " + p
		}
		out = append(out, "  "+p)
	}
	return out
}

// approvalLines is the section APPROVALS: each decision with the user and the time.
func approvalLines(d *admin.Decoded, login func(string) string) []string {
	out := []string{section("APPROVALS", fmt.Sprint(len(d.Approvals)))}
	if len(d.Approvals) == 0 {
		out = append(out, "  none")
	}
	for _, ap := range d.Approvals {
		decision := strings.ToLower(strings.TrimPrefix(ap.GetDecision().String(), "DECISION_"))
		sign := stOK.Render("✓")
		if decision != "approve" {
			sign = stErr.Render("✗")
		}
		out = append(out, fmt.Sprintf("  %s %s %s at %s", sign, textsafe.Clean(admin.ApproverText(ap, login, nil)), decision,
			time.UnixMilli(ap.GetTimeMs()).Local().Format(time.DateTime)))
	}
	return out
}

// approvalsShort is the list of the approvals in one line, for the preview.
func approvalsShort(d *admin.Decoded, login func(string) string) string {
	var parts []string
	for _, ap := range d.Approvals {
		decision := strings.ToLower(strings.TrimPrefix(ap.GetDecision().String(), "DECISION_"))
		parts = append(parts, login(ap.GetUserId())+" "+decision+" "+time.UnixMilli(ap.GetTimeMs()).Local().Format("15:04"))
	}
	if len(parts) == 0 {
		return "none"
	}
	return strings.Join(parts, " · ")
}

// reviewParts are the lines of the review that scroll, and the lines at the bottom that stay (the note, the question
// or the step-up box).
func (m *model) reviewParts() (content, bottom []string) {
	r := m.rev
	w := max(m.w-2, 20)
	content = append([]string{stTitle.Render(r.title)}, riskLines(r.effects, w)...)
	if r.cs != nil {
		content = append(content, changeMeta(r.cs, m.loginOf, m.o.Now())...)
	}
	content = append(content, stDim.Render(strings.Repeat("─", w)))
	content = append(content, effectSections(r.effects, w)...)
	if r.cs != nil {
		content = append(content, "")
		content = append(content, operationLines(r.cs, w, m.names())...)
		content = append(content, "")
		content = append(content, approvalLines(r.cs, m.loginOf)...)
	}
	if r.note != "" {
		bottom = append(bottom, "")
		for _, l := range wrap(r.note, w) {
			bottom = append(bottom, stWarn.Render(l))
		}
	}
	bottom = append(bottom, "")
	switch {
	case r.stepUp != nil:
		bw := min(w, 100)
		lines := r.stepUp.fieldLines()
		for _, l := range wrap("After the step-up, the TUI signs the change and sends it. Nothing is sent before the step-up.", bw-4) {
			lines = append(lines, stDim.Render(l))
		}
		lines = append(lines, stDim.Render("enter: step-up and apply · esc: back to the review"))
		bottom = append(bottom, box(r.stepUp.title(), lines, bw)...)
	case r.typed != nil: // question 581: a critical change that nothing else confirms
		for _, l := range wrap("Type the name "+r.object+" to apply this critical change (no second approver and no "+
			"step-up confirm it):", w) {
			bottom = append(bottom, stWarn.Render(l))
		}
		bottom = append(bottom, "  "+r.typed.View())
		if r.err != "" {
			bottom = append(bottom, stErr.Render("error: "+r.err))
		}
		bottom = append(bottom, stDim.Render("enter: apply · esc: back to the review"))
	case r.busy:
		bottom = append(bottom, stDim.Render("signing and submitting …"))
	default:
		if r.err != "" {
			bottom = append(bottom, stErr.Render("error: "+r.err), "")
		}
		ask := r.ask
		if ask == "" {
			ask = "Apply this change?"
		}
		q := ask + " y yes · n no"
		switch {
		case m.eachChange(r) || r.forCS != nil:
			q = ask + " y yes (asks for the step-up for this change: password and TOTP code) · n no"
		case !r.noStep && m.needsStepUp(r.effects, r.author):
			q = ask + " y yes (asks for the step-up: password and TOTP code) · n no"
		}
		if m.pol != nil {
			q += " · e edit again"
		}
		bottom = append(bottom, stHeader.Render(q))
	}
	return content, bottom
}

// reviewView is the review screen. When it is longer than the body, the effects scroll and a line tells that there
// is more; the bottom stays visible.
func (m *model) reviewView() []string {
	content, bottom := m.reviewParts()
	h := m.bodyHeight()
	if len(content)+len(bottom) <= h {
		return append(content, bottom...)
	}
	avail := max(h-len(bottom)-1, 1)
	off := min(max(m.rev.scroll, 0), max(len(content)-avail, 0))
	end := min(off+avail, len(content))
	out := append([]string{}, content[off:end]...)
	more := fmt.Sprintf("lines %d-%d of %d", off+1, end, len(content))
	switch {
	case end < len(content):
		more = "↓ more below (j/k scroll) · " + more
	default:
		more = "↑ more above (k scroll) · " + more
	}
	out = append(out, stBadge.Render(more))
	return append(out, bottom...)
}

// reviewMaxScroll is the largest scroll position of the review.
func (m *model) reviewMaxScroll() int {
	content, bottom := m.reviewParts()
	avail := max(m.bodyHeight()-len(bottom)-1, 1)
	return max(len(content)-avail, 0)
}

// names are the names of the IDs in the data of the TUI (users, groups, devices and server nodes) for the operations.
func (m *model) names() admin.Names {
	n := admin.Names{}
	for _, u := range m.data.users {
		n[u.GetId()] = u.GetLogin()
	}
	for _, g := range m.data.groups {
		n[g.GetId()] = g.GetName()
	}
	for _, d := range m.data.devices {
		n[d.GetId()] = d.GetName()
	}
	return n
}
