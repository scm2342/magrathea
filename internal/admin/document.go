package admin

import (
	"fmt"
	"slices"
	"strings"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/cacert"
	"github.com/scm2342/magrathea/internal/consent"
	"github.com/scm2342/magrathea/internal/netdoc"
)

// ReadAttachment makes an attachment from the file of an admin (plan 60 §4): the type ca-certificate takes a PEM
// file with one certificate and sends its DER bytes. The label is the given one, else "CA certificate". The reader
// runs here only for a clear message; the state machine checks the content with the limits of the network.
func ReadAttachment(typ string, file []byte, label string) (*signv1.Attachment, error) {
	if typ != consent.AttachmentCACertificate {
		return nil, fmt.Errorf("the attachment type %q (%s)", typ, consent.AttachmentCACertificate)
	}
	der, err := cacert.FromPEM(file)
	if err != nil {
		return nil, err
	}
	if _, err := cacert.Parse(der); err != nil {
		return nil, err
	}
	if label == "" {
		label = "CA certificate"
	}
	return &signv1.Attachment{Type: typ, Label: label, Content: der}, nil
}

// DocumentNeedsText reports whether a new document of the type needs a text from the admin: not the debug grant and
// not the types whose text Magrathea writes (S-236, SR-2026-12-09b: also the access review).
func DocumentNeedsText(typ string) bool {
	return typ != consent.TypeDebugGrant && typ != consent.TypeReporting && typ != consent.TypePrivacy &&
		typ != consent.TypeExitNotice &&
		typ != consent.TypeAccessReview && !slices.Contains(consent.DeviceGrantTypes, typ)
}

// MergeDocument keeps the current values of a document for the flags that the command line did not set (S-115,
// SR-2026-12-04b: the next version must not turn "required" off or change the target by the defaults).
func MergeDocument(op *raftv1.PutDocument, cur *apiv1.Document, set map[string]bool) {
	if !set["type"] {
		op.Type = cur.GetType()
	}
	if !set["title"] {
		op.Title = cur.GetTitle()
	}
	if !set["target"] {
		op.Target = cur.GetTarget()
	}
	if !set["required"] {
		op.Required = cur.GetRequired()
	}
	if !set["grace"] {
		op.GraceMs = cur.GetGraceMs()
	}
	if !set["valid"] {
		op.AcceptValidMs = cur.GetAcceptValidMs()
	}
	if !set["display-for"] {
		op.DisplayUntilMs = cur.GetDisplayUntilMs()
	}
	if !set["attach"] && !set["no-attachments"] { // plan 60: the next version keeps the attachments
		op.Attachments = cur.GetAttachments()
	}
	if !set["text-file"] && cur.GetDebugGrant() == nil && cur.GetReporting() == nil && cur.GetGenerator() > 0 {
		// a generated document: the own text
		op.Text = cur.GetOwnText()
	}
	if !set["text-file"] && cur.GetGenerator() == 0 && op.Text == "" { // release 0.40: -id without a new text
		op.Text = cur.GetText()
	}
	// A debug grant (release 0.40): the limits that are not given; the own text of the admin is the part before the
	// text of the limits.
	if l := cur.GetDebugGrant(); l != nil && op.GetType() == consent.TypeDebugGrant {
		if op.DebugGrant == nil {
			op.DebugGrant = &signv1.DebugGrant{}
		}
		g := op.DebugGrant
		if !set["max-session"] {
			g.MaxSessionMs = l.GetMaxSessionMs()
		}
		if !set["scope"] {
			g.Scopes = l.GetScopes()
		}
		if !set["mcp"] {
			g.Mcp = l.GetMcp()
		}
		if !set["pause"] {
			g.PauseMs = l.GetPauseMs()
		}
		if !set["no-session-end"] { // plan 65 §5
			g.NoSessionEnd = l.GetNoSessionEnd()
		}
		if !set["no-user-end"] {
			g.NoUserEnd = l.GetNoUserEnd()
		}
		if !set["end"] && !set["valid"] { // a new -valid gives a new end
			g.EndMs = l.GetEndMs()
		}
		if !set["text-file"] {
			own := strings.TrimSuffix(cur.GetText(), consent.LimitsText(cur)) // S-467: the generator of the version
			op.Text = strings.TrimSuffix(own, "\n\n")
		}
	}
	// A reporting grant (plan 65 §3.3): the settings that are not given; the own text of the admin.
	if l := cur.GetReporting(); l != nil && op.GetType() == consent.TypeReporting {
		if op.Reporting == nil {
			op.Reporting = &signv1.ReportingGrant{}
		}
		g := op.Reporting
		if !set["class"] {
			g.Classes = l.GetClasses()
		}
		if !set["report-interval"] {
			g.IntervalMs = l.GetIntervalMs()
		}
		if !set["report-size"] {
			g.MaxReportBytes = l.GetMaxReportBytes()
		}
		if !set["min-group"] {
			g.MinGroup = l.GetMinGroup()
		}
		if !set["viewers"] {
			g.Viewers = l.GetViewers()
		}
		if !set["mcp"] {
			g.Mcp = l.GetMcp()
		}
		if !set["end"] && !set["valid"] {
			g.EndMs = l.GetEndMs()
		}
		if !set["text-file"] {
			own := strings.TrimSuffix(cur.GetText(), consent.ReportingTextVersion(l, cur.GetGenerator()))
			op.Text = strings.TrimSuffix(own, "\n\n")
		}
	}
}

// ParseReportingClasses reads the classes of a reporting grant (plan 65 §3.1): name[:identified|anonymous]
// [:retention], separated by commas, for example "health,services:anonymous:30d". The state machine checks the
// values.
func ParseReportingClasses(s string) ([]*signv1.ReportingClass, error) {
	var out []*signv1.ReportingClass
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		f := strings.Split(part, ":")
		if len(f) > 3 {
			return nil, fmt.Errorf("class %q: name[:identified|anonymous][:retention]", part)
		}
		c := &signv1.ReportingClass{Name: f[0]}
		for _, v := range f[1:] {
			switch {
			case v == consent.LevelIdentified || v == consent.LevelAnonymous:
				c.Level = v
			default:
				d, err := netdoc.ParseDuration(v)
				if err != nil {
					return nil, fmt.Errorf("class %q: %v", part, err)
				}
				c.RetentionMs = int64(d)
			}
		}
		out = append(out, c)
	}
	return out, nil
}

// ReportingClassesText is the text of the classes for ParseReportingClasses.
func ReportingClassesText(cs []*signv1.ReportingClass) string {
	var parts []string
	for _, c := range cs {
		p := c.GetName()
		if c.GetLevel() != "" {
			p += ":" + c.GetLevel()
		}
		if c.GetRetentionMs() != 0 {
			p += ":" + netdoc.Duration(c.GetRetentionMs()).String()
		}
		parts = append(parts, p)
	}
	return strings.Join(parts, ",")
}
