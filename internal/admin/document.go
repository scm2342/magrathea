package admin

import (
	"slices"
	"strings"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/consent"
)

// DocumentNeedsText reports whether a new document of the type needs a text from the admin: not the debug grant and
// not the types whose text Magrathea writes (S-236, SR-2026-12-09b: also the access review).
func DocumentNeedsText(typ string) bool {
	return typ != consent.TypeDebugGrant && typ != consent.TypePrivacy && typ != consent.TypeExitNotice &&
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
	if !set["text-file"] && cur.GetDebugGrant() == nil && cur.GetGenerator() > 0 { // a generated document: the own text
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
		if !set["text-file"] {
			own := strings.TrimSuffix(cur.GetText(), consent.DebugGrantText(l))
			op.Text = strings.TrimSuffix(own, "\n\n")
		}
	}
}
