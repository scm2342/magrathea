package consent

// The limits of a debug grant of the generator version 3 (release 0.53, plan 65 §5, question 556): a session without
// an end, the end of a session only by the withdrawal of the grant, and the end of the grant as a date. All are in the
// hashed limits.

import (
	"math"
	"time"

	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
)

// SessionNoEnd is the end of a session of an admin without an end (SetDebugSession.until_ms).
const SessionNoEnd = math.MaxInt64

// NewGrantLimits reports whether the limits use a setting of the generator version 3.
func NewGrantLimits(g *signv1.DebugGrant) bool {
	return g.GetNoUserEnd() || g.GetNoSessionEnd() || g.GetEndMs() != 0
}

// grantEndText is the end of a grant in the text of the version 3: a time in UTC, the same text for the same limits.
func grantEndText(endMs int64) string {
	if endMs == 0 {
		return "This grant has no end."
	}
	return "This grant ends on " + time.UnixMilli(endMs).UTC().Format("2006-01-02 15:04") + " UTC."
}
