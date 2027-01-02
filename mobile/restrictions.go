package mobile

import (
	"strings"
	"time"

	"google.golang.org/protobuf/encoding/protojson"

	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	"github.com/scm2342/magrathea/internal/devclient"
)

// RestrictionNotices returns the causes of the restriction of this phone and the notices of the mode required of a
// gatekeeper (plan 79 section 4.10), for a status (the JSON of Status), one for each line: "Restricted by <gatekeeper>
// since <time>", then "Message of <gatekeeper>, not verified: <text>", then "Help: <help>". The same lines as magrathea
// status and the web GUI, without the commands of the CLI. Empty: no cause (or an older server node).
func RestrictionNotices(statusJSON string) string {
	st := &localv1.GetStatusResponse{}
	if protojson.Unmarshal([]byte(statusJSON), st) != nil {
		return ""
	}
	lines := devclient.RestrictionNotices(st, time.Now())
	for i, l := range lines {
		l = strings.ReplaceAll(l, " (magrathea consent list)", " (the tab Documents)")
		if rest, ok := strings.CutPrefix(l, "restricted"); ok { // a line of a notice starts with the name of the gatekeeper
			l = "Restricted" + rest
		}
		lines[i] = l // no period at the end: a help text can end with an address
	}
	return strings.Join(lines, "\n")
}
