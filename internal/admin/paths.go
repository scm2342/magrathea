package admin

import (
	"strings"

	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
)

// PathText is the path of a tunnel for the frontends (release 0.25, plan 34): "direct", "via n1" (the relays), or
// "no path yet"; an agent before release 0.25 gives no path: "".
func PathText(t *localv1.LocalTunnel) string {
	switch t.GetPath() {
	case "direct":
		return "direct"
	case "relay":
		return "via " + strings.Join(t.GetRelays(), ", ")
	case "none":
		return "no path yet"
	}
	return ""
}

// PathCounts counts the tunnels by path: direct, through a relay, and without a path yet.
func PathCounts(ts []*localv1.LocalTunnel) (direct, relay, none int) {
	for _, t := range ts {
		switch t.GetPath() {
		case "direct":
			direct++
		case "relay":
			relay++
		case "none":
			none++
		}
	}
	return
}
