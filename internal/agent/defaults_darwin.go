//go:build darwin

package agent

// The defaults of macOS (plan 51 §2): the control socket in /var/run, and no device name (Nebula takes the next
// free utunN).
const (
	defaultNebulaSocket = "/var/run/magrathea/nebula.sock"
	defaultTunDev       = ""
)

// exitUnsupported: macOS has no exit node and no kill switch in this release (plan 51, question 405): pf and the
// route socket are a separate design. The device says it; the review of the admin warns.
var exitUnsupported = "macOS: this release of Magrathea has no exit node and no kill switch on macOS; the internet " +
	"traffic does not go through the exit node"

// routingDev is the device name of routing.json (empty on macOS: tun-dev is empty).
func routingDev(dev string) string { return dev }
