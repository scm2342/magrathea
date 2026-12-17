package agent

// The defaults of Windows (plan 52 §3): the control pipe of Nebula (only SYSTEM, the administrators and the group of
// the pipe), and the name of the wintun adapter. magrathea agent gives the same values.
const (
	defaultNebulaSocket = `\\.\pipe\ProtectedPrefix\Administrators\magrathea-nebula`
	defaultTunDev       = "Magrathea"
)

// exitUnsupported: Windows has no exit node and no kill switch in this release (plan 52 §4, question 419): the routes
// and the Windows Filtering Platform are a separate design. The device says it; the review of the admin warns.
var exitUnsupported = "Windows: this release of Magrathea has no exit node and no kill switch on Windows; the " +
	"internet traffic does not go through the exit node"

// routingDev: no device name in routing.json on Windows (plan 52 step h): the keeper of magrathea nebula changes
// nothing on the host (no nftables, no full tunnel, no kill switch), as on macOS.
func routingDev(string) string { return "" }
