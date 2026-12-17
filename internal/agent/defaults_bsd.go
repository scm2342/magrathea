//go:build openbsd || freebsd

package agent

import "runtime"

// The defaults of OpenBSD and FreeBSD (plan 57 §4.1): the control socket in /var/run, and no device name (Nebula
// takes the next free tunN).
const (
	defaultNebulaSocket = "/var/run/magrathea/nebula.sock"
	defaultTunDev       = ""
)

// exitUnsupported: no exit node in use and no kill switch on OpenBSD and FreeBSD (plan 57, question 405): Magrathea
// does not change pf there (question 442). The device says it; the review of the admin warns.
var exitUnsupported = map[string]string{"openbsd": "OpenBSD", "freebsd": "FreeBSD"}[runtime.GOOS] +
	": this release of Magrathea has no exit node and no kill switch on this system; the internet traffic does not " +
	"go through the exit node"

// routingDev is the device name of routing.json (empty on OpenBSD and FreeBSD: tun-dev is empty).
func routingDev(dev string) string { return dev }
