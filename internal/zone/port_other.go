//go:build !darwin && !openbsd && !freebsd

package zone

// StubPort is the port of the stub resolver of a device on its overlay addresses (CAP_NET_BIND_SERVICE on Linux).
const StubPort = 53
