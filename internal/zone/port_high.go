//go:build darwin || openbsd || freebsd

package zone

// StubPort is the port of the stub resolver of a device on its overlay addresses. macOS permits a port below 1024 to
// a user only on the wildcard address, and the agent runs as _magrathea: a high port, named in /etc/resolver (plan 51).
// OpenBSD and FreeBSD permit a port below 1024 only to root: the same port, in the forward zone of unbound (plan 57).
const StubPort = 15353
