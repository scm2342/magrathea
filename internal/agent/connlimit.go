package agent

// The limit of connections of the agent socket (S-80, SR-2026-12-03): with polkit the socket has the mode 0666, so
// each user of the host can connect. One user gets at most connLimitPerUID connections at the same time; root has no
// limit. A connection over the limit is closed at once. A subordinate UID of /etc/subuid (a user namespace) counts as
// its user (S-164): else 16 subordinate UIDs of one user fill the total limit.

import (
	"net"
	"os"
	"os/user"
	"strconv"
	"strings"
	"sync"
	"time"
)

// connLimitPerUID is the most open connections of one UID (the frontends of one user need a few).
const connLimitPerUID = 16

// connLimitTotal is the most open connections of all UIDs but root (S-138, SR-2026-12-05: a user with subordinate UIDs
// in a user namespace has more UIDs).
const connLimitTotal = 256

type uidLimitListener struct {
	net.Listener
	limit int
	total int                 // the limit of all UIDs but root
	owner func(uint32) uint32 // the user of a UID (S-164: a subordinate UID counts as its user)
	mu    sync.Mutex
	open  map[string]int // by user (connKey)
	all   int
}

func newUIDLimitListener(l net.Listener, limit int) *uidLimitListener {
	return &uidLimitListener{Listener: l, limit: limit, total: connLimitTotal, owner: systemSubUID.owner,
		open: map[string]int{}}
}

func (l *uidLimitListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		key, unlimited := connKey(c, l.owner)
		if unlimited {
			return c, nil
		}
		l.mu.Lock()
		// An empty key: the user is not known at the accept (Windows): only the total limit.
		if (key != "" && l.open[key] >= l.limit) || l.all >= l.total {
			l.mu.Unlock()
			_ = c.Close()
			continue
		}
		l.open[key]++
		l.all++
		l.mu.Unlock()
		return &countedConn{Conn: c, done: func() {
			l.mu.Lock()
			l.open[key]--
			l.all--
			l.mu.Unlock()
		}}, nil
	}
}

// countedConn frees the place of its UID at the close.
type countedConn struct {
	net.Conn
	once sync.Once
	done func()
}

func (c *countedConn) Close() error {
	c.once.Do(c.done)
	return c.Conn.Close()
}

// unwrapConn returns the connection of the socket below a countedConn (for SO_PEERCRED).
func unwrapConn(c net.Conn) net.Conn {
	if cc, ok := c.(*countedConn); ok {
		return cc.Conn
	}
	return c
}

// subUIDRange is a range of subordinate UIDs of /etc/subuid and its user.
type subUIDRange struct {
	start, count uint64
	user         uint32
}

type subUIDs []subUIDRange

// owner is the user of a subordinate UID, else the UID itself.
func (s subUIDs) owner(uid uint32) uint32 {
	for _, r := range s {
		if uint64(uid) >= r.start && uint64(uid) < r.start+r.count {
			return r.user
		}
	}
	return uid
}

// parseSubUID reads the lines name-or-UID:start:count of /etc/subuid. Lines that are not valid are skipped; the range
// of a name that lookup does not know is one bucket (its start).
func parseSubUID(text string, lookup func(string) (uint32, bool)) subUIDs {
	var out subUIDs
	for line := range strings.Lines(text) {
		f := strings.Split(strings.TrimSpace(line), ":")
		if len(f) != 3 || strings.HasPrefix(f[0], "#") {
			continue
		}
		start, err1 := strconv.ParseUint(f[1], 10, 32)
		count, err2 := strconv.ParseUint(f[2], 10, 32)
		if err1 != nil || err2 != nil || count == 0 {
			continue
		}
		u, err := strconv.ParseUint(f[0], 10, 32)
		user := uint32(u)
		if err != nil {
			var ok bool
			if user, ok = lookup(f[0]); !ok {
				// A user that is not in /etc/passwd (sssd, LDAP, systemd-homed; no cgo): the range is one bucket,
				// so that its UIDs do not count one by one (S-322).
				user = uint32(start)
			}
		}
		out = append(out, subUIDRange{start: start, count: count, user: user})
	}
	return out
}

// subUIDFile is /etc/subuid, read again when it changes (useradd adds ranges while the agent runs).
type subUIDFile struct {
	path string
	mu   sync.Mutex
	mod  time.Time
	size int64
	r    subUIDs
}

var systemSubUID = &subUIDFile{path: "/etc/subuid"}

func (f *subUIDFile) owner(uid uint32) uint32 {
	f.mu.Lock()
	defer f.mu.Unlock()
	if st, err := os.Stat(f.path); err != nil {
		f.r, f.mod, f.size = nil, time.Time{}, 0
	} else if !st.ModTime().Equal(f.mod) || st.Size() != f.size {
		b, err := os.ReadFile(f.path)
		if err == nil {
			f.r, f.mod, f.size = parseSubUID(string(b), lookupUID), st.ModTime(), st.Size()
		}
	}
	return f.r.owner(uid)
}

// lookupUID is the UID of a user name (/etc/passwd; without cgo).
func lookupUID(name string) (uint32, bool) {
	u, err := user.Lookup(name)
	if err != nil {
		return 0, false
	}
	n, err := strconv.ParseUint(u.Uid, 10, 32)
	return uint32(n), err == nil
}
