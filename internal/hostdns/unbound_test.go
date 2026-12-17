package hostdns

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/scm2342/magrathea/internal/zone"
)

// fakeUnbound is unbound-control with its forward zones.
type fakeUnbound struct {
	zones   map[string]string // zone -> "+i addr@port ..."
	local   map[string]string // local zones: zone -> type
	calls   []string
	flushed []string // the zones of flush_zone
	down    bool
}

func (u *fakeUnbound) run(args ...string) (string, error) {
	u.calls = append(u.calls, strings.Join(args, " "))
	if u.down {
		return "error: connect: no such file", errors.New("exit status 1")
	}
	switch args[0] {
	case "forward_add":
		u.zones[args[2]] = args[1] + " " + strings.Join(args[3:], " ") // +i
		return "ok\n", nil
	case "forward_remove":
		delete(u.zones, args[2])
		return "ok\n", nil
	case "local_zone":
		u.local[args[1]] = args[2]
		return "ok\n", nil
	case "local_zone_remove":
		delete(u.local, args[1])
		return "ok\n", nil
	case "flush_zone":
		u.flushed = append(u.flushed, args[1])
		return "ok removed 0 rrsets, 0 messages and 0 key entries\n", nil
	case "list_local_zones":
		var b strings.Builder
		b.WriteString("test. static\n")
		for z, typ := range u.local {
			b.WriteString(z + ". " + typ + "\n")
		}
		return b.String(), nil
	case "list_forwards":
		var b strings.Builder
		b.WriteString(". IN forward 10.0.2.3\n")
		for z, a := range u.zones {
			// unbound shows the addresses without the port.
			var addrs []string
			for _, x := range strings.Fields(strings.TrimPrefix(a, "+i ")) {
				h, _, _ := strings.Cut(x, "@")
				addrs = append(addrs, h)
			}
			b.WriteString(z + ". IN forward +i " + strings.Join(addrs, " ") + "\n")
		}
		return b.String(), nil
	}
	return "", errors.New("unknown command")
}

// TestUnboundKeeper (plan 57 step f, question 482): on OpenBSD and FreeBSD, magrathea nebula adds the zone to the
// running unbound as a forward zone to the stub resolver (unbound-control forward_add +i: no DNSSEC for the zone; a
// transparent local zone, else a built-in local zone as test. answers NXDOMAIN),
// only while the agent holds the stub port (S-181), adds it again after a restart of unbound, changes it with the
// addresses, and removes it when the DNS is off and when Nebula stops. It changes no file.
func TestUnboundKeeper(t *testing.T) {
	notWindows(t)
	base := t.TempDir()
	path := filepath.Join(base, "dns.json")
	if err := os.WriteFile(path, split("home.internal", "100.64.0.5").Marshal(), 0o644); err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Stat(path)
	agent, _ := fileOwner(fi)
	holders := []uint32{agent}
	u := &fakeUnbound{zones: map[string]string{}, local: map[string]string{}}
	k := &UnboundKeeper{Path: path, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Control: u.run,
		Interval: 10 * time.Millisecond, Holders: func(string, int) ([]uint32, error) { return holders, nil }}
	want := "+i 100.64.0.5@" + itoa(zone.StubPort)
	if err := k.Step(); err != nil || u.zones["home.internal"] != want {
		t.Fatalf("the zone: %v %v", err, u.zones)
	}
	// A transparent local zone: a built-in local zone of unbound (for example test. or home.arpa.) does not hide the
	// forward zone.
	if u.local["home.internal"] != "transparent" {
		t.Errorf("the local zone: %v", u.local)
	}
	// The cache of unbound can have answers of before the zone (NXDOMAIN of the upstream, up to an hour): the keeper
	// empties the cache of the zone after the change.
	if !slices.Equal(u.flushed, []string{"home.internal"}) {
		t.Errorf("no flush_zone after the add: %v", u.flushed)
	}
	n := len(u.calls)
	if err := k.Step(); err != nil || slices.ContainsFunc(u.calls[n:], func(c string) bool {
		return strings.HasPrefix(c, "forward_add")
	}) {
		t.Errorf("a second add without a change: %v %v", err, u.calls[n:])
	}
	// A forward zone without the local zone (left by a magrathea nebula that crashed): the keeper adds the local zone.
	delete(u.local, "home.internal")
	if err := k.Step(); err != nil || u.local["home.internal"] != "transparent" {
		t.Errorf("a forward zone without the local zone: %v %v", err, u.local)
	}
	// A restart of unbound loses the zone: the keeper adds it again.
	delete(u.zones, "home.internal")
	if err := k.Step(); err != nil || u.zones["home.internal"] != want {
		t.Errorf("after a restart of unbound: %v %v", err, u.zones)
	}
	// New addresses.
	if err := os.WriteFile(path, split("home.internal", "100.64.0.6", "fd00::6").Marshal(), 0o644); err != nil {
		t.Fatal(err)
	}
	p := "@" + itoa(zone.StubPort)
	if err := k.Step(); err != nil || u.zones["home.internal"] != "+i 100.64.0.6"+p+" fd00::6"+p {
		t.Errorf("new addresses: %v %v", err, u.zones)
	}
	// Another user holds the port: the zone goes.
	holders = []uint32{agent + 1}
	if err := k.Step(); err == nil || len(u.zones) != 0 {
		t.Errorf("another user: %v %v", err, u.zones)
	}
	holders = []uint32{agent}
	if err := k.Step(); err != nil || len(u.zones) != 1 {
		t.Fatalf("again: %v %v", err, u.zones)
	}
	// The DNS off.
	if err := os.WriteFile(path, (&zone.File{Mode: zone.ModeOff}).Marshal(), 0o644); err != nil {
		t.Fatal(err)
	}
	u.flushed = nil
	if err := k.Step(); err != nil || len(u.zones) != 0 || len(u.local) != 0 {
		t.Errorf("off: %v %v %v", err, u.zones, u.local)
	}
	if !slices.Equal(u.flushed, []string{"home.internal"}) {
		t.Errorf("no flush_zone after the removal: %v", u.flushed)
	}
	// unbound does not run: an error that names it; nothing else.
	if err := os.WriteFile(path, split("home.internal", "100.64.0.5").Marshal(), 0o644); err != nil {
		t.Fatal(err)
	}
	u.down = true
	if err := k.Step(); err == nil || !strings.Contains(err.Error(), "unbound") {
		t.Errorf("unbound down: %v", err)
	}
	u.down = false
	// The stop of Nebula removes the zone.
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { k.Run(ctx); close(done) }()
	for i := 0; len(u.zonesCopy()) == 0; i++ {
		if i > 200 {
			t.Fatal("no zone")
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done
	if len(u.zones) != 0 || len(u.local) != 0 {
		t.Errorf("the zone stays after the stop: %v %v", u.zones, u.local)
	}
	// Check (the status): the zone with the addresses.
	u.zones["home.internal"] = want
	f := split("home.internal", "100.64.0.5")
	if ok, msg := CheckUnbound(u.run, f); !ok {
		t.Errorf("check: %s", msg)
	}
	if ok, msg := CheckUnbound(u.run, split("home.internal", "100.64.0.9")); ok || !strings.Contains(msg, "unbound") {
		t.Errorf("check of other addresses: %v %s", ok, msg)
	}
}

func itoa(n int) string { return strconv.Itoa(n) }

func (u *fakeUnbound) zonesCopy() map[string]string {
	out := map[string]string{}
	for k, v := range u.zones {
		out[k] = v
	}
	return out
}

// TestSocketUsers (plan 57 step f, S-181): the processes of the sockets on the stub port from fstat -n (OpenBSD) and
// sockstat (FreeBSD): UDP, and TCP that listens; not a connected socket. fstat cuts the user names to 8 characters
// (_magrathea_server is _magrath): the check uses the PID, and ps gives its UID.
func TestSocketUsers(t *testing.T) {
	fstat := "_magrath magrathea  93583   17* internet dgram udp 100.64.0.5:15353\n" +
		"root     nc  67583    3* internet stream tcp 0xffff800000b1f9e0 100.64.0.5:15353\n" +
		"other    nc  1    3* internet stream tcp 0xffff800000b1f9e0 100.64.0.5:15353 <-- 100.64.0.9:5000\n" +
		"tester   nc  2    3* internet6 dgram udp [fd00::5]:15353\n" +
		"tester   nc  3    3* internet dgram udp 100.64.0.5:1535\n"
	if got := fstatPIDs([]byte(fstat), "100.64.0.5", 15353); !slices.Equal(got, []int{93583, 67583}) {
		t.Errorf("fstat: %v", got)
	}
	if got := fstatPIDs([]byte(fstat), "fd00::5", 15353); !slices.Equal(got, []int{2}) {
		t.Errorf("fstat IPv6: %v", got)
	}
	sockstat := "tester nc         1659  3 tcp4  100.64.0.5:15353       *:*\n" +
		"_magrathea magrathea 1011 5 udp6 [fd00::5]:15353 *:*\n" +
		"root   nc         1653  3 udp4  100.64.0.50:15353       *:*\n"
	if got := sockstatPIDs([]byte(sockstat), "100.64.0.5", 15353); !slices.Equal(got, []int{1659}) {
		t.Errorf("sockstat: %v", got)
	}
	if got := sockstatPIDs([]byte(sockstat), "fd00::5", 15353); !slices.Equal(got, []int{1011}) {
		t.Errorf("sockstat IPv6: %v", got)
	}
	ps := "    1     0\n93583   301\n67583     0\n"
	if uids, err := pidUIDs([]byte(ps), []int{93583, 67583}); err != nil || !slices.Equal(uids, []uint32{301, 0}) {
		t.Errorf("the UIDs: %v %v", uids, err)
	}
	if _, err := pidUIDs([]byte(ps), []int{4242}); err == nil {
		t.Error("a process that ps does not show")
	}
}

// TestUnboundKeeperRemovesStaleZone (S-372, SR-2026-12-15b): a magrathea nebula that was killed left the forward zone
// to the stub addresses in unbound. When another user holds the stub port (S-181), a new keeper (it did not add the
// zone) removes that zone too: else unbound sends the names of the zone to the socket of that user.
func TestUnboundKeeperRemovesStaleZone(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dns.json")
	if err := os.WriteFile(path, split("home.internal", "100.64.0.5").Marshal(), 0o644); err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Stat(path)
	agent, _ := fileOwner(fi)
	u := &fakeUnbound{zones: map[string]string{"home.internal": "+i 100.64.0.5@" + itoa(zone.StubPort),
		"other.example": "+i 192.0.2.1@53"}, local: map[string]string{"home.internal": "transparent"}}
	k := &UnboundKeeper{Path: path, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Control: u.run,
		Holders: func(string, int) ([]uint32, error) { return []uint32{agent + 1}, nil }}
	if err := k.Step(); err == nil {
		t.Error("no error with another holder")
	}
	if _, ok := u.zones["home.internal"]; ok {
		t.Errorf("the stale zone stays: %v (%v)", u.zones, u.calls)
	}
	if _, ok := u.zones["other.example"]; !ok {
		t.Errorf("removed a zone of the host admin: %v", u.zones)
	}
}
