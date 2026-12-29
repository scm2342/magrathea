// Package generation keeps the configuration generations of a Nebula instance (plans/18, plans/08 G7):
//
//	<base>/generations/<n>/   the files of generation n
//	<base>/current  -> generations/<n>   Nebula reads only through this symlink
//	<base>/previous -> generations/<m>   for a rollback
//
// A change is atomic: write and fsync the new directory, then rename a new symlink over current. A crash at any
// step leaves a valid current. The last Keep generations stay (and always the targets of current and previous).
//
// Windows (plan 52 step e): the account of the agent can not make symlinks. current is a folder with a copy of the
// generation and the file .target (its target), changed through two renames; previous is a file with its target
// (link_windows.go).
package generation

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/scm2342/magrathea/internal/privfile"
	"github.com/scm2342/magrathea/internal/replacefile"
)

// Store is the generation directory of one Nebula instance.
type Store struct {
	Base string
	Keep int // default 3
}

// ErrNone means that there is no current generation.
var ErrNone = errors.New("generation: no current generation")

func (s Store) dir(n int) string { return filepath.Join(s.Base, "generations", strconv.Itoa(n)) }

// CurrentPath is the path through the current symlink. Configuration files refer to their files with it.
func (s Store) CurrentPath(file string) string { return filepath.Join(s.Base, "current", file) }

// list returns the generation numbers, sorted.
func (s Store) list() ([]int, error) {
	entries, err := os.ReadDir(filepath.Join(s.Base, "generations"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []int
	for _, e := range entries {
		if n, err := strconv.Atoi(e.Name()); err == nil && e.IsDir() {
			out = append(out, n)
		}
	}
	slices.Sort(out)
	return out, nil
}

func (s Store) target(link string) (int, error) {
	t, err := s.readLink(link)
	if errors.Is(err, os.ErrNotExist) {
		return 0, ErrNone
	}
	if err != nil {
		return 0, err
	}
	n, err := strconv.Atoi(filepath.Base(t))
	if err != nil || !strings.HasPrefix(t, "generations/") {
		return 0, fmt.Errorf("generation: %s points to %q", link, t)
	}
	return n, nil
}

// Current returns the number of the current generation.
func (s Store) Current() (int, error) { return s.target("current") }

// Read returns a file of the current generation.
func (s Store) Read(file string) ([]byte, error) { return os.ReadFile(s.CurrentPath(file)) }

// Write makes a new generation with the files (name → content, mode 0640) and makes it current. The old current
// becomes previous.
func (s Store) Write(files map[string][]byte) (int, error) {
	list, err := s.list()
	if err != nil {
		return 0, err
	}
	n := 1
	if len(list) > 0 {
		n = list[len(list)-1] + 1
	}
	// A unique temporary directory: a second writer (for example, an agent that starts during a join) can not mix
	// its files into this generation. The rename then fails for one of them instead.
	if err := os.MkdirAll(filepath.Dir(s.dir(n)), 0o750); err != nil {
		return 0, err
	}
	tmp, err := os.MkdirTemp(filepath.Dir(s.dir(n)), strconv.Itoa(n)+".tmp-")
	if err != nil {
		return 0, err
	}
	defer os.RemoveAll(tmp) // after a successful rename, it does not exist any more
	if err := os.Chmod(tmp, 0o750); err != nil {
		return 0, err
	}
	for name, content := range files {
		if strings.ContainsRune(name, '/') || strings.ContainsRune(name, '\\') || name == targetFile {
			return 0, fmt.Errorf("generation: file name %q", name)
		}
		if err := writeSync(filepath.Join(tmp, name), content, 0o640); err != nil {
			return 0, err
		}
	}
	if err := syncDir(tmp); err != nil {
		return 0, err
	}
	if err := os.Rename(tmp, s.dir(n)); err != nil {
		return 0, err
	}
	if err := syncDir(filepath.Dir(tmp)); err != nil {
		return 0, err
	}
	if cur, err := s.Current(); err == nil {
		if err := s.link("previous", cur); err != nil {
			return 0, err
		}
	} else if !errors.Is(err, ErrNone) {
		return 0, err
	}
	if err := s.link("current", n); err != nil {
		return 0, err
	}
	return n, s.prune()
}

// Rollback makes previous the current generation (dead-man rollback, plans/18). The failed generation becomes
// previous, so that it stays for the report.
func (s Store) Rollback() (int, error) {
	prev, err := s.target("previous")
	if err != nil {
		return 0, err
	}
	cur, err := s.Current()
	if err != nil {
		return 0, err
	}
	if err := s.link("current", prev); err != nil {
		return 0, err
	}
	return prev, s.link("previous", cur)
}

func (s Store) prune() error {
	keep := s.Keep
	if keep == 0 {
		keep = 3
	}
	list, err := s.list()
	if err != nil {
		return err
	}
	s.cleanLinks()
	cur, _ := s.target("current")
	prev, _ := s.target("previous")
	for i, n := range list {
		if i < len(list)-keep && n != cur && n != prev {
			if err := os.RemoveAll(s.dir(n)); err != nil {
				return err
			}
		}
	}
	return nil
}

func writeSync(path string, content []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := f.Write(content); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// WriteFileAtomic writes a file (for example a key) through a temporary file and a rename.
func WriteFileAtomic(path string, content []byte, mode os.FileMode) error {
	// A temporary file of its own for each write: two writers of the same file must not share one (the loop of the
	// agent and its socket both save agent.json).
	f, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(tmp)
		}
	}()
	if err := f.Chmod(mode); err != nil {
		f.Close()
		return err
	}
	// S-386: a private mode is no protection on Windows; there the file gets a protected DACL before its content.
	if mode&0o077 == 0 {
		if err := privfile.Restrict(tmp); err != nil {
			f.Close()
			return err
		}
	}
	if _, err := f.Write(content); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := replace(tmp, path); err != nil {
		return err
	}
	ok = true
	return syncDir(filepath.Dir(path))
}

// Local are the local parts of a Nebula configuration (plans/18): the server leaves them out.
type Local struct {
	CA, Cert, Key string // absolute paths (through current for CA and Cert)
	ControlSocket string
	ControlGroup  string // group that can use the control socket; empty: only the owner
	TunDev        string
	LogLevel      string
	// Capture: a local diagnostic capture runs (plan 75): magrathea nebula writes each log line into the stream file
	// of its runtime folder (the key magrathea.capture; upstream Nebula ignores it).
	Capture bool
	// CaptureLogLevel is the level of the client setting log.level during a capture (the key
	// magrathea.capture_log_level): the ring of the debug mode keeps only the lines at that level or higher (S-652).
	CaptureLogLevel string
	// Exit is the exit node that this device uses (plans/24), or nil: the unsafe routes 0.0.0.0/0 and ::/0 through it
	// without a route in the kernel (`magrathea nebula` makes the full tunnel), and the mark of the Nebula packets.
	Exit *ExitRoute
	// The client settings (plans/24): the MTU (0: the server's), the unsafe routes that the device does not use
	// (their networks), and additional unsafe routes (through an exit node, installed in the kernel).
	MTU          int
	RemoveRoutes []string
	Additional   []Route
	// NoRelays: the client setting relay.use off (ADR-0051): no relays of the server, and use_relays false.
	NoRelays bool
	// NoPunchy: the client setting punchy off (release 0.28, ADR-0060); else punchy.punch and punchy.respond are on.
	NoPunchy bool
	// ListenPort and Advertise: the client settings listen.port and listen.advertise (plan 31, question 167): a
	// fixed UDP port behind a port forward, and its public addresses for the lighthouses. 0, nil: none.
	ListenPort int
	Advertise  []string
	// Forced are the networks of the routes in the client setting routes.forced (plan 31, question 169): without
	// the metric RouteMetric, so that they replace a local route of the same network.
	Forced []string
}

// RouteMetric is the metric of the unsafe routes in the kernel (plan 31, question 169): higher than the routes of
// the local networks (0 for a static address; dhcpcd 1000 and more, NetworkManager 100 and more), so that a local
// network with the same prefix stays on its link. Without that link, the route of the overlay applies.
const RouteMetric = 30000

// Route is an additional unsafe route.
type Route struct {
	Route, Via string
}

// ExitRoute is the exit node of a device: its overlay addresses (empty: not that IP version), and the mark.
type ExitRoute struct {
	IP4, IP6 string
	Mark     int
}

// virtualInterfaces are the interfaces of containers and virtual machines (regular expressions of Nebula): their
// addresses are of this host only, and a peer can not reach them.
var virtualInterfaces = []string{"docker.*", "br-.*", "veth.*", "virbr.*", "vnet.*", "cni.*", "flannel.*", "cali.*",
	"podman.*", "lxcbr.*", "lxdbr.*", "vboxnet.*", "vmnet.*"}

// LocalAllowList is lighthouse.local_allow_list of a device (the field test of 2026-12-08, question 421): the
// addresses that it reports to the lighthouses. Not the addresses of virtual interfaces and of its own Nebula
// interface dev, not link-local addresses, and not a NAT64 address (64:ff9b::/96) of a private or link-local IPv4
// address, or of the local NAT64 prefix (64:ff9b:1::/48): a peer can not reach them, and each try of a peer is an
// error in its log. The other addresses stay (also the private IPv4 addresses and the ULAs: a direct path in the
// same local network, plan 36).
func LocalAllowList(dev string) map[string]any {
	ifs := map[string]any{}
	for _, re := range virtualInterfaces {
		ifs[re] = false
	}
	if dev != "" {
		ifs[regexp.QuoteMeta(dev)] = false
	}
	return map[string]any{
		"interfaces":          ifs,
		"0.0.0.0/0":           true,
		"169.254.0.0/16":      false,
		"::/0":                true,
		"fe80::/10":           false,
		"64:ff9b::a00:0/104":  false, // 10.0.0.0/8
		"64:ff9b::ac10:0/108": false, // 172.16.0.0/12
		"64:ff9b::c0a8:0/112": false, // 192.168.0.0/16
		"64:ff9b::a9fe:0/112": false, // 169.254.0.0/16
		"64:ff9b::6440:0/106": false, // 100.64.0.0/10 (the shared address space of carriers)
		"64:ff9b:1::/48":      false,
	}
}

// Complete adds the local parts to the Nebula configuration of the server (YAML) and returns the file.
func Complete(serverYAML []byte, l Local) ([]byte, error) {
	cfg := map[string]any{}
	if err := yaml.Unmarshal(serverYAML, &cfg); err != nil {
		return nil, fmt.Errorf("generation: configuration of the server: %w", err)
	}
	section := func(name string) map[string]any {
		m, ok := cfg[name].(map[string]any)
		if !ok {
			m = map[string]any{}
			cfg[name] = m
		}
		return m
	}
	pki := section("pki")
	pki["ca"], pki["cert"], pki["key"] = l.CA, l.Cert, l.Key
	control := map[string]any{"socket": l.ControlSocket}
	if l.ControlGroup != "" {
		control["group"] = l.ControlGroup
	}
	section("local_api")["control"] = control
	if l.TunDev != "" {
		section("tun")["dev"] = l.TunDev
	}
	if l.LogLevel != "" {
		section("logging")["level"] = l.LogLevel
	}
	if l.Capture {
		section("magrathea")["capture"] = true
		if l.CaptureLogLevel != "" {
			section("magrathea")["capture_log_level"] = l.CaptureLogLevel
		}
	}
	if l.MTU > 0 {
		section("tun")["mtu"] = l.MTU
	}
	if l.ListenPort > 0 {
		section("listen")["port"] = l.ListenPort
	}
	if len(l.Advertise) > 0 {
		section("lighthouse")["advertise_addrs"] = l.Advertise
	}
	section("lighthouse")["local_allow_list"] = LocalAllowList(l.TunDev)
	// Release 0.28 (plan 36, ADR-0060): the peer sends a packet back through its firewall or NAT at once (delay 0: the
	// punch must come before the relay answers, else the tunnel starts on the relay and stays there).
	if !l.NoPunchy {
		punchy := section("punchy")
		punchy["punch"], punchy["respond"], punchy["delay"] = true, true, "0s"
	} else if p, ok := cfg["punchy"].(map[string]any); ok {
		// S-34 (SR-2026-12-02): the node sends punch and respond on for each host; the client setting turns them off.
		p["punch"], p["respond"] = false, false
	}
	if l.NoRelays {
		relay := section("relay")
		delete(relay, "relays")
		relay["use_relays"] = false
	}
	if len(l.RemoveRoutes) > 0 || len(l.Additional) > 0 {
		tun := section("tun")
		routes, _ := tun["unsafe_routes"].([]any)
		var kept []any
		for _, r := range routes {
			if m, ok := r.(map[string]any); ok && slices.Contains(l.RemoveRoutes, fmt.Sprint(m["route"])) {
				continue
			}
			kept = append(kept, r)
		}
		for _, r := range l.Additional {
			kept = append(kept, map[string]any{"route": r.Route, "via": r.Via})
		}
		if len(kept) == 0 {
			delete(tun, "unsafe_routes")
		} else {
			tun["unsafe_routes"] = kept
		}
	}
	// The metric of the installed unsafe routes (question 169); not for a route that is not installed (the exit
	// node: its own routing table) or a forced one.
	tunSection, _ := cfg["tun"].(map[string]any)
	if routes, ok := tunSection["unsafe_routes"].([]any); ok {
		for _, r := range routes {
			m, ok := r.(map[string]any)
			if !ok || m["install"] == false || slices.Contains(l.Forced, fmt.Sprint(m["route"])) {
				continue
			}
			m["metric"] = RouteMetric
		}
	}
	if e := l.Exit; e != nil {
		tun := section("tun")
		routes, _ := tun["unsafe_routes"].([]any)
		for _, r := range []struct{ route, via string }{{"0.0.0.0/0", e.IP4}, {"::/0", e.IP6}} {
			if r.via != "" {
				routes = append(routes, map[string]any{"route": r.route, "via": r.via, "install": false})
			}
		}
		tun["unsafe_routes"] = routes
		section("listen")["so_mark"] = e.Mark
	}
	return yaml.Marshal(cfg)
}

// replace renames oldpath over newpath (replacefile: on Windows again while a reader has newpath open).
func replace(oldpath, newpath string) error { return replacefile.Replace(oldpath, newpath) }

// SyncDir makes the entries of the directory dir durable (a removal or a rename; nothing on Windows).
func SyncDir(dir string) error { return syncDir(dir) }

// KeyPath returns pki.key of a Nebula configuration (YAML; empty: none or not YAML).
func KeyPath(nebulaYAML []byte) string {
	var cfg struct {
		PKI struct {
			Key string `yaml:"key"`
		} `yaml:"pki"`
	}
	if yaml.Unmarshal(nebulaYAML, &cfg) != nil {
		return ""
	}
	return cfg.PKI.Key
}
