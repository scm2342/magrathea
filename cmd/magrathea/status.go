package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	"github.com/scm2342/magrathea/internal/agent"
	"github.com/scm2342/magrathea/internal/connstat"
	"github.com/scm2342/magrathea/internal/devclient"
	"github.com/scm2342/magrathea/internal/devservice"
	"github.com/scm2342/magrathea/internal/hint"
	"github.com/scm2342/magrathea/internal/labels"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/consent"
	"github.com/scm2342/magrathea/internal/devfeature"
	"github.com/scm2342/magrathea/internal/freshness"
	"github.com/scm2342/magrathea/internal/hostdns"
	"github.com/scm2342/magrathea/internal/zone"

	"github.com/scm2342/magrathea/internal/gateway"
	"github.com/scm2342/magrathea/internal/nebulactl"
	"github.com/slackhq/nebula/cert"
	"go.yaml.in/yaml/v3"
	"google.golang.org/protobuf/proto"
)

// upStateDir is the state directory of `magrathea up` in the home directory of the user (question 75).
const upStateDir = ".local/state/magrathea"

// clientDefaultDir is the default state directory of the client commands (login, admin, change, status): the
// systemd installation if it exists, else the state of `up` of this user.
func clientDefaultDir() string {
	home := upHomeOfCaller()
	if home == "" || os.Geteuid() != 0 {
		home, _ = os.UserHomeDir()
	}
	up := ""
	if home != "" {
		up = filepath.Join(home, upStateDir)
	}
	return clientDirFor(clientAgentDir, clientSocket, up)
}

// clientDirFor decides the state directory of the client commands: a running `magrathea up` of this user first (as
// frontendSocket); then the systemd installation when it has joined (agent.json), or when this user can not search
// its directory and its agent socket exists (the agent runs: the CLI uses the socket); then the state of `up`
// (not running); else the systemd directory. A directory that this user can not search is not "joined": an
// installed but not joined NixOS agent (a bug of release 0.16).
func clientDirFor(system, socket, up string) string {
	if up != "" && upSocket(up) != "" {
		return up
	}
	_, err := os.Stat(filepath.Join(system, "agent.json"))
	switch {
	case err == nil:
		return system
	case errors.Is(err, os.ErrPermission):
		if _, serr := os.Stat(socket); serr == nil {
			return system
		}
	}
	if up != "" {
		if _, err := os.Stat(filepath.Join(up, "agent.json")); err == nil {
			return up
		}
		if _, err := os.Stat(up); err == nil {
			return up
		}
	}
	return system
}

// statusMain shows the state of this device: magrathea status [-dir …].
func statusMain(fs *flag.FlagSet, x cmdIO) func() int {
	stdout := x.stdout
	stderr := x.stderr
	dir := fs.String("dir", clientDefaultDir(), dirHelp)
	peers := fs.Bool("peers", false, "a table of the tunnels: each peer, direct or through a relay; and the newest tunnels that this device started (the time, the tries)")
	return func() int {
		b, err := os.ReadFile(filepath.Join(*dir, "agent.json"))
		if errors.Is(err, os.ErrPermission) {
			// Release 0.33 (plan 41 §2.1): a user who can not read the files gets the status of the agent socket.
			if code, ok := statusFromSocket(frontendSocket(""), stdout, *peers); ok {
				return code
			}
			fmt.Fprintf(stderr, "magrathea status: %v: status reads the state of the agent of the service; "+
				"use "+hint.AsAdmin("magrathea status")+" (login, admin and exit use the agent socket; for magrathea up: "+
				"-dir ~/%s)\n", err, upStateDir)
			return 1
		}
		if errors.Is(err, os.ErrNotExist) {
			// No state yet: the agent of the service can run in the mode "not joined" (plan 52 step d).
			if notJoinedFromSocket(frontendSocket("")) {
				jsonStatus(stdout, false, nil)
				fmt.Fprintln(stdout, notJoinedLine)
				return 0
			}
		}
		if err != nil {
			fmt.Fprintf(stderr, "magrathea status: %v (not joined, or no access: try %s)\n", err,
				hint.AsAdmin("magrathea status"))
			return 1
		}
		var st struct {
			DeviceID            string `json:"device_id"`
			DeviceName          string `json:"device_name"`
			NetworkName         string `json:"network_name"`
			DeviceState         string `json:"device_state"`
			VerificationCode    string `json:"verification_code"` // plan 67 B11
			ManifestVersion     uint64 `json:"manifest_version"`
			ManifestConfirmedMs int64  `json:"manifest_confirmed_ms"`
			ManifestConfirmedV  uint64 `json:"manifest_confirmed_version"`
			UpdateRefused       string `json:"update_refused"`
			RenewalRefused      string `json:"renewal_refused"` // release 0.28 (plan 35)
			ConfirmDueMs        int64  `json:"confirm_due_ms"`
			UserDevice          bool   `json:"user_device"`
			ConfirmLimitMs      int64  `json:"confirm_limit_ms"` // plan 68 §4.5
			OwnerLogin          string `json:"owner_login"`
			RefusedReason       string `json:"refused_reason"`
			RefusedMs           int64  `json:"refused_ms"`
		}
		if err := json.Unmarshal(b, &st); err != nil {
			fmt.Fprintf(stderr, "magrathea status: %v\n", err)
			return exitCode(err)
		}
		jsonStatus(stdout, true, map[string]any{"id": st.DeviceID, "name": st.DeviceName, "network": st.NetworkName,
			"state": st.DeviceState, "verification_code": st.VerificationCode})
		fmt.Fprintf(stdout, "Device:      %s (%s), network %s, state %s\n", st.DeviceName, st.DeviceID, st.NetworkName,
			st.DeviceState)
		if n := labels.StateNotice(st.DeviceState, st.VerificationCode); n != "" { // plan 67 B11
			fmt.Fprintf(stdout, "Notice:      %s\n", n)
		}
		fmt.Fprintf(stdout, "Directory:   %s\n", *dir)
		if c := connectionLine(*dir); c != "" {
			fmt.Fprintf(stdout, "Connection:  %s\n", c)
		}
		fmt.Fprintf(stdout, "Manifest:    %s\n", manifestLine(st.ManifestVersion, st.ManifestConfirmedV, st.ManifestConfirmedMs, time.Now()))
		if l := entitlementsLine(*dir, st.ManifestVersion); l != "" {
			fmt.Fprintf(stdout, "Signer:      %s\n", l)
		}
		now := time.Now()
		bundle := &apiv1.ConfigBundle{}
		if raw, err := os.ReadFile(filepath.Join(*dir, "current", "bundle.pb")); err == nil {
			_ = proto.Unmarshal(raw, bundle)
		}
		for _, l := range devfeature.Notices(devfeature.Lacking(bundle), st.UpdateRefused) {
			fmt.Fprintf(stdout, "Update:      %s\n", strings.TrimPrefix(l, "Update "))
		}
		local := &localv1.GetStatusResponse{RenewalRefused: st.RenewalRefused, ConfirmDueMs: st.ConfirmDueMs,
			UserDevice: st.UserDevice, ConfirmLimitMs: st.ConfirmLimitMs, OwnerLogin: st.OwnerLogin,
			RefusedReason: st.RefusedReason, RefusedMs: st.RefusedMs}
		if _, err := os.Stat(filepath.Join(*dir, "access-ended")); err == nil { // plan 68 §4.6: the mark of the agent
			local.AccessEndedMs = 1
		}
		if a := devclient.AccessOf(local, now, ""); a.Text != "" {
			fmt.Fprintf(stdout, "Access:      %s%s\n", a.Text, loginHint(a))
		}
		docs := &localv1.GetStatusResponse{} // release 0.35 (plan 47 §4.3)
		consent.SetDocuments(docs, bundle.GetDocuments())
		docs.Restrictions = bundle.GetRestrictions() // plan 79 §4.10
		for _, l := range devclient.RestrictionNotices(docs, now) {
			fmt.Fprintf(stdout, "Restricted:  %s\n", l)
		}
		for _, l := range devclient.DocumentNotices(docs, now) {
			fmt.Fprintf(stdout, "Documents:   %s\n", l)
		}
		// Release 0.40 (plan 47 §6.1): the session of an admin is in the memory of the running agent: its socket.
		// Plan 65 §4: the reads of the reports of this device are in its memory too.
		debug, reads := noticesFromSocket(frontendSocket(""), now)
		for _, l := range debug {
			fmt.Fprintf(stdout, "Debug:       %s\n", l)
		}
		for _, l := range reads {
			fmt.Fprintf(stdout, "Reports:     %s\n", l)
		}
		for _, l := range devclient.ServiceNotices(&localv1.GetStatusResponse{ // plan 61 §8
			ServicesOffered: devservice.OfferedServices(bundle, now)}) {
			fmt.Fprintf(stdout, "Services:    %s\n", l)
		}
		for _, kind := range []string{"operational", "bootstrap"} {
			pemBytes, err := os.ReadFile(filepath.Join(*dir, "current", kind+".crt"))
			if err != nil || len(pemBytes) == 0 {
				fmt.Fprintf(stdout, "%-12s none\n", strings.ToUpper(kind[:1])+kind[1:]+":")
				continue
			}
			c, _, err := cert.UnmarshalCertificateFromPEM(pemBytes)
			if err != nil {
				continue
			}
			var nets []string
			for _, n := range c.Networks() {
				nets = append(nets, n.Addr().String())
			}
			fmt.Fprintf(stdout, "%-12s %s, valid until %s (%s)\n", strings.ToUpper(kind[:1])+kind[1:]+":",
				strings.Join(nets, " "), localTime(c.NotAfter()), validFor(c.NotAfter().Sub(now)))
		}
		if host, err1 := os.ReadFile(filepath.Join(*dir, "current", "host.crt")); err1 == nil {
			if op, err2 := os.ReadFile(filepath.Join(*dir, "current", "operational.crt")); err2 == nil && string(op) == string(host) {
				fmt.Fprintln(stdout, "In use:      the operational certificate")
			} else {
				fmt.Fprintln(stdout, "In use:      the bootstrap certificate (only the Magrathea API)")
			}
		}
		ctl, err := nebulactl.FromConfig(filepath.Join(*dir, "current", "nebula.yml"), 3*time.Second)
		if err == nil {
			if _, err = ctl.Version(); err == nil {
				tunnels, _ := ctl.Hostmap()
				local := agent.LocalTunnels(tunnels, nodeNames(*dir, st.ManifestVersion))
				direct, relay, none := devclient.PathCounts(local)
				fmt.Fprintf(stdout, "Nebula:      running, %d tunnels (%d direct, %d through a relay, %d without a path yet)\n",
					len(tunnels), direct, relay, none)
				if *peers {
					peerTable(stdout, local)
					// Plan 65 §2: the file of magrathea nebula (root reads it).
					cs, _, _ := connstat.ReadFile(filepath.Join(filepath.Dir(defaultNebulaSocket), connstat.FileName))
					connectTable(stdout, agent.LocalConnects(cs, nodeNames(*dir, st.ManifestVersion)))
				}
			}
		}
		if err != nil {
			fmt.Fprintf(stdout, "Nebula:      not reachable (%v)\n", err)
		}
		fmt.Fprintf(stdout, "DNS:         %s\n", dnsLine(filepath.Join(*dir, "current", zone.FileName)))
		if yml, err := os.ReadFile(filepath.Join(*dir, "current", "nebula.yml")); err == nil {
			for i, l := range routeLines(yml, localNetworks("")) {
				label := "Routes:     "
				if i > 0 {
					label = "            "
				}
				fmt.Fprintln(stdout, label, l)
			}
		}
		if b, err := os.ReadFile(filepath.Join(*dir, "current", gateway.FileName)); err == nil {
			if f, err := gateway.Parse(b); err == nil {
				if ft := f.FullTunnel; ft != nil {
					line := "Exit node:   " + ft.Exit + " (the full tunnel; magrathea exit shows the offer"
					host := hostGatewayStatus()
					if host.FallBack == ft.Exit {
						line = "Exit node:   " + ft.Exit + " (" + gateway.FallBackText + "; magrathea exit shows the offer"
					}
					if k := killSwitchText(ft.KillSwitch, host.Mode); k != "" {
						line += ", " + k
					}
					fmt.Fprintln(stdout, line+")")
				}
				if len(f.Routes) > 0 || f.Exit {
					var names []string
					for _, r := range f.Routes {
						names = append(names, r.Name)
					}
					if f.Exit {
						names = append(names, "exit node")
					}
					fmt.Fprintf(stdout, "Gateway:     %s\n", strings.Join(names, ", "))
				}
			}
		}
		if pid, ok := alive(filepath.Join(*dir, "run", "up.pid")); ok {
			fmt.Fprintf(stdout, "Mode:        magrathea up (pid %d)\n", pid)
		}
		return 0
	}
}

// connectionLine describes the switch of the user (ADR-0066) from the file of the agent; empty: connected.
func connectionLine(dir string) string {
	b, err := os.ReadFile(filepath.Join(dir, "disconnected"))
	if err != nil {
		return ""
	}
	var st struct {
		SinceMs int64  `json:"since_ms"`
		By      string `json:"by"`
	}
	if json.Unmarshal(b, &st) != nil || st.SinceMs == 0 {
		return ""
	}
	return devclient.ConnectionText(&localv1.GetStatusResponse{DisconnectedMs: st.SinceMs, DisconnectedBy: st.By})
}

// statusFromSocket prints the status that the agent socket gives (a user who can not read the files of the agent;
// release 0.33). ok is false when the socket does not answer.
// noticesFromSocket are the lines of a session of an admin and of the reads of the reports from the memory of the
// running agent (none without an answer in 2 s).
func noticesFromSocket(path string, now time.Time) (debug, reads []string) {
	ctx, cancel := deadline(2 * time.Second)
	defer cancel()
	s, err := devclient.DialSocket(ctx, path)
	if err != nil {
		return nil, nil
	}
	st, err := s.Status(ctx)
	if err != nil {
		return nil, nil
	}
	return devclient.DebugNotices(st, now), devclient.ReportReadNotices(st, now)
}

// jsonStatus sets the result of status -json: joined, and the device (id, name, network, state, verification_code).
func jsonStatus(w io.Writer, joined bool, device map[string]any) {
	if j := jsonResult(w); j != nil {
		j.set("joined", joined)
		if device != nil {
			j.set("device", device)
		}
	}
}

// notJoinedLine is the status of an agent in the mode "not joined".
const notJoinedLine = "Device:      not joined yet (magrathea join, or the page \"Join a network\" of magrathea gui)"

// notJoinedFromSocket tells whether the agent at path answers in the mode "not joined" (2 s; no identity of a device).
func notJoinedFromSocket(path string) bool {
	ctx, cancel := deadline(2 * time.Second)
	defer cancel()
	nj, err := devclient.DialOnboard(path).NotJoined(ctx)
	return err == nil && nj
}

func statusFromSocket(path string, stdout io.Writer, peers bool) (int, bool) {
	ctx, cancel := deadline(10 * time.Second)
	defer cancel()
	s, err := devclient.DialSocket(ctx, path)
	if err != nil {
		return 0, false
	}
	st, err := s.Status(ctx)
	if err != nil {
		return 0, false
	}
	if st.GetNotJoined() {
		jsonStatus(stdout, false, nil)
		fmt.Fprintln(stdout, notJoinedLine)
		return 0, true
	}
	jsonStatus(stdout, true, map[string]any{"id": st.GetDeviceId(), "name": st.GetDeviceName(),
		"network": st.GetNetworkName(), "state": st.GetDeviceState(), "verification_code": st.GetVerificationCode()})
	printSocketStatus(stdout, st, path, peers, time.Now())
	return 0, true
}

// printSocketStatus is the output of magrathea status from the answer of the agent socket. It has the same lines as
// the output from the files, where the answer has the data (plan 67 B10, DOCS-FLOWS-07).
func printSocketStatus(stdout io.Writer, st *localv1.GetStatusResponse, path string, peers bool, now time.Time) {
	fmt.Fprintf(stdout, "Device:      %s (%s), network %s, state %s\n", st.GetDeviceName(), st.GetDeviceId(),
		st.GetNetworkName(), st.GetDeviceState())
	if n := labels.StateNotice(st.GetDeviceState(), st.GetVerificationCode()); n != "" { // plan 67 B11
		fmt.Fprintf(stdout, "Notice:      %s\n", n)
	}
	fmt.Fprintf(stdout, "Agent:       the socket %s\n", path)
	if c := devclient.ConnectionText(st); c != "" {
		fmt.Fprintf(stdout, "Connection:  %s\n", c)
	}
	if ms := st.GetManifestConfirmedMs(); ms > 0 {
		at := time.UnixMilli(ms)
		fmt.Fprintf(stdout, "Manifest:    confirmed by the voters at %s (%s ago)\n", localTime(at), remaining(now.Sub(at)))
	} else {
		fmt.Fprintln(stdout, "Manifest:    no freshness statement of the voters yet")
	}
	for _, l := range devfeature.Notices(st.GetUpdates(), st.GetUpdateRefused()) {
		fmt.Fprintf(stdout, "Update:      %s\n", strings.TrimPrefix(l, "Update "))
	}
	if a := devclient.AccessOf(st, now, ""); a.Text != "" { // plan 68 §4.5: the state of the network access
		fmt.Fprintf(stdout, "Access:      %s%s\n", a.Text, loginHint(a))
	}
	for _, l := range devclient.RestrictionNotices(st, now) { // plan 79 §4.10 (G-15)
		fmt.Fprintf(stdout, "Restricted:  %s\n", l)
	}
	for _, l := range devclient.DocumentNotices(st, now) { // release 0.35 (plan 47 §4.3)
		fmt.Fprintf(stdout, "Documents:   %s\n", l)
	}
	for _, l := range devclient.DebugNotices(st, now) { // release 0.40 (plan 47 §6.1)
		fmt.Fprintf(stdout, "Debug:       %s\n", l)
	}
	for _, l := range devclient.ReportReadNotices(st, now) { // plan 65 §4
		fmt.Fprintf(stdout, "Reports:     %s\n", l)
	}
	for _, l := range devclient.ServiceNotices(st) { // plan 61 §8
		fmt.Fprintf(stdout, "Services:    %s\n", l)
	}
	for _, l := range devclient.OverlapNotices(st) { // questions 534, 535
		fmt.Fprintf(stdout, "Warning:     %s\n", l)
	}
	for _, c := range st.GetCertificates() {
		label := strings.ToUpper(c.GetKind()[:1]) + c.GetKind()[1:] + ":"
		until := time.UnixMilli(c.GetNotAfterMs())
		fmt.Fprintf(stdout, "%-12s %s, valid until %s (%s)\n", label, strings.Join(c.GetAddresses(), " "),
			localTime(until), validFor(until.Sub(now)))
	}
	for _, c := range st.GetCertificates() {
		if !c.GetInUse() {
			continue
		}
		if c.GetKind() == "operational" {
			fmt.Fprintln(stdout, "In use:      the operational certificate")
		} else {
			fmt.Fprintln(stdout, "In use:      the bootstrap certificate (only the Magrathea API)")
		}
	}
	if st.GetNebulaRunning() {
		direct, relay, none := devclient.PathCounts(st.GetTunnels())
		fmt.Fprintf(stdout, "Nebula:      running, %d tunnels (%d direct, %d through a relay, %d without a path yet)\n",
			len(st.GetTunnels()), direct, relay, none)
		if peers {
			peerTable(stdout, st.GetTunnels())
			connectTable(stdout, st.GetConnects())
		}
	} else {
		fmt.Fprintf(stdout, "Nebula:      not running (%s)\n", st.GetNebulaError())
	}
	if d := st.GetDns(); d != nil {
		fmt.Fprintf(stdout, "DNS:         %s\n", socketDNSLine(d))
	}
}

// dnsLine describes the overlay DNS of the current generation (plans/21, question 82).
func dnsLine(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return "off (no dns.json in the current generation)"
	}
	f, err := zone.Parse(b)
	if err != nil {
		return "off (" + err.Error() + ")"
	}
	if !f.Active() {
		return "off (" + f.Reason + ")"
	}
	ctx, cancel := deadline(3 * time.Second)
	defer cancel()
	_, detail := hostdns.Check(ctx, f)
	mode := f.Mode
	if f.Mode == zone.ModeFull {
		mode += " (the other names to " + strings.Join(f.Servers, " ") + ")"
	}
	line := fmt.Sprintf("%s, zone %s, %d records, stub resolver on %s port %d; %s", mode, f.Zone, len(f.Records),
		strings.Join(f.Addresses, " "), zone.StubPort, detail)
	if f.Reason != "" { // for example the DNS of an exit node (plan 31, question 170)
		line += "; " + f.Reason
	}
	return line
}

// manifestLine describes the manifest of the device and its freshness statement (ADR-0043).
func manifestLine(version, confirmedVersion uint64, confirmedMs int64, now time.Time) string {
	if confirmedMs == 0 {
		return fmt.Sprintf("version %d (no freshness statement of the voters yet)", version)
	}
	at := time.UnixMilli(confirmedMs)
	age := now.Sub(at)
	line := fmt.Sprintf("version %d, confirmed by the voters at %s (%s ago)", version, localTime(at), remaining(age))
	if confirmedVersion != 0 && confirmedVersion != version {
		line = fmt.Sprintf("version %d (not confirmed yet; the voters confirmed version %d at %s, %s ago)", version,
			confirmedVersion, localTime(at), remaining(age))
	}
	if age > freshness.MaxAge {
		line += "; WARNING: older than 7 days: the list of server nodes of this device can be old; tell your admin"
	}
	return line
}

// routeLines describes the installed unsafe routes of a Nebula configuration (plan 31, question 169) against the
// networks of the local interfaces: a route with the metric of the agent leaves a local network with the same
// prefix on its link; a forced route (no metric) replaces its route; a more specific local network stays local.
func routeLines(nebulaYAML []byte, locals map[string][]netip.Prefix) []string {
	var cfg struct {
		Tun struct {
			UnsafeRoutes []struct {
				Route   string `yaml:"route"`
				Metric  int    `yaml:"metric"`
				Install *bool  `yaml:"install"`
			} `yaml:"unsafe_routes"`
		} `yaml:"tun"`
	}
	if yaml.Unmarshal(nebulaYAML, &cfg) != nil {
		return nil
	}
	ifaces := slices.Sorted(maps.Keys(locals))
	var out []string
	for _, r := range cfg.Tun.UnsafeRoutes {
		p, err := netip.ParsePrefix(r.Route)
		if err != nil || (r.Install != nil && !*r.Install) {
			continue
		}
		line := r.Route + " through the overlay"
	ifs:
		for _, name := range ifaces {
			for _, l := range locals[name] {
				l = l.Masked()
				switch {
				case !l.Overlaps(p):
				case l.Bits() == p.Bits() && r.Metric > 0:
					line = fmt.Sprintf("%s on the local network of %s (the local network wins; routes.forced: the overlay)",
						r.Route, name)
					break ifs
				case l.Bits() == p.Bits():
					line = fmt.Sprintf("%s through the overlay (forced: it replaces the route of the local network of %s)",
						r.Route, name)
					break ifs
				case l.Bits() > p.Bits():
					line = fmt.Sprintf("%s through the overlay, but %s of %s stays local", r.Route, l, name)
					break ifs
				default:
					line = fmt.Sprintf("%s through the overlay (more specific than the local network of %s)", r.Route, name)
					break ifs
				}
			}
		}
		out = append(out, line)
	}
	return out
}

// localNetworks returns the networks of the interfaces of this host, without the Nebula interfaces and loopback.
func localNetworks(tunDev string) map[string][]netip.Prefix {
	out := map[string][]netip.Prefix{}
	ifs, err := net.Interfaces()
	if err != nil {
		return out
	}
	for _, i := range ifs {
		if i.Flags&net.FlagLoopback != 0 || i.Name == tunDev || strings.HasPrefix(i.Name, "mg") {
			continue
		}
		addrs, _ := i.Addrs()
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok {
				if p, err := netip.ParsePrefix(n.String()); err == nil {
					out[i.Name] = append(out[i.Name], p.Masked())
				}
			}
		}
	}
	return out
}

// entitlementsLine is a warning when the entitlements of the network (ADR-0052) have no effect: the current manifest
// has one voter (S-18). Empty: no warning.
func entitlementsLine(dir string, version uint64) string {
	raw, err := os.ReadFile(filepath.Join(dir, "trust", "manifests", fmt.Sprintf("%d.pb", version)))
	if err != nil {
		return ""
	}
	s, m := &signv1.Signed{}, &signv1.Manifest{}
	if proto.Unmarshal(raw, s) != nil || proto.Unmarshal(s.GetBody(), m) != nil {
		return ""
	}
	voters := 0
	for _, n := range m.GetNodes() {
		if n.GetRole() == signv1.ManifestNode_ROLE_VOTER {
			voters++
		}
	}
	if voters != 1 {
		return ""
	}
	return "the entitlements have no effect: the network has 1 voter (a compromised server node can issue each " +
		"certificate; refer to Server nodes)"
}

// nodeNames maps the ID of each server node (the name in its certificate) to its name, from the manifest of the
// device.
func nodeNames(dir string, version uint64) map[string]string {
	out := map[string]string{}
	raw, err := os.ReadFile(filepath.Join(dir, "trust", "manifests", fmt.Sprintf("%d.pb", version)))
	if err != nil {
		return out
	}
	s, m := &signv1.Signed{}, &signv1.Manifest{}
	if proto.Unmarshal(raw, s) != nil || proto.Unmarshal(s.GetBody(), m) != nil {
		return out
	}
	for _, n := range m.GetNodes() {
		out[n.GetId()] = n.GetName()
	}
	return out
}

// peerTable prints the tunnels (status -peers, plan 34): the peer, the overlay addresses, the path.
func peerTable(out io.Writer, ts []*localv1.LocalTunnel) {
	slices.SortFunc(ts, func(a, b *localv1.LocalTunnel) int { return strings.Compare(a.GetName(), b.GetName()) })
	tb := newIndentedTable(out, "  ", "PEER", "ADDRESSES", "PATH")
	defer tb.flush()
	for _, t := range ts {
		path := devclient.PathText(t)
		if t.GetUnderlayAddress() != "" {
			path += " (" + t.GetUnderlayAddress() + ")"
		}
		tb.row(t.GetName(), strings.Join(t.GetOverlayAddresses(), ","), path)
	}
}

// connectsShown is the number of the new tunnels that status -peers shows.
const connectsShown = 20

// connectTable prints the newest tunnels that this device started (plan 65 §2): the time until the tunnel carried
// traffic, the path, the tries. Nothing when there are none (or the caller may not read them, R-15).
func connectTable(out io.Writer, cs []*localv1.LocalConnect) {
	if len(cs) == 0 {
		return
	}
	fmt.Fprintf(out, "New tunnels (the newest first; the time until the tunnel carried traffic):\n")
	for _, c := range cs[:min(len(cs), connectsShown)] {
		fmt.Fprintf(out, "  %s\n", devclient.ConnectLine(c))
	}
}

// socketDNSLine is the DNS line of the status through the agent socket: the mode, and the reason in brackets (as
// dnsLine).
func socketDNSLine(d *localv1.LocalDNS) string {
	if r := d.GetReason(); r != "" {
		return d.GetMode() + " (" + r + ")"
	}
	return d.GetMode()
}

// hostGatewayStatus is the status file of magrathea nebula (empty without a current one; S-248).
func hostGatewayStatus() gateway.Status {
	s, current, err := gateway.ReadStatus(filepath.Join(filepath.Dir(defaultNebulaSocket), gateway.StatusFile), time.Now())
	if err != nil || !current { // S-274: an old status is not the current mode
		return gateway.Status{}
	}
	return *s
}

// loginHint is the command of the action "Log in" of the network access (plan 68 §4.8) for the CLI.
func loginHint(a devclient.Access) string {
	if a.Login {
		return " (magrathea login)"
	}
	return ""
}
