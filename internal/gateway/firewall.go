package gateway

// The firewall mode of a host and the status of the keeper for the agent (plan 54, questions 437 to 440).

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// The firewall modes of a host (plan 54 §3, question 438). Only the host admin selects one (the flag -firewall of
// magrathea nebula); the network can not change it.
const (
	ModeManaged = "managed" // the default: the table magrathea with all rules, and the forwarding
	ModeProtect = "protect" // only the rules that protect (no NAT); the host admin keeps the forwarding
	ModeOff     = "off"     // no table: the host admin is responsible also for the protections (ADR-0002)
)

// ParseMode checks a firewall mode; empty is managed.
func ParseMode(s string) (string, error) {
	switch s {
	case "", ModeManaged:
		return ModeManaged, nil
	case ModeProtect, ModeOff:
		return s, nil
	}
	return "", fmt.Errorf("gateway: the firewall mode %q is not managed, protect or off", s)
}

// StatusFile is the status of the keeper, in the runtime directory of magrathea nebula; the agent reads it.
const StatusFile = "firewall.json"

// MarkerFile keeps the markers of the forwarding that Magrathea turned on (Keeper.MarkerPath, S-256).
const MarkerFile = "forwarding-markers"

// The warnings of the status: codes only. The status goes to the network (the posture of the device), and the
// ruleset of a host can be sensitive (question 440): no names of tables, chains, rules or addresses. The log of
// magrathea nebula has the details.
const (
	// WarnOtherDropForward: another table drops on the hook forward (a base chain with the policy drop, or a rule that
	// drops all); it can stop the traffic of the routes or of the exit node.
	WarnOtherDropForward = "other-drop-forward"
	// WarnOtherForwarding: the drop of the other forwarded traffic (S-243) counted new packets in the last 10 minutes.
	WarnOtherForwarding = "other-forwarding-dropped"
	// WarnForwardingOff: the routes or the exit node need the forwarding, and it is off (the modes protect and off).
	WarnForwardingOff = "forwarding-off"
)

// Known returns the mode and the warnings without unknown values (a device can report anything, ADR-0014); ok is
// false for an unknown mode.
func Known(mode string, warnings []string) (string, []string, bool) {
	if mode == "" {
		return "", nil, false
	}
	mode, err := ParseMode(mode)
	if err != nil {
		return "", nil, false
	}
	var out []string
	for _, w := range warnings {
		if (w == WarnOtherDropForward || w == WarnOtherForwarding || w == WarnForwardingOff) && !slices.Contains(out, w) {
			out = append(out, w)
		}
	}
	return mode, out, true
}

// otherForwardingWindow: how long the warning of the drop of S-243 stays after the last new packet.
const otherForwardingWindow = 10 * time.Minute

// Status is the content of StatusFile.
type Status struct {
	Mode     string    `json:"mode"`
	Warnings []string  `json:"warnings,omitempty"`
	FallBack string    `json:"fall_back,omitempty"` // the exit node without a tunnel: the traffic goes directly (plan 72)
	Time     time.Time `json:"time"`
}

// StatusMaxAge: an older status is not current (magrathea nebula writes it each 10 s; it stopped, and its runtime
// directory stays).
const StatusMaxAge = 2 * time.Minute

// ReadStatus reads the status file of magrathea nebula; current reports whether it is younger than StatusMaxAge at
// now (S-274: the agent, `magrathea gateway check` and `magrathea status` use the same rule).
func ReadStatus(path string, now time.Time) (s *Status, current bool, err error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, false, err
	}
	s = &Status{}
	if err := json.Unmarshal(b, s); err != nil {
		return nil, false, fmt.Errorf("gateway: %s: %w", path, err)
	}
	return s, now.Sub(s.Time) <= StatusMaxAge, nil
}

// ruleset is the part of the answer of nft -j list ruleset that the keeper reads.
type ruleset struct {
	chains []nftChain
	rules  []nftRule
}

type nftChain struct {
	Family string `json:"family"`
	Table  string `json:"table"`
	Name   string `json:"name"`
	Hook   string `json:"hook"`
	Policy string `json:"policy"`
}

type nftRule struct {
	Family  string            `json:"family"`
	Table   string            `json:"table"`
	Chain   string            `json:"chain"`
	Comment string            `json:"comment"`
	Expr    []json.RawMessage `json:"expr"`
}

func parseRuleset(s string) (*ruleset, error) {
	var doc struct {
		Nftables []struct {
			Chain *nftChain `json:"chain"`
			Rule  *nftRule  `json:"rule"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal([]byte(s), &doc); err != nil {
		return nil, fmt.Errorf("gateway: the ruleset of nft: %w", err)
	}
	rs := &ruleset{}
	for _, o := range doc.Nftables {
		if o.Chain != nil {
			rs.chains = append(rs.chains, *o.Chain)
		}
		if o.Rule != nil {
			rs.rules = append(rs.rules, *o.Rule)
		}
	}
	return rs, nil
}

func ours(family, table string) bool { return family == "inet" && table == Table }

// exprKind returns the key of one expression of a rule (match, counter, drop, …).
func exprKind(e json.RawMessage) string {
	var m map[string]json.RawMessage
	if json.Unmarshal(e, &m) != nil || len(m) != 1 {
		return ""
	}
	for k := range m {
		return k
	}
	return ""
}

// dropsAll reports whether a rule drops each packet: only counters, logs and the drop, no match.
func dropsAll(r nftRule) bool {
	drop := false
	for _, e := range r.Expr {
		switch exprKind(e) {
		case "counter", "log", "limit":
		case "drop":
			drop = true
		default:
			return false
		}
	}
	return drop
}

// otherDrops returns the base chains of other tables on the hook that drop: the policy drop, or a rule that drops
// all. The texts name the table and the chain: only for the log of the host. The keeper does not follow jumps.
func (rs *ruleset) otherDrops(hook string) []string {
	var out []string
	for _, c := range rs.chains {
		if c.Hook != hook || ours(c.Family, c.Table) {
			continue
		}
		where := fmt.Sprintf("table %s %s, chain %s", c.Family, c.Table, c.Name)
		if c.Policy == "drop" {
			out = append(out, where+" (policy drop)")
			continue
		}
		for _, r := range rs.rules {
			if r.Family == c.Family && r.Table == c.Table && r.Chain == c.Name && dropsAll(r) {
				out = append(out, where+" (a rule that drops all)")
				break
			}
		}
	}
	return out
}

// otherForwardingPackets returns the packets of the drop of S-243 (the rules with the comment "other forwarding").
func (rs *ruleset) otherForwardingPackets() int64 {
	var n int64
	for _, r := range rs.rules {
		if !ours(r.Family, r.Table) || r.Comment != otherForwardingComment {
			continue
		}
		for _, e := range r.Expr {
			var c struct {
				Counter *struct {
					Packets int64 `json:"packets"`
				} `json:"counter"`
			}
			if json.Unmarshal(e, &c) == nil && c.Counter != nil {
				n += c.Counter.Packets
			}
		}
	}
	return n
}

// otherForwardingComment is the comment of the drop of S-243 in the chain forward.
const otherForwardingComment = "other forwarding"

func (k *Keeper) mode() string {
	if k.Mode == "" {
		return ModeManaged
	}
	return k.Mode
}

func (k *Keeper) clock() time.Time {
	if k.now != nil {
		return k.now()
	}
	return time.Now()
}

// status writes StatusFile: the mode and the warnings of this step. The details of a drop of another table go to
// the log, once for each change.
func (k *Keeper) status(ctx context.Context, f *File) error {
	if k.StatusPath == "" {
		return nil
	}
	now := k.clock()
	s := Status{Mode: k.mode(), Time: now.UTC()}
	if k.FallBack() && f.FullTunnel != nil {
		s.FallBack = f.FullTunnel.Exit
	}
	if len(f.Routes) > 0 || f.Exit {
		out, err := k.Sys.Nft(ctx, "", "-j", "list", "ruleset")
		var rs *ruleset
		if err == nil {
			rs, err = parseRuleset(out)
		}
		if err != nil {
			if msg := err.Error(); msg != k.lastDiagErr { // S-259: once for each new error, not at each step
				k.Log.Warn("gateway: the ruleset of the host not read; no diagnosis", "error", err)
				k.lastDiagErr = msg
			}
		} else {
			k.lastDiagErr = ""
			drops := rs.otherDrops("forward")
			if len(drops) > 0 {
				s.Warnings = append(s.Warnings, WarnOtherDropForward)
			}
			if d := strings.Join(drops, "; "); d != k.lastDrops {
				if d != "" {
					k.Log.Warn("gateway: another firewall of the host drops on the hook forward; it can stop the traffic "+
						"of the routes or of the exit node", "chains", d)
				}
				k.lastDrops = d
			}
			if p := rs.otherForwardingPackets(); p > k.otherPackets {
				k.otherAt = now
				k.Log.Warn("gateway: forwarded traffic of other interfaces dropped (S-243; magrathea nebula "+
					"-forward-other permits it)", "packets", p)
			}
			k.otherPackets = rs.otherForwardingPackets()
		}
		if !k.otherAt.IsZero() && now.Sub(k.otherAt) < otherForwardingWindow {
			s.Warnings = append(s.Warnings, WarnOtherForwarding)
		}
		if k.mode() != ModeManaged {
			_, v4, v6 := f.Script(nil)
			for _, w := range []struct {
				on   bool
				path string
			}{{v4, Forward4}, {v6, Forward6}} {
				if v, err := k.Sys.ReadSysctl(w.path); w.on && err == nil && v == "0" && !slices.Contains(s.Warnings, WarnForwardingOff) {
					s.Warnings = append(s.Warnings, WarnForwardingOff)
				}
			}
		}
	}
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	return writeAtomic(k.StatusPath, b, 0o640)
}

// statusWithoutDevice writes the status of a host where the keeper changes nothing (Keeper.Forwarding): the mode
// off (question 442), and the warning of the forwarding when the routes or the exit node need it and it is off.
func (k *Keeper) statusWithoutDevice(f *File) error {
	if k.Forwarding == nil || k.StatusPath == "" {
		return nil
	}
	s := Status{Mode: ModeOff, Time: k.clock().UTC()}
	if len(f.Routes) > 0 || f.Exit {
		_, need4, need6 := f.Script(nil)
		v4, v6, err := k.Forwarding()
		if err != nil {
			k.Log.Warn("gateway: the forwarding of the host not read", "error", err)
		} else if need4 && !v4 || need6 && !v6 {
			s.Warnings = append(s.Warnings, WarnForwardingOff)
		}
	}
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	return writeAtomic(k.StatusPath, b, 0o640)
}

// writeAtomic writes a file of the runtime directory through a new file and a rename: a reader sees the old or the
// new content, never a part.
func writeAtomic(path string, b []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+"-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// Rules returns the nftables script of Magrathea for the file in the mode managed or protect (magrathea gateway
// rules): the rules for the ruleset of a host admin, in the table HostTable. For an exit node it reads the routes of
// this host (ip route).
func Rules(ctx context.Context, f *File, mode string) (string, error) {
	mode, err := ParseMode(mode)
	if err != nil {
		return "", err
	}
	if mode == ModeOff {
		mode = ModeManaged // off: all rules, also the protections, for the host admin
	}
	if f.Exit {
		nets, err := localNetworks(ctx, Host{}, f.Dev)
		if err != nil {
			return "", fmt.Errorf("gateway: the routes of the host: %w", err)
		}
		f.localNets = nets
	}
	f.mode, f.table = mode, HostTable
	s, _, _ := f.Script(nil)
	return s, nil
}

// Check returns the base chains of other tables on the hook forward that drop, with their names (magrathea gateway
// check, as root on the host; the details that the status does not have, question 440).
func Check(ctx context.Context) ([]string, error) {
	out, err := Host{}.Nft(ctx, "", "-j", "list", "ruleset")
	if err != nil {
		return nil, err
	}
	rs, err := parseRuleset(out)
	if err != nil {
		return nil, err
	}
	return rs.otherDrops("forward"), nil
}

// KillSwitchText is the kill switch of a device in the status of the frontends (the CLI, the TUI); with the firewall
// mode off Magrathea does not enforce it (S-248, S-266). Empty: no kill switch.
func KillSwitchText(on bool, firewallMode string) string {
	switch {
	case !on:
		return ""
	case firewallMode == ModeOff:
		return "kill switch not enforced by Magrathea (firewall mode off: the host admin enforces it)"
	}
	return "kill switch on"
}

// FallBackText is the text of all frontends for an exit node in use without a tunnel and without a kill switch (plan 72).
const FallBackText = "not reachable: the traffic goes directly"

// HostRulesStayText is the notice of all frontends when "Forget network" could not remove the rules of the host
// (S-283): magrathea nebula did not run.
const HostRulesStayText = "The kill switch and the rules of the full tunnel stay (Nebula did not run): run " +
	"\"sudo magrathea gateway release\", or restart the computer."
