//go:build !magrathea_agent

package main

// The WireGuard bridges (release 0.50, plan 58, ADR-0090): magrathea wireguard for the own peers of a user, and
// magrathea admin wireguard for the ranges, the gate, the bridges, the offers and the approval of peers.

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/admin"
	"github.com/scm2342/magrathea/internal/generation"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/qrtext"
	"github.com/scm2342/magrathea/internal/textsafe"
	"golang.org/x/term"
)

const wireguardUsage = `usage: magrathea wireguard [-dir <dir>] [-socket <agent socket>] <command>

The WireGuard peers: a phone or a computer with a standard WireGuard app reaches the network through a bridge. A peer
has a lifetime: renew it before its end. It needs a login.
  list                          your peers and the bridges that you can use (an admin sees all peers)
  create -name <name> -bridge <bridge> [-public-key <key>] [-out <file>] [-user <login> | -profile <name>]
                                make a peer (high: a step-up). Without -public-key, this command makes the key pair
                                and the file has the private key; with -public-key (wg pubkey on the client), the
                                file has no private key. -user and -profile: an admin makes a peer for another owner
  config [-out <file>] <peer>   the configuration file again (without the private key: add it on the client)
  renew <peer> | renew -all     extend the peer to the maximum lifetime (high: a step-up); a renewal also starts a
                                new network access of the peer. -all: all your peers, with one step-up
  rekey [-public-key <key>] [-out <file>] <peer>
                                a new key of the peer (high: a step-up); the old key stops at once
  revoke [-local] <peer>        end the peer (its key is never used again; its addresses not for 30 days);
                                -local (an admin, a step-up): on the node that answers, also without quorum
The file is a wg-quick file: wg-quick up <file>, or import it into the WireGuard app. In a terminal, create and config
also show it as a QR code (the WireGuard app scans it). -out writes the file with the mode 0600.
`

// wireguardCommand is magrathea wireguard and its commands.
func wireguardCommand() *command {
	st := &clientCtx{}
	sub := func(name string) *command {
		return clientLeaf(name, "magrathea wireguard "+name, wireguardUsage, st, wireguardUser(name))
	}
	cmd := &command{name: "wireguard", usage: wireguardUsage, after: st.done,
		setup: func(fs *flag.FlagSet, x cmdIO) func() int {
			dir := fs.String("dir", clientDefaultDir(), dirHelp)
			socket := fs.String("socket", "", socketHelpClient)
			return func() int {
				c, err := openClientIn(x.ctx, *dir, *socket)
				if err != nil {
					fmt.Fprintf(x.stderr, "magrathea wireguard: %v\n", err)
					return exitCode(err)
				}
				st.c = c
				st.ctx, st.cancel = signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
				return next
			}
		},
		subs: []*command{sub("list"), sub("create"), sub("config"), sub("renew"), sub("rekey"), sub("revoke")}}
	addRenamed(cmd, "wireguard")
	return cmd
}

// wireguardUser is one command of magrathea wireguard.
func wireguardUser(verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		var name, bridge, user, profile, public, out *string
		local, all := new(bool), new(bool)
		switch verb {
		case "renew":
			all = fs.Bool("all", false, "renew all your peers in one change set (one step-up)")
		case "revoke":
			local = fs.Bool("local", false, "an admin: revoke on the node that answers, also without quorum (step-up)")
		case "create":
			name = fs.String("name", "", "the name of the peer: a DNS label, unique with the device names")
			bridge = fs.String("bridge", "", "the bridge of the peer")
			user = fs.String("user", "", "an admin: the `login` of the owner (default: you)")
			profile = fs.String("profile", "", "an admin: the profile that owns the peer (a service)")
			fallthrough
		case "rekey":
			public = fs.String("public-key", "", "the public `key` of the client (wg pubkey); without it, this "+
				"command makes the key pair")
			fallthrough
		case "config":
			out = fs.String("out", "", "write the configuration to this `file` (mode 0600)")
		}
		return func() error {
			ctx, c, stdout := st.ctx, st.c, x.stdout
			applied := appliedTo(stdout)
			args := fs.Args()
			if verb == "list" {
				if len(args) != 0 {
					return errUsage
				}
				v, err := c.WireGuard(ctx)
				if err != nil {
					return err
				}
				wireguardPeerList(stdout, v)
				return nil
			}
			if verb == "create" {
				if len(args) != 0 || *name == "" || *bridge == "" {
					return errUsage
				}
				op, private, err := c.AddWireGuardPeerOp(ctx, admin.WireGuardPeerSpec{Name: *name, Bridge: *bridge,
					User: *user, Profile: *profile, PublicKey: *public})
				if err != nil {
					return err
				}
				if err := applied(c.Submit(ctx, admin.Op(op))); err != nil {
					return err
				}
				return wireguardFile(ctx, c, x, op.GetId(), private, *out)
			}
			if *all { // plan 68 §4.7, question 604: "Renew all my peers"
				if len(args) != 0 {
					return errUsage
				}
				ops, err := wireguardRenewAll(ctx, c)
				if err != nil {
					return err
				}
				return applied(c.Submit(ctx, ops...))
			}
			if len(args) != 1 {
				return errUsage
			}
			v, err := c.WireGuard(ctx)
			if err != nil {
				return err
			}
			p := admin.WireGuardPeerByName(v, args[0])
			if p == nil {
				return fmt.Errorf("no WireGuard peer %s", args[0])
			}
			switch verb {
			case "config":
				return wireguardFile(ctx, c, x, p.GetId(), nil, *out)
			case "renew":
				return applied(c.Submit(ctx, admin.Op(&raftv1.RenewWireGuardPeer{Id: p.GetId()})))
			case "revoke":
				if *local { // S-412: the bridges of the hosts of this node leave the peer out at once
					if _, err := c.RevokeWireGuardPeerLocal(ctx, p.GetId()); err != nil {
						return err
					}
					fmt.Fprintln(stdout, "Revoked on this node: its bridges leave the peer out. When the cluster has "+
						"quorum again, run: magrathea wireguard revoke "+p.GetName())
					return nil
				}
				return applied(c.Submit(ctx, admin.Op(&raftv1.RevokeWireGuardPeer{Id: p.GetId()})))
			}
			op, private, err := admin.RekeyWireGuardPeerOp(p.GetId(), *public)
			if err != nil {
				return err
			}
			if err := applied(c.Submit(ctx, admin.Op(op))); err != nil {
				return err
			}
			return wireguardFile(ctx, c, x, p.GetId(), private, *out)
		}
	}
}

// wireguardRenewAll returns the renewals of all peers of the user of the session (one change set: one step-up).
func wireguardRenewAll(ctx context.Context, c *admin.Client) ([]*raftv1.Operation, error) {
	v, err := c.WireGuard(ctx)
	if err != nil {
		return nil, err
	}
	who, err := c.WhoAmI(ctx)
	if err != nil {
		return nil, err
	}
	return admin.RenewAllWireGuardPeers(v, who.GetLogin())
}

// wireguardFile shows the configuration of a peer after a change that applied: in -out (0600), else on the standard
// output; in a terminal also as a QR code. A peer that waits for an approver has no configuration yet.
func wireguardFile(ctx context.Context, c *admin.Client, x cmdIO, peerID string, private []byte, out string) error {
	if _, proposed := proposedOut.Load(x.stdout); proposed {
		if private != nil {
			fmt.Fprintln(x.stdout, "The change set waits: the private key of this command is lost. After the "+
				"approval, make a new key: magrathea wireguard rekey <peer>")
		}
		return nil
	}
	file, err := c.WireGuardPeerFile(ctx, peerID, private)
	if err != nil {
		if private != nil && connect.CodeOf(err) == connect.CodeFailedPrecondition {
			return fmt.Errorf("no configuration yet (%v); the private key of this command is lost: make a new key "+
				"later with magrathea wireguard rekey <peer>", err)
		}
		return err
	}
	return showWireGuardFile(x, file, out)
}

// showWireGuardFile shows the configuration file of a peer (it has the private key): in out (0600), else on the
// standard output, and with -json only in the JSON object (S-535); in a terminal also as a QR code.
func showWireGuardFile(x cmdIO, file, out string) error {
	tty := false
	if f, ok := x.stdout.(*os.File); ok {
		tty = term.IsTerminal(int(f.Fd()))
	}
	if tty {
		if lines, err := qrtext.Lines(file); err == nil {
			for _, l := range lines {
				fmt.Fprintln(secretWriter(x.stdout), l)
			}
		}
	}
	if out != "" {
		if err := generation.WriteFileAtomic(out, []byte(file), 0o600); err != nil {
			return err
		}
		fmt.Fprintf(x.stdout, "The configuration is in %s.\n", out)
		return nil
	}
	fmt.Fprint(secretWriter(x.stdout), file)
	return nil
}

// wireguardPeerList prints the peers and the offered bridges.
func wireguardPeerList(w io.Writer, v *apiv1.ListWireGuardResponse) {
	if len(v.GetPeers()) == 0 {
		fmt.Fprintln(w, "No WireGuard peers.")
	} else {
		t := newTable(w, "PEER", "BRIDGE", "ADDRESS", "OWNER", "STATE")
		for _, p := range v.GetPeers() {
			owner := p.GetOwnerLogin()
			if owner == "" {
				owner = "profile:" + p.GetOwnerProfile()
			}
			t.row(p.GetName(), p.GetBridge(), p.GetIp4(), owner, admin.WireGuardPeerState(p))
		}
		t.flush()
	}
	for _, o := range v.GetOffered() {
		line := "You can add peers on the bridge " + o.GetBridge()
		if o.GetApproval() == "admin" {
			line += " (a new peer waits for an approver)"
		}
		fmt.Fprintln(w, line+".")
	}
}

// wireguardAdmin is admin wireguard list|range|gate|bridge put|bridge remove|bridge rekey|offer|approve.
func wireguardAdmin(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		var name, device, endpoint, profile, group, bridges, groups, approval *string
		var dnsForward, clear *bool
		var perUser *int
		switch verb {
		case "gate":
			perUser = fs.Int("peers-per-user", 0, "the quota of a user on all bridges (0 to 100; default: the "+
				"current quota)")
		case "put":
			name = fs.String("name", "", "the name of the bridge: a DNS label (wireguard:<name> in the policy)")
			device = fs.String("device", "", "the host: a device (Linux) or a server node (its routing on); it does not change")
			endpoint = fs.String("endpoint", "", "host:port for the clients (a DNS name or an address; [IPv6]:port)")
			dnsForward = fs.Bool("dns-forward", false, "the DNS of the bridge forwards the names outside the zone "+
				"(default: it refuses them)")
		case "offer":
			profile = fs.String("profile", "", "the offer of the users of this profile")
			group = fs.String("group", "", "the offer of the users in this group")
			bridges = fs.String("bridges", "", "the offered bridges, separated by commas")
			groups = fs.String("groups", "none", "none: the peers are only wireguard:<bridge> in the policy; "+
				"inherit: also the groups of the owner (critical)")
			approval = fs.String("approval", "admin", "admin: a new peer waits for an approver; none: it is "+
				"active at once (critical)")
			clear = fs.Bool("clear", false, "remove the offer")
		}
		return func() error {
			ctx, c, stdout := st.ctx, st.c, x.stdout
			applied := appliedTo(stdout)
			args := fs.Args()
			v, err := c.WireGuard(ctx)
			if err != nil {
				return err
			}
			bridge := func(n string) (*apiv1.WireGuardBridgeInfo, error) {
				if b := admin.WireGuardBridgeByName(v, n); b != nil {
					return b, nil
				}
				return nil, fmt.Errorf("no WireGuard bridge %s", n)
			}
			switch verb {
			case "list":
				if len(args) != 0 {
					return errUsage
				}
				wireguardAdminList(stdout, v)
				return nil
			case "range":
				switch {
				case len(args) == 1 && args[0] == "none":
					return applied(c.Submit(ctx, admin.Op(&raftv1.SetWireGuardRanges{})))
				case len(args) == 2:
					return applied(c.Submit(ctx, admin.Op(&raftv1.SetWireGuardRanges{Cidr4: args[0], Cidr6: args[1]})))
				}
				return errUsage
			case "gate":
				if len(args) != 1 {
					return errUsage
				}
				var set *int
				fs.Visit(func(f *flag.Flag) {
					if f.Name == "peers-per-user" {
						set = perUser
					}
				})
				op, err := wireguardGateOp(args[0], set, v)
				if err != nil {
					return err
				}
				return applied(c.Submit(ctx, admin.Op(op)))
			case "approve":
				if len(args) != 1 {
					return errUsage
				}
				p := admin.WireGuardPeerByName(v, args[0])
				if p == nil {
					return fmt.Errorf("no WireGuard peer %s", args[0])
				}
				return applied(c.Submit(ctx, admin.Op(&raftv1.ApproveWireGuardPeer{Id: p.GetId()})))
			case "remove", "rekey":
				if len(args) != 1 {
					return errUsage
				}
				b, err := bridge(args[0])
				if err != nil {
					return err
				}
				if verb == "remove" {
					return applied(c.Submit(ctx, admin.Op(&raftv1.DeleteWireGuardBridge{Id: b.GetId()})))
				}
				return applied(c.Submit(ctx, admin.Op(&raftv1.RekeyWireGuardBridge{Id: b.GetId()})))
			case "put":
				if len(args) != 0 || *name == "" || *device == "" || *endpoint == "" {
					return errUsage
				}
				dev, node, err := hostID(ctx, c, *device)
				if err != nil {
					return err
				}
				op := &raftv1.PutWireGuardBridge{Name: *name, DeviceId: dev, NodeId: node, Endpoint: *endpoint,
					DnsForward: *dnsForward}
				if b := admin.WireGuardBridgeByName(v, *name); b != nil {
					op.Id = b.GetId()
				} else if op.Id, err = c.NewID(ids.WireGuardBridge); err != nil {
					return err
				}
				return applied(c.Submit(ctx, admin.Op(op)))
			}
			// offer
			if len(args) != 0 || (*profile == "") == (*group == "") || (*bridges == "") != *clear {
				return errUsage
			}
			op := &raftv1.SetWireGuardOffer{Clear: *clear}
			if !*clear {
				op.Groups, op.Approval = *groups, *approval
				for _, n := range strings.Split(*bridges, ",") {
					b, err := bridge(n)
					if err != nil {
						return err
					}
					op.BridgeIds = append(op.BridgeIds, b.GetId())
				}
			}
			if *profile != "" {
				p, err := c.Profile(ctx, *profile)
				if err != nil {
					return err
				}
				if p == nil {
					return fmt.Errorf("no profile %s", *profile)
				}
				op.TargetKind, op.TargetId = "profile", p.GetId()
			} else {
				if op.TargetId, err = c.GroupID(ctx, *group); err != nil {
					return err
				}
				op.TargetKind = "group"
			}
			return applied(c.Submit(ctx, admin.Op(op)))
		}
	}
}

// wireguardAdminList prints the ranges, the gate, the bridges, the offers and the peers.
func wireguardAdminList(w io.Writer, v *apiv1.ListWireGuardResponse) {
	if v.GetRange4() == "" {
		fmt.Fprintln(w, "Ranges: none (magrathea admin wireguard range <IPv4 range> <IPv6 range>)")
	} else {
		fmt.Fprintf(w, "Ranges: %s, %s\n", v.GetRange4(), v.GetRange6())
	}
	if v.GetMaxLifetimeMs() == 0 {
		fmt.Fprintln(w, "Gate:   off (no peers)")
	} else {
		fmt.Fprintf(w, "Gate:   on, a peer lives at most %s after its last renewal; %d peers for each user\n",
			strconv.FormatInt(v.GetMaxLifetimeMs()/int64(24*time.Hour/time.Millisecond), 10)+"d", v.GetPeersPerUser())
	}
	for _, b := range v.GetBridges() {
		host := "device " + b.GetHostName()
		if b.GetServerNode() {
			host = "server node " + b.GetHostName()
		}
		state := textsafe.Clean(admin.WireGuardBridgeState(b)) // the reason comes from the host
		fmt.Fprintf(w, "bridge %-12s %s, %s, pools %s %s, %d active peers, %s\n", b.GetName(), host,
			textsafe.Clean(b.GetEndpoint()), b.GetPool4(), b.GetPool6(), b.GetPeers(), state)
		if k := b.GetPublicKey(); k != "" {
			fmt.Fprintf(w, "       key %s (the users compare it with the line PublicKey of a configuration)\n",
				textsafe.Clean(k))
		}
	}
	for _, o := range v.GetOffers() {
		fmt.Fprintf(w, "offer %s %s: bridges %s, groups %s, approval %s\n", o.GetTargetKind(), o.GetTargetName(),
			strings.Join(o.GetBridges(), ","), o.GetGroups(), o.GetApproval())
	}
	wireguardPeerList(w, v)
}

// wireguardGateOp is the operation of `admin wireguard gate <days>d|off`; perUser nil: the current quota (S-423).
func wireguardGateOp(arg string, perUser *int, v *apiv1.ListWireGuardResponse) (*raftv1.SetWireGuardGate, error) {
	q := int(v.GetPeersPerUser())
	if perUser != nil {
		q = *perUser
	}
	if q < 0 || q > 100 {
		return nil, errors.New("-peers-per-user: 0 to 100")
	}
	var ms int64
	if arg != "off" {
		d, err := parseDays(arg)
		if err != nil {
			return nil, err
		}
		ms = d.Milliseconds()
	}
	return &raftv1.SetWireGuardGate{MaxLifetimeMs: ms, PeersPerUser: int32(q)}, nil
}
