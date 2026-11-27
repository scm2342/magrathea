package main

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/admin"
	"github.com/scm2342/magrathea/internal/generation"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/joindesc"
	"github.com/scm2342/magrathea/internal/settings"
	"github.com/scm2342/magrathea/internal/textsafe"
	"golang.org/x/term"
)

const adminUsage = `usage: magrathea admin [-socket <agent socket>] [-yes] <command>

Commands (Phase 1; each change is a change set, signed with the key of this device and self-approved):
  token create (-profile <name> | -user <login>) [-mode auto|holding|approval] [-uses N] [-valid 24h] [-out <file>]
  node list                           the server nodes, their role, Raft membership and groups
  node groups <node> [<group> …]      the groups of a server node (the complete list; plan 26)
  node strict-outbound <node> on|off  outbound rules of the node only to the hosts that accept it (plan 26)
  node routing on|off                 server nodes can be gateways and exit nodes (plan 27; on: critical)
  auth show                           the authentication methods and the step-up for critical changes
  auth methods <method> …             the methods: password totp [recovery] [webauthn] (critical; a method that is
                                      turned off loses the credentials of all users)
  auth step-up-critical any|webauthn|webauthn-high
                                      webauthn: a passkey in the approval of each critical change (webauthn-high:
                                      also high; the web GUI makes it) (critical)
  auth step-up-each-change on|off     on: each change set needs a step-up for it (the password and TOTP code, or a
                                      passkey); for hosts with untrusted programs (critical)
  node add [-voter | -nonvoter] [-root-key <file>] [-root-passphrase-file <file>] <request file>
                                      add a server node (critical; the request comes from magrathea server prepare-join)
  node promote|demote|remove [-root-key <file>] [-root-passphrase-file <file>] <name>
                                      make a node a voter or a non-voter, or remove it (critical)
  node credentials <name> on|off      a credential node checks logins (critical; off: a new credential key)
  node settings [-management manual|automatic] [-target 3|5] [-max-staleness budget|off|<duration>] [-otlp <url>|off]
                                      the voter management, max_replica_staleness, the OTLP export (high)
  node recommendation [-root-key <file>] [-root-passphrase-file <file>] apply
                                      promote the non-voter of the recommendation (critical)
  token show <token ID>               the join text of a token that an MCP session of this user proposed
  profile put -name <name> [-outage-budget 24h] [-bootstrap-lifetime 2160h] [-mode auto] [-groups a,b] [-strict-outbound]
              [-key-rotation 8760h]
  group create <name>
  group list                          the groups with their users and devices
  group members <group> [<login> …]   the users of the group (the complete list); their devices get the group
  user create -login <login> [-name <display name>] [-roles owner,admin,approver,viewer,monitor]
  user list
  user roles <login> [<role> …]       set the roles (no role: only the own devices)
  user disable|enable <login>
  device list                         pending and quarantined devices first; the server nodes last
  device approve <name>
  device groups <name> [<group> …]
  device rename <name> <new name>
  device suspend|activate|revoke <name>
  device revoke -local <name>         revoke on the node that answers, also without quorum (step-up)
  policy set [-now] <file>            -now: without the canary phase (a change of more than 20 hosts)
  rollout status|continue             the staged rollout; continue a halted one
  policy show
  audit list [-since 24h]  the replicated audit events (the newest some seconds later)
  dns record list                     the admin records of the overlay zone
  dns record add -name <name> -type A|AAAA|CNAME -value <value> [-ttl 300]
                                      <name> is relative to the zone (gitlab → gitlab.<zone>)
  dns record remove <name> [-type T] [-value V]
  route list                          the routes to site networks and their gateways
  route put -name <name> -cidr <cidr>[,…] [-gateway <device or node>[:<weight>],…] [-routed] [-site-connections]
                                      add or change a route (high; critical with a server node, plan 27);
                                      without -routed: NAT on the gateways; a change without -gateway keeps them
  route remove <name>                 (high)
  exit list                           the exit nodes and the offers of the profiles and groups
  exit put -name <name> -device <device or node>
                                      add or change an exit node (high; critical on a server node, plan 27);
                                      exit:<name> in the policy gives access
  exit remove <name>                  (high)
  exit offer (-profile <name> | -group <name>) -mode off|optional|default-on|required [-exits a,b]
             [-kill-switch default|on|off] [-block-local-network] [-priority N]
                                      the exit nodes that the devices can select (high)
  exit offer -clear (-profile <name> | -group <name>)
  unmanaged gate <days>d|off          devices with a plain Nebula (plans/25): the maximum lifetime (critical)
  unmanaged add -name <device> (-user <login> | -profile <name>) (-pubkey <file> | -make-key)
              [-lifetime 30d] [-out <dir>]
                                      add the device and issue its certificate (high); -make-key needs -out
  unmanaged renew [-lifetime 30d] [-key <file>] [-out <dir>] <device>
                                      a new certificate for the same key (high)
  unmanaged issue [-key <file>] [-out <dir>] <device>
                                      the certificate after a four-eyes approval (in the hour after it)
  setting list [-device <name>]       the client settings of all layers; with -device: its effective settings
  setting set (-network | -profile <name> | -group <name> [-priority N] | -device <name>)
              [-rule simple|advanced|locked] <key> [<value>]
                                      a value and/or the override rule of a client setting in one layer
                                      (locked, dns.mode full, dns.servers: high; else medium)
  setting clear (-network | -profile <name> | -group <name> | -device <name>) <key>

Change sets (magrathea change …):
  list [-n 20]          the newest revisions (hash chain checked)
  list -proposed        the change sets that wait for an approval
  show <revision>       the operations of a revision and its undo operations
  show <change set ID>  a proposed change set: operations, review, approvals
  approve|reject <ID>   approve (review, step-up) or reject a proposed change set
  rebase <ID>           propose a change set in conflict again, at the current revision (then approve it)
  rollback <revision>   revert a revision with a new change set
`

func adminMain(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("magrathea admin", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", clientDefaultDir(), "state directory of the agent of this device")
	socket := fs.String("socket", "", "agent socket (default "+defaultSocket+"; the key in -dir if this user can read it)")
	yes := fs.Bool("yes", false, "apply change sets without a question (the review is still shown)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	rest := fs.Args()
	if len(rest) < 2 {
		fmt.Fprint(stderr, adminUsage)
		return 2
	}
	c, err := openClient(*dir, *socket)
	if err != nil {
		fmt.Fprintf(stderr, "magrathea admin: %v\n", err)
		return 1
	}
	c.Confirm = reviewer(stdout, *yes)
	c.ChangeStepUp = changeStepUp(stdout)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	err = adminCommand(ctx, c, rest[0], rest[1], rest[2:], stdout, stderr)
	if err == errUsage {
		fmt.Fprint(stderr, adminUsage)
		return 2
	}
	if err != nil {
		fmt.Fprintf(stderr, "magrathea admin: %v\n", err)
		return 1
	}
	return 0
}

var errUsage = fmt.Errorf("usage")

func adminCommand(ctx context.Context, c *admin.Client, noun, verb string, args []string, stdout, stderr io.Writer) error {
	applied := func(rev uint64, err error) error {
		var pe *admin.ProposedError
		if errors.As(err, &pe) {
			fmt.Fprintf(stdout, "Proposed: change set %s. It needs the approval of a second owner or admin:\n"+
				"  magrathea change show %s; magrathea change approve %s\n", pe.ID, pe.ID, pe.ID)
			return nil
		}
		var se *admin.SigningError
		if errors.As(err, &se) {
			fmt.Fprintf(stdout, "Approved: change set %s. Its cluster manifest waits for the signatures of the voter "+
				"nodes; they sign it automatically when they are reachable (magrathea change show %s).\n", se.ID, se.ID)
			return nil
		}
		if err == nil {
			fmt.Fprintf(stdout, "Applied: revision %d\n", rev)
		}
		return err
	}
	switch noun + " " + verb {
	case "token create":
		return tokenCreate(ctx, c, args, stdout, stderr)
	case "profile put":
		return profilePut(ctx, c, args, stdout, stderr)
	case "group create":
		if len(args) != 1 {
			return errUsage
		}
		id, err := c.NewID(ids.Group)
		if err != nil {
			return err
		}
		return applied(c.Submit(ctx, admin.Op(&raftv1.CreateGroup{Id: id, Name: args[0]})))
	case "group list":
		if len(args) != 0 {
			return errUsage
		}
		gs, err := c.Groups(ctx)
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "%-20s %-30s %-30s %s\n", "GROUP", "USERS", "DEVICES", "SERVER NODES")
		for _, g := range gs {
			fmt.Fprintf(stdout, "%-20s %-30s %-30s %s\n", g.GetName(), dashList(g.GetUsers()), dashList(g.GetDevices()),
				dashList(g.GetNodes()))
		}
		return nil
	case "group members":
		// The users of the group (the complete list; none: no users). Each device of a user gets the group.
		if len(args) < 1 {
			return errUsage
		}
		op, err := c.GroupUsersOp(ctx, args[0], args[1:])
		if err != nil {
			return err
		}
		return applied(c.Submit(ctx, admin.Op(op)))
	case "user create":
		fs := flag.NewFlagSet("user create", flag.ContinueOnError)
		fs.SetOutput(stderr)
		login := fs.String("login", "", "login of the new user (DNS label)")
		name := fs.String("name", "", "display name")
		roles := fs.String("roles", "", "roles, separated by commas (owner, admin, approver, viewer, monitor)")
		if err := fs.Parse(args); err != nil || *login == "" || fs.NArg() != 0 {
			return errUsage
		}
		id, err := c.NewID(ids.User)
		if err != nil {
			return err
		}
		rev, err := c.Submit(ctx, admin.Op(&raftv1.CreateUser{Id: id, Login: *login, DisplayName: *name, Roles: splitList(*roles)}))
		if err == nil {
			fmt.Fprintf(stdout, "Applied: revision %d. Invite the user with: magrathea admin token create -user %s\n", rev, *login)
		}
		return err
	case "user list":
		users, err := c.Users(ctx)
		if err != nil {
			return err
		}
		for _, u := range users {
			roles := strings.Join(u.GetRoles(), ",")
			if roles == "" {
				roles = "-"
			}
			fmt.Fprintf(stdout, "%-20s %-10s %-30s %s\n", u.GetLogin(), u.GetState(), roles, u.GetDisplayName())
		}
		return nil
	case "user roles", "user disable", "user enable":
		if len(args) < 1 || (verb != "roles" && len(args) != 1) {
			return errUsage
		}
		uid, err := c.UserID(ctx, args[0])
		if err != nil {
			return err
		}
		switch verb {
		case "roles":
			return applied(c.Submit(ctx, admin.Op(&raftv1.SetUserRoles{UserId: uid, Roles: args[1:]})))
		case "disable":
			return applied(c.Submit(ctx, admin.Op(&raftv1.SetUserState{UserId: uid, State: "disabled"})))
		}
		return applied(c.Submit(ctx, admin.Op(&raftv1.SetUserState{UserId: uid, State: "active"})))
	case "device list":
		devices, err := c.Hosts(ctx)
		if err != nil {
			return err
		}
		for _, d := range devices {
			custom := ""
			if d.GetServerNode() { // plan 26: a host of the kind node
				custom = "  (server node"
				if ms := d.GetOperationalNotAfterMs(); ms > 0 {
					custom += ", certificate until " + time.UnixMilli(ms).Local().Format(time.DateOnly)
				}
				custom += ")"
			}
			if d.GetCustomSettings() {
				custom = "  (custom settings)" // the posture report (plans/24)
			}
			if d.GetUnmanagedLifetimeMs() > 0 { // plans/25
				custom += "  (unmanaged"
				if ms := d.GetOperationalNotAfterMs(); ms > 0 {
					custom += ", valid until " + time.UnixMilli(ms).Local().Format(time.DateOnly)
				}
				custom += ")"
			}
			fmt.Fprintf(stdout, "%-20s %-12s %-15s %-8s %-20s %s%s\n", d.GetName(),
				strings.ToLower(strings.TrimPrefix(d.GetState().String(), "DEVICE_STATE_")), d.GetIp4(),
				d.GetVerificationCode(), d.GetOwner(), strings.Join(d.GetGroups(), ","), custom)
		}
		return nil
	case "device revoke":
		if len(args) == 2 && args[0] == "-local" { // without quorum (plans/07)
			committed, err := c.RevokeDeviceLocal(ctx, args[1])
			if err != nil {
				return err
			}
			if committed {
				fmt.Fprintln(stdout, "Revoked in the cluster.")
			} else {
				fmt.Fprintln(stdout, "Revoked on this node. The cluster gets the revocation when it has quorum again.")
			}
			return nil
		}
		fallthrough
	case "device approve", "device suspend", "device activate", "device groups":
		if len(args) < 1 || (verb != "groups" && len(args) != 1) {
			return errUsage
		}
		d, err := c.Device(ctx, args[0])
		if err != nil {
			return err
		}
		switch verb {
		case "approve":
			return applied(c.Submit(ctx, admin.Op(&raftv1.ApproveDevice{DeviceId: d.GetId()})))
		case "groups":
			var gids []string
			for _, g := range args[1:] {
				id, err := c.GroupID(ctx, g)
				if err != nil {
					return err
				}
				gids = append(gids, id)
			}
			return applied(c.Submit(ctx, admin.Op(&raftv1.SetDeviceGroups{DeviceId: d.GetId(), GroupIds: gids})))
		}
		state := map[string]string{"suspend": "suspended", "activate": "active", "revoke": "revoked"}[verb]
		return applied(c.Submit(ctx, admin.Op(&raftv1.SetDeviceState{DeviceId: d.GetId(), State: state})))
	case "device rename":
		if len(args) != 2 {
			return errUsage
		}
		d, err := c.Device(ctx, args[0])
		if err != nil {
			return err
		}
		return applied(c.Submit(ctx, admin.Op(&raftv1.RenameDevice{DeviceId: d.GetId(), Name: args[1]})))
	case "policy set":
		now := len(args) == 2 && args[0] == "-now" // without the canary phase of the staged rollout (plans/08 G7)
		if now {
			args = args[1:]
		}
		if len(args) != 1 {
			return errUsage
		}
		text, err := os.ReadFile(args[0])
		if err != nil {
			return err
		}
		ops := []*raftv1.Operation{admin.Op(&raftv1.SetPolicy{Text: string(text)})}
		if now {
			ops = append(ops, admin.Op(&raftv1.RolloutNow{}))
		}
		return applied(c.Submit(ctx, ops...))
	case "rollout status":
		r, err := c.Rollout(ctx)
		if err != nil {
			return err
		}
		if r.GetStartIndex() == 0 {
			fmt.Fprintln(stdout, "No staged rollout.")
			return nil
		}
		fmt.Fprintf(stdout, "Revision %d: %s, started %s ago; %d hosts wait. %s\n", r.GetRevision(), r.GetState(),
			time.Since(time.UnixMilli(r.GetStartedMs())).Round(time.Second), r.GetHeld(), r.GetReason())
		for _, cn := range r.GetCanaries() {
			fmt.Fprintf(stdout, "  canary %-20s %s\n", cn.GetName(), cn.GetState())
		}
		return nil
	case "rollout continue":
		return applied(c.ContinueRollout(ctx))
	case "audit list":
		fs := flag.NewFlagSet("audit list", flag.ContinueOnError)
		fs.SetOutput(stderr)
		since := fs.Duration("since", 24*time.Hour, "events of this time span")
		if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
			return errUsage
		}
		events, err := c.AuditEvents(ctx, c.Now().Add(-*since))
		if err != nil {
			return err
		}
		for _, e := range events {
			// Text of other parties: no control characters for the terminal (F32 of the security review).
			fmt.Fprintf(stdout, "%s %-22s %-30s %-30s %s\n", time.UnixMilli(e.GetTimeMs()).UTC().Format(time.RFC3339),
				textsafe.Clean(e.GetAction()), textsafe.Clean(e.GetActor()), textsafe.Clean(e.GetTarget()),
				textsafe.Clean(e.GetDetailsJson()))
		}
		return nil
	case "token show":
		// The join text of a token whose value is on this device (an MCP proposal, plans/22).
		if len(args) != 1 {
			return errUsage
		}
		text, err := c.JoinTextFor(ctx, args[0])
		if err != nil {
			return err
		}
		fmt.Fprintln(stdout, text)
		return nil
	case "auth show":
		who, err := c.WhoAmI(ctx)
		if err != nil {
			return err
		}
		each := "off"
		if who.GetStepUpEachChange() {
			each = "on"
		}
		fmt.Fprintf(stdout, "Methods: %s\nStep-up for critical changes: %s\nStep-up for each change set: %s\n",
			strings.Join(who.GetAuthMethods(), " "), who.GetStepUpCritical(), each)
		if who.GetRecommendPasskeyStepUp() {
			fmt.Fprintln(stdout, "Each owner and admin has a passkey: magrathea admin auth step-up-critical webauthn")
		}
		return nil
	case "auth methods":
		// plans/13: password and totp stay on (question 140); critical.
		if len(args) == 0 {
			return errUsage
		}
		return applied(c.Submit(ctx, admin.Op(&raftv1.SetAuthMethods{Methods: args})))
	case "auth step-up-critical":
		// question 133; critical.
		if len(args) != 1 || (args[0] != "any" && args[0] != "webauthn" && args[0] != "webauthn-high") {
			return errUsage
		}
		return applied(c.Submit(ctx, admin.Op(&raftv1.SetStepUpCritical{Policy: args[0]})))
	case "auth step-up-each-change":
		// question 141; critical.
		if len(args) != 1 || (args[0] != "on" && args[0] != "off") {
			return errUsage
		}
		return applied(c.Submit(ctx, admin.Op(&raftv1.SetStepUpEachChange{Enabled: args[0] == "on"})))
	case "node routing":
		// The gate: server nodes can be gateways and exit nodes (plan 27, ADR-0038); on is critical.
		if len(args) != 1 || (args[0] != "on" && args[0] != "off") {
			return errUsage
		}
		return applied(c.Submit(ctx, admin.Op(&raftv1.SetNodeRouting{Enabled: args[0] == "on"})))
	case "node strict-outbound":
		// Outbound rules only from the inbound rules of the peers (plan 26, question 119; as the profile flag, 02).
		if len(args) != 2 || (args[1] != "on" && args[1] != "off") {
			return errUsage
		}
		id, err := nodeID(ctx, c, args[0])
		if err != nil {
			return err
		}
		return applied(c.Submit(ctx, admin.Op(&raftv1.SetNodeStrictOutbound{NodeId: id, Strict: args[1] == "on"})))
	case "node groups":
		// The groups of a server node (plan 26, ADR-0037): the complete list. A grant on a node is high.
		if len(args) < 1 {
			return errUsage
		}
		id, err := nodeID(ctx, c, args[0])
		if err != nil {
			return err
		}
		op := &raftv1.SetNodeGroups{NodeId: id}
		for _, g := range args[1:] {
			id, err := c.GroupID(ctx, g)
			if err != nil {
				return err
			}
			op.GroupIds = append(op.GroupIds, id)
		}
		return applied(c.Submit(ctx, admin.Op(op)))
	case "node list":
		nodes, err := c.Nodes(ctx)
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "Network fingerprint %s\nManifest version %d, offline root: %v (answered by %s)\n",
			nodes.GetFingerprint(), nodes.GetManifestVersion(), nodes.GetOfflineRoot(), nodes.GetAnsweredBy())
		fmt.Fprintf(stdout, "Voter management %s, target %d\n", nodes.GetVoterManagement(), nodes.GetVoterTarget())
		fmt.Fprintf(stdout, "Gateways and exit nodes on server nodes: %s\n", map[bool]string{true: "on", false: "off"}[nodes.GetNodeRouting()])
		limit := "the outage budget of the profile"
		switch ms := nodes.GetMaxReplicaStalenessMs(); {
		case ms < 0:
			limit = "off"
		case ms > 0:
			limit = (time.Duration(ms) * time.Millisecond).String()
		}
		fmt.Fprintf(stdout, "Max replica staleness: %s (this node: %s)\n", limit,
			(time.Duration(nodes.GetStalenessMs()) * time.Millisecond).Round(time.Second))
		for _, w := range nodes.GetWarnings() {
			fmt.Fprintf(stdout, "Warning: %s\n", w)
		}
		for _, a := range nodes.GetIssueAnomalies() {
			fmt.Fprintf(stdout, "Certificate anomaly: %s\n", a)
		}
		if r := nodes.GetRecommendation(); r != nil {
			fmt.Fprintf(stdout, "Recommendation: promote %s (%s): magrathea admin node recommendation apply\n",
				r.GetPromote(), r.GetReason())
		}
		for _, n := range nodes.GetNodes() {
			leader := ""
			if n.GetLeader() {
				leader = "leader"
			}
			version := n.GetVersion()
			if version == "" {
				version = "-"
			}
			creds := ""
			if n.GetCredentials() {
				creds = "credentials"
			}
			strict := ""
			if n.GetStrictOutbound() {
				strict = "  strict outbound"
			}
			fmt.Fprintf(stdout, "%-12s %-9s raft %-9s %-15s %-10s %-11s %-7s %s  groups %s%s\n", n.GetName(), n.GetRole(),
				n.GetRaft(), n.GetIp4(), version, creds, leader, strings.Join(n.GetApiEndpoints(), " "), dashList(n.GetGroups()),
				strict)
		}
		return nil
	case "node add":
		fs := flag.NewFlagSet("node add", flag.ContinueOnError)
		fs.SetOutput(stderr)
		voter := fs.Bool("voter", false, "add the node as a voter")
		nonvoter := fs.Bool("nonvoter", false, "add the node as a non-voter (default: a voter until the voter target, then a non-voter)")
		rootFile := fs.String("root-key", "", "the offline root key (necessary when the network has one)")
		passFile := fs.String("root-passphrase-file", "", "file with the passphrase of the root key (default: ask)")
		if err := fs.Parse(args); err != nil || fs.NArg() != 1 {
			return errUsage
		}
		text, err := os.ReadFile(fs.Arg(0))
		if err != nil {
			return err
		}
		var root ed25519.PrivateKey
		if *rootFile != "" {
			if root, err = loadRootKey(*rootFile, *passFile, stderr); err != nil {
				return err
			}
		}
		role := "" // the voter target decides (question 96)
		switch {
		case *voter && *nonvoter:
			return errUsage
		case *voter:
			role = "voter"
		case *nonvoter:
			role = "nonvoter"
		}
		err = applied(c.AddNode(ctx, string(text), role, root))
		if err == nil {
			fmt.Fprintln(stdout, "On the new host, complete the join: magrathea-server-join complete -fingerprint "+
				"<network fingerprint> https://<this node>:<api port> (magrathea admin node list shows the fingerprint)")
		}
		return err
	case "node settings":
		fs := flag.NewFlagSet("node settings", flag.ContinueOnError)
		fs.SetOutput(stderr)
		management := fs.String("management", "", "manual or automatic")
		target := fs.Uint("target", 0, "the voter target: 3 or 5")
		staleness := fs.String("max-staleness", "", "max_replica_staleness: budget (the outage budget of the profile), off, or a duration (at least 1h)")
		otlp := fs.String("otlp", "", "the OTLP/HTTP endpoint of the server nodes (https://…; off: none) for their logs and traces")
		if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
			return errUsage
		}
		if *staleness != "" {
			if err := applied(c.SetReplicaStaleness(ctx, *staleness)); err != nil || (*management == "" && *target == 0 && *otlp == "") {
				return err
			}
		}
		if *otlp != "" {
			endpoint := *otlp
			if endpoint == "off" {
				endpoint = ""
			}
			if err := applied(c.SetTelemetryExport(ctx, endpoint)); err != nil || (*management == "" && *target == 0) {
				return err
			}
		}
		return applied(c.SetVoterSettings(ctx, *management, uint32(*target)))
	case "node recommendation":
		fs := flag.NewFlagSet("node recommendation", flag.ContinueOnError)
		fs.SetOutput(stderr)
		rootFile := fs.String("root-key", "", "the offline root key (necessary when the network has one)")
		passFile := fs.String("root-passphrase-file", "", "file with the passphrase of the root key (default: ask)")
		if err := fs.Parse(args); err != nil || fs.NArg() != 1 || fs.Arg(0) != "apply" {
			return errUsage
		}
		var root ed25519.PrivateKey
		if *rootFile != "" {
			var err error
			if root, err = loadRootKey(*rootFile, *passFile, stderr); err != nil {
				return err
			}
		}
		return applied(c.ApplyRecommendation(ctx, root))
	case "node credentials":
		if len(args) != 2 || (args[1] != "on" && args[1] != "off") {
			return errUsage
		}
		return applied(c.SetNodeCredentials(ctx, args[0], args[1] == "on"))
	case "node promote", "node demote", "node remove":
		fs := flag.NewFlagSet("node "+verb, flag.ContinueOnError)
		fs.SetOutput(stderr)
		rootFile := fs.String("root-key", "", "the offline root key (necessary when the network has one)")
		passFile := fs.String("root-passphrase-file", "", "file with the passphrase of the root key (default: ask)")
		if err := fs.Parse(args); err != nil || fs.NArg() != 1 {
			return errUsage
		}
		var root ed25519.PrivateKey
		if *rootFile != "" {
			var err error
			if root, err = loadRootKey(*rootFile, *passFile, stderr); err != nil {
				return err
			}
		}
		switch verb {
		case "promote":
			return applied(c.SetNodeRole(ctx, fs.Arg(0), "voter", root))
		case "demote":
			return applied(c.SetNodeRole(ctx, fs.Arg(0), "nonvoter", root))
		}
		err := applied(c.RemoveNode(ctx, fs.Arg(0), root))
		if err == nil {
			fmt.Fprintln(stdout, "Stop the removed node and remove its data directory. Devices with a certificate of its CA "+
				"renew at another node.")
		}
		return err
	case "dns record":
		return dnsRecord(ctx, c, args, stdout, stderr, applied)
	case "route list", "route put", "route remove":
		return route(ctx, c, verb, args, stdout, stderr, applied)
	case "exit list", "exit put", "exit remove", "exit offer":
		return exitAdmin(ctx, c, verb, args, stdout, stderr, applied)
	case "unmanaged gate", "unmanaged add", "unmanaged renew", "unmanaged issue":
		return unmanagedAdmin(ctx, c, verb, args, stdout, stderr, applied)
	case "setting list", "setting set", "setting clear":
		return settingAdmin(ctx, c, verb, args, stdout, stderr, applied)
	case "policy show":
		p, err := c.Policy(ctx)
		if err == nil {
			fmt.Fprintf(stdout, "# revision %d\n%s", p.GetRevision(), p.GetText())
		}
		return err
	}
	return errUsage
}

func tokenCreate(ctx context.Context, c *admin.Client, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("token create", flag.ContinueOnError)
	fs.SetOutput(stderr)
	profile := fs.String("profile", "", "profile of the new devices")
	user := fs.String("user", "", "login of the owner of the new device")
	mode := fs.String("mode", "auto", "approval mode: auto, holding or approval")
	uses := fs.Uint("uses", 1, "number of devices (0: no limit)")
	valid := fs.Duration("valid", 24*time.Hour, "validity of the token")
	out := fs.String("out", "", "write the join file (MGJ1 text) to this file")
	if err := fs.Parse(args); err != nil || (*profile == "") == (*user == "") {
		return errUsage
	}
	value, err := joindesc.NewToken(rand.Reader)
	if err != nil {
		return err
	}
	id, err := c.NewID(ids.Token)
	if err != nil {
		return err
	}
	h := sha256.Sum256([]byte(value))
	t := &raftv1.CreateToken{Id: id, Hash: h[:], ApprovalMode: *mode, MaxUses: uint32(*uses),
		ExpiresMs: time.Now().Add(*valid).UnixMilli(), ProofPubkey: joindesc.TokenProofKey(value).Public().Key}
	if *profile != "" {
		p, err := c.Profile(ctx, *profile)
		if err != nil {
			return err
		}
		if p == nil {
			return fmt.Errorf("no profile %q (make it with: magrathea admin profile put -name %s)", *profile, *profile)
		}
		t.Kind, t.ProfileId = "profile", p.GetId()
	} else {
		if t.UserId, err = c.UserID(ctx, *user); err != nil {
			return err
		}
		t.Kind = "user"
	}
	if _, err := c.Submit(ctx, admin.Op(t)); err != nil {
		return err
	}
	text, err := c.JoinDescriptor(ctx, value)
	if err != nil {
		return err
	}
	if *out != "" {
		if err := generation.WriteFileAtomic(*out, []byte(text+"\n"), 0o600); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "Join file: %s\n", *out)
	}
	fmt.Fprintln(stdout, text)
	return nil
}

func profilePut(ctx context.Context, c *admin.Client, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("profile put", flag.ContinueOnError)
	fs.SetOutput(stderr)
	name := fs.String("name", "", "name of the profile")
	budget := fs.Duration("outage-budget", 24*time.Hour, "outage budget B (plans/08): certificate lifetime 4/3 (B + 2 min)")
	boot := fs.Duration("bootstrap-lifetime", 90*24*time.Hour, "lifetime of the bootstrap certificate")
	mode := fs.String("mode", "auto", "approval mode of the profile")
	groups := fs.String("groups", "", "groups of the profile, separated by commas")
	strict := fs.Bool("strict-outbound", false, "outbound rules only from the inbound rules of the peers")
	rotation := fs.Duration("key-rotation", 0, "the devices rotate their keys after this time (0: 12 months)")
	if err := fs.Parse(args); err != nil || *name == "" {
		return errUsage
	}
	p := &raftv1.PutProfile{Name: *name, OutageBudgetMs: budget.Milliseconds(), BootstrapLifetimeMs: boot.Milliseconds(),
		ApprovalMode: *mode, StrictOutbound: *strict, KeyRotationMs: rotation.Milliseconds()}
	old, err := c.Profile(ctx, *name)
	if err != nil {
		return err
	}
	if old != nil {
		p.Id = old.GetId()
	} else if p.Id, err = c.NewID(ids.Profile); err != nil {
		return err
	}
	for _, g := range strings.Split(*groups, ",") {
		if g = strings.TrimSpace(g); g != "" {
			id, err := c.GroupID(ctx, g)
			if err != nil {
				return err
			}
			p.GroupIds = append(p.GroupIds, id)
		}
	}
	rev, err := c.Submit(ctx, admin.Op(p))
	if err == nil {
		fmt.Fprintf(stdout, "Applied: revision %d\n", rev)
	}
	return err
}

// splitList splits a list separated by commas; empty elements are removed.
func splitList(s string) []string {
	var out []string
	for _, e := range strings.Split(s, ",") {
		if e = strings.TrimSpace(e); e != "" {
			out = append(out, e)
		}
	}
	return out
}

// reviewer returns the Confirm hook of the admin client (plans/19): it shows the review of each change set (risk
// class, effects) and, in an interactive terminal (stdin and stdout), asks for a confirmation unless yes.
func reviewer(stdout io.Writer, yes bool) func(*apiv1.Effects) error {
	return func(e *apiv1.Effects) error {
		for _, l := range admin.ReviewLines(e) {
			fmt.Fprintln(stdout, l)
		}
		// Ask only in an interactive terminal: stdin and stdout. A script, or a test that reads the output, gets the
		// review without a question (a console of a VM is a terminal for stdin).
		f, ok := stdin.(*os.File)
		o, ok2 := stdout.(*os.File)
		if yes || !ok || !ok2 || !term.IsTerminal(int(f.Fd())) || !term.IsTerminal(int(o.Fd())) {
			return nil
		}
		fmt.Fprint(stdout, "Apply this change? [y/N] ")
		line, _ := bufio.NewReader(f).ReadString('\n')
		if strings.TrimSpace(strings.ToLower(line)) != "y" {
			return errors.New("not confirmed; nothing changed")
		}
		return nil
	}
}

// route runs `admin route list|put|remove` (plans/24).
func route(ctx context.Context, c *admin.Client, verb string, args []string, stdout, stderr io.Writer,
	applied func(uint64, error) error) error {
	routes, err := c.Routes(ctx)
	if err != nil {
		return err
	}
	byName := func(name string) *apiv1.Route {
		for _, r := range routes {
			if r.GetName() == name {
				return r
			}
		}
		return nil
	}
	switch verb {
	case "list":
		if len(args) != 0 {
			return errUsage
		}
		if len(routes) == 0 {
			fmt.Fprintln(stdout, "No routes.")
		}
		for _, r := range routes {
			mode := "nat"
			if r.GetRouted() {
				mode = "routed"
			}
			if r.GetSiteConnections() {
				mode += ", new connections from the site pass"
			}
			fmt.Fprintf(stdout, "%-20s %s (%s)\n", r.GetName(), strings.Join(r.GetCidrs(), ","), mode)
			if len(r.GetGateways()) == 0 {
				fmt.Fprintln(stdout, "  no gateway")
			}
			for _, g := range r.GetGateways() {
				owner := "service device"
				switch {
				case g.GetServerNode():
					owner = "server node (plan 27)"
				case g.GetOwner() != "":
					owner = "device of the user " + g.GetOwner()
				}
				fmt.Fprintf(stdout, "  gateway %-20s weight %-3d %-10s %s\n", g.GetDeviceName(), g.GetWeight(), g.GetState(), owner)
			}
		}
		return nil
	case "remove":
		if len(args) != 1 {
			return errUsage
		}
		r := byName(args[0])
		if r == nil {
			return fmt.Errorf("no route %s", args[0])
		}
		return applied(c.Submit(ctx, admin.Op(&raftv1.DeleteRoute{Id: r.GetId()})))
	}
	fs := flag.NewFlagSet("route put", flag.ContinueOnError)
	fs.SetOutput(stderr)
	name := fs.String("name", "", "name of the route (route:<name> in the policy)")
	cidrs := fs.String("cidr", "", "the site networks, separated by commas")
	gateways := fs.String("gateway", "", "the gateways (devices or server nodes), separated by commas; <name>:<weight> sets the weight (default 1)")
	routed := fs.Bool("routed", false, "real routing in the site network (the site needs routes to the overlay); default: NAT")
	site := fs.Bool("site-connections", false, "new connections from the site into the overlay pass the gateways: the "+
		"hosts of the site act with the groups of the gateway")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || *name == "" || *cidrs == "" {
		return errUsage
	}
	op := &raftv1.PutRoute{Name: *name, Cidrs: strings.Split(*cidrs, ","), Routed: *routed, SiteConnections: *site}
	gatewaySet := false
	fs.Visit(func(f *flag.Flag) { gatewaySet = gatewaySet || f.Name == "gateway" })
	if r := byName(*name); r != nil {
		op.Id = r.GetId()
		if !gatewaySet { // a change without -gateway keeps the gateways
			for _, g := range r.GetGateways() {
				op.Gateways = append(op.Gateways, &raftv1.RouteGateway{DeviceId: g.GetDeviceId(), NodeId: g.GetNodeId(),
					Weight: g.GetWeight()})
			}
		}
	} else if op.Id, err = c.NewID(ids.Route); err != nil {
		return err
	}
	if *gateways != "" {
		for _, g := range strings.Split(*gateways, ",") {
			dev, w, hasWeight := strings.Cut(g, ":")
			weight := 1
			if hasWeight {
				if weight, err = strconv.Atoi(w); err != nil {
					return fmt.Errorf("gateway %s: weight %q", dev, w)
				}
			}
			device, node, err := hostID(ctx, c, dev)
			if err != nil {
				return err
			}
			op.Gateways = append(op.Gateways, &raftv1.RouteGateway{DeviceId: device, NodeId: node, Weight: uint32(weight)})
		}
	}
	return applied(c.Submit(ctx, admin.Op(op)))
}

// exitAdmin runs `admin exit list|put|remove|offer` (plans/24).
func exitAdmin(ctx context.Context, c *admin.Client, verb string, args []string, stdout, stderr io.Writer,
	applied func(uint64, error) error) error {
	list, err := c.ExitNodes(ctx)
	if err != nil {
		return err
	}
	byName := func(name string) *apiv1.ExitNode {
		for _, e := range list.GetExitNodes() {
			if e.GetName() == name {
				return e
			}
		}
		return nil
	}
	switch verb {
	case "list":
		if len(args) != 0 {
			return errUsage
		}
		if len(list.GetExitNodes()) == 0 {
			fmt.Fprintln(stdout, "No exit nodes.")
		}
		for _, e := range list.GetExitNodes() {
			owner, kind := "service device", "device"
			switch {
			case e.GetServerNode():
				owner, kind = "server node (plan 27)", "node  "
			case e.GetOwner() != "":
				owner = "device of the user " + e.GetOwner()
			}
			fmt.Fprintf(stdout, "%-20s %s %-20s %-10s %s\n", e.GetName(), kind, e.GetDeviceName(), e.GetState(), owner)
		}
		for _, o := range list.GetOffers() {
			line := fmt.Sprintf("offer %s %s: %s", o.GetTargetKind(), o.GetTargetName(), o.GetMode())
			if len(o.GetExitNodes()) > 0 {
				line += ", exit nodes " + strings.Join(o.GetExitNodes(), ",")
			}
			line += ", kill switch " + o.GetKillSwitch()
			if o.GetBlockLocalNetwork() {
				line += ", local network blocked"
			}
			fmt.Fprintln(stdout, line)
		}
		return nil
	case "remove":
		if len(args) != 1 {
			return errUsage
		}
		e := byName(args[0])
		if e == nil {
			return fmt.Errorf("no exit node %s", args[0])
		}
		return applied(c.Submit(ctx, admin.Op(&raftv1.DeleteExitNode{Id: e.GetId()})))
	case "put":
		fs := flag.NewFlagSet("exit put", flag.ContinueOnError)
		fs.SetOutput(stderr)
		name := fs.String("name", "", "name of the exit node (exit:<name> in the policy)")
		device := fs.String("device", "", "the device or server node (plan 27) that sends the internet traffic")
		if err := fs.Parse(args); err != nil || fs.NArg() != 0 || *name == "" || *device == "" {
			return errUsage
		}
		dev, node, err := hostID(ctx, c, *device)
		if err != nil {
			return err
		}
		op := &raftv1.PutExitNode{Name: *name, DeviceId: dev, NodeId: node}
		if e := byName(*name); e != nil {
			op.Id = e.GetId()
		} else if op.Id, err = c.NewID(ids.ExitNode); err != nil {
			return err
		}
		return applied(c.Submit(ctx, admin.Op(op)))
	}
	fs := flag.NewFlagSet("exit offer", flag.ContinueOnError)
	fs.SetOutput(stderr)
	profile := fs.String("profile", "", "the offer of the devices of this profile")
	group := fs.String("group", "", "the offer of the devices with this group")
	mode := fs.String("mode", "", "off, optional, default-on or required")
	exits := fs.String("exits", "", "the offered exit nodes, separated by commas")
	kill := fs.String("kill-switch", "default", "default (on for required, off for default-on), on or off")
	block := fs.Bool("block-local-network", false, "the local network of the device goes through the exit node too")
	clear := fs.Bool("clear", false, "remove the offer")
	priority := fs.Int("priority", 0, "the order of the offers of a device: the highest wins (release 0.8)")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || (*profile == "") == (*group == "") || (*mode == "") != *clear {
		return errUsage
	}
	op := &raftv1.SetExitOffer{Mode: *mode, KillSwitch: *kill, BlockLocalNetwork: *block, Clear: *clear,
		Priority: int32(*priority)}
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
	if *exits != "" {
		for _, n := range strings.Split(*exits, ",") {
			e := byName(n)
			if e == nil {
				return fmt.Errorf("no exit node %s", n)
			}
			op.ExitNodeIds = append(op.ExitNodeIds, e.GetId())
		}
	}
	return applied(c.Submit(ctx, admin.Op(op)))
}

// settingAdmin runs `admin setting list|set|clear` (plans/24).
func settingAdmin(ctx context.Context, c *admin.Client, verb string, args []string, stdout, stderr io.Writer,
	applied func(uint64, error) error) error {
	fs := flag.NewFlagSet("setting "+verb, flag.ContinueOnError)
	fs.SetOutput(stderr)
	network := fs.Bool("network", false, "the network defaults")
	profile := fs.String("profile", "", "the layer of a profile")
	group := fs.String("group", "", "the layer of a group")
	device := fs.String("device", "", "the layer of a device (list: its effective settings)")
	priority := fs.Int("priority", 0, "the priority of a group setting: the highest wins")
	rule := fs.String("rule", "", "the override rule: simple, advanced or locked")
	if err := fs.Parse(args); err != nil {
		return errUsage
	}
	if verb == "list" {
		if fs.NArg() != 0 {
			return errUsage
		}
		l, err := c.Settings(ctx, *device)
		if err != nil {
			return err
		}
		if len(l.GetEntries()) == 0 {
			fmt.Fprintln(stdout, "No settings in the layers (the exit offers: magrathea admin exit list).")
		}
		for _, e := range l.GetEntries() {
			layer := e.GetLayer()
			if e.GetTargetName() != "" {
				layer += ":" + e.GetTargetName()
			}
			if e.GetPriority() != 0 {
				layer += fmt.Sprintf(" (priority %d)", e.GetPriority())
			}
			fmt.Fprintf(stdout, "%-30s %-20s %-30s %s\n", layer, e.GetKey(), dash(e.GetValue()), dash(e.GetRule()))
		}
		if *device != "" {
			fmt.Fprintf(stdout, "\nEffective settings of %s:\n", *device)
			for _, e := range l.GetEffective() {
				fmt.Fprintf(stdout, "  %-20s %-30s %-9s from %s\n", e.GetKey(), e.GetValue(), e.GetRule(), e.GetSource())
			}
			for _, x := range l.GetConflicts() {
				fmt.Fprintln(stdout, "  Conflict: "+x)
			}
		}
		return nil
	}
	op := &raftv1.SetSetting{Priority: int32(*priority), Rule: *rule}
	layers := 0
	for _, set := range []bool{*network, *profile != "", *group != "", *device != ""} {
		if set {
			layers++
		}
	}
	if layers != 1 || fs.NArg() < 1 || (verb == "clear" && (fs.NArg() != 1 || *rule != "")) || fs.NArg() > 2 {
		return errUsage
	}
	op.Key = fs.Arg(0)
	def := settings.Lookup(op.Key)
	if def == nil {
		var keys []string
		for _, d := range settings.Catalogue {
			keys = append(keys, d.Key)
		}
		return fmt.Errorf("unknown setting %s (the settings: %s)", op.Key, strings.Join(keys, ", "))
	}
	if verb == "set" {
		if fs.NArg() == 2 {
			op.Value = def.Parse(fs.Arg(1))
		}
		if op.Value == "" && op.Rule == "" {
			return errUsage
		}
	}
	switch {
	case *network:
		op.Layer = settings.LayerNetwork
	case *profile != "":
		p, err := c.Profile(ctx, *profile)
		if err != nil {
			return err
		}
		if p == nil {
			return fmt.Errorf("no profile %s", *profile)
		}
		op.Layer, op.TargetId = settings.LayerProfile, p.GetId()
	case *group != "":
		id, err := c.GroupID(ctx, *group)
		if err != nil {
			return err
		}
		op.Layer, op.TargetId = settings.LayerGroup, id
	default:
		d, err := c.Device(ctx, *device)
		if err != nil {
			return err
		}
		op.Layer, op.TargetId = settings.LayerDevice, d.GetId()
	}
	return applied(c.Submit(ctx, admin.Op(op)))
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// dnsRecord runs `admin dns record add|remove|list` (plans/21).
func dnsRecord(ctx context.Context, c *admin.Client, args []string, stdout, stderr io.Writer,
	applied func(uint64, error) error) error {
	if len(args) < 1 {
		return errUsage
	}
	fs := flag.NewFlagSet("dns record "+args[0], flag.ContinueOnError)
	fs.SetOutput(stderr)
	name := fs.String("name", "", "name relative to the zone")
	typ := fs.String("type", "", "A, AAAA or CNAME")
	value := fs.String("value", "", "address, or the target name of a CNAME")
	ttl := fs.Uint("ttl", 300, "TTL in seconds")
	switch args[0] {
	case "list":
		zone, records, err := c.DNSRecords(ctx)
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "Zone %s\n", zone)
		for _, r := range records {
			line := fmt.Sprintf("%-30s %-6s %-40s %d", r.GetName(), r.GetType(), r.GetValue(), r.GetTtlS())
			if r.GetHides() != "" {
				line += "  (hides the automatic name " + r.GetHides() + ")"
			}
			fmt.Fprintln(stdout, line)
		}
		return nil
	case "add":
		if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 0 || *name == "" || *typ == "" || *value == "" {
			return errUsage
		}
		id, err := c.NewID(ids.DNSRecord)
		if err != nil {
			return err
		}
		return applied(c.Submit(ctx, admin.Op(&raftv1.PutDNSRecord{Id: id, Name: *name, Type: strings.ToUpper(*typ),
			Value: *value, TtlS: uint32(*ttl)})))
	case "remove":
		if len(args) < 2 {
			return errUsage
		}
		if err := fs.Parse(args[2:]); err != nil || fs.NArg() != 0 {
			return errUsage
		}
		_, records, err := c.DNSRecords(ctx)
		if err != nil {
			return err
		}
		var ops []*raftv1.Operation
		for _, r := range records {
			if r.GetName() == args[1] && (*typ == "" || strings.EqualFold(r.GetType(), *typ)) && (*value == "" || r.GetValue() == *value) {
				ops = append(ops, admin.Op(&raftv1.DeleteDNSRecord{Id: r.GetId()}))
			}
		}
		if len(ops) == 0 {
			return fmt.Errorf("no DNS record %s", args[1])
		}
		return applied(c.Submit(ctx, ops...))
	}
	return errUsage
}

// dashList is the comma list, or "-" for none.
func dashList(l []string) string {
	if len(l) == 0 {
		return "-"
	}
	return strings.Join(l, ",")
}

// nodeID returns the ID of the active server node with the name.
func nodeID(ctx context.Context, c *admin.Client, name string) (string, error) {
	nodes, err := c.Nodes(ctx)
	if err != nil {
		return "", err
	}
	for _, n := range nodes.GetNodes() {
		if n.GetName() == name {
			return n.GetId(), nil
		}
	}
	return "", fmt.Errorf("no server node %q", name)
}

// hostID returns the ID of the device, or else of the active server node, with the name (one namespace, plan 26): a
// gateway or an exit node (plan 27).
func hostID(ctx context.Context, c *admin.Client, name string) (device, node string, err error) {
	d, derr := c.Device(ctx, name)
	if derr == nil {
		return d.GetId(), "", nil
	}
	if id, err := nodeID(ctx, c, name); err == nil {
		return "", id, nil
	}
	return "", "", derr
}
