package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/admin"
	"github.com/scm2342/magrathea/internal/generation"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/joindesc"
	"golang.org/x/term"
)

const adminUsage = `usage: magrathea admin [-socket <agent socket>] [-yes] <command>

Commands (Phase 1; each change is a change set, signed with the key of this device and self-approved):
  token create (-profile <name> | -user <login>) [-mode auto|holding|approval] [-uses N] [-valid 24h] [-out <file>]
  profile put -name <name> [-outage-budget 24h] [-bootstrap-lifetime 2160h] [-mode auto] [-groups a,b] [-strict-outbound]
              [-key-rotation 8760h]
  group create <name>
  user create -login <login> [-name <display name>] [-roles owner,admin,approver,viewer]
  user list
  user roles <login> [<role> …]       set the roles (no role: only the own devices)
  user disable|enable <login>
  device list                         pending and quarantined devices first
  device approve <name>
  device groups <name> [<group> …]
  device suspend|activate|revoke <name>
  policy set <file>
  policy show
  audit list [-since 24h]  the replicated audit events (the newest some seconds later)

Change sets (magrathea change …):
  list [-n 20]          the newest revisions (hash chain checked)
  list -proposed        the change sets that wait for an approval
  show <revision>       the operations of a revision and its undo operations
  show <change set ID>  a proposed change set: operations, review, approvals
  approve|reject <ID>   approve (review, step-up) or reject a proposed change set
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
	case "user create":
		fs := flag.NewFlagSet("user create", flag.ContinueOnError)
		fs.SetOutput(stderr)
		login := fs.String("login", "", "login of the new user (DNS label)")
		name := fs.String("name", "", "display name")
		roles := fs.String("roles", "", "roles, separated by commas (owner, admin, approver, viewer)")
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
		var resp *connect.Response[apiv1.ListUsersResponse]
		if err := c.Admin(ctx, func(s apiv1connect.AdminServiceClient) error {
			var err error
			resp, err = s.ListUsers(ctx, connect.NewRequest(&apiv1.ListUsersRequest{}))
			return err
		}); err != nil {
			return err
		}
		for _, u := range resp.Msg.GetUsers() {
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
		var resp *connect.Response[apiv1.ListDevicesResponse]
		if err := c.Admin(ctx, func(s apiv1connect.AdminServiceClient) error {
			var err error
			resp, err = s.ListDevices(ctx, connect.NewRequest(&apiv1.ListDevicesRequest{}))
			return err
		}); err != nil {
			return err
		}
		for _, d := range resp.Msg.GetDevices() {
			fmt.Fprintf(stdout, "%-20s %-12s %-15s %-8s %-20s %s\n", d.GetName(),
				strings.ToLower(strings.TrimPrefix(d.GetState().String(), "DEVICE_STATE_")), d.GetIp4(),
				d.GetVerificationCode(), d.GetOwner(), strings.Join(d.GetGroups(), ","))
		}
		return nil
	case "device approve", "device suspend", "device activate", "device revoke", "device groups":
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
	case "policy set":
		if len(args) != 1 {
			return errUsage
		}
		text, err := os.ReadFile(args[0])
		if err != nil {
			return err
		}
		return applied(c.Submit(ctx, admin.Op(&raftv1.SetPolicy{Text: string(text)})))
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
			fmt.Fprintf(stdout, "%s %-22s %-30s %-30s %s\n", time.UnixMilli(e.GetTimeMs()).UTC().Format(time.RFC3339),
				e.GetAction(), e.GetActor(), e.GetTarget(), e.GetDetailsJson())
		}
		return nil
	case "policy show":
		return c.Admin(ctx, func(s apiv1connect.AdminServiceClient) error {
			resp, err := s.GetPolicy(ctx, connect.NewRequest(&apiv1.GetPolicyRequest{}))
			if err == nil {
				fmt.Fprintf(stdout, "# revision %d\n%s", resp.Msg.GetRevision(), resp.Msg.GetText())
			}
			return err
		})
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
		ExpiresMs: time.Now().Add(*valid).UnixMilli()}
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
		risk := strings.ToLower(strings.TrimPrefix(e.GetRiskClass().String(), "RISK_CLASS_"))
		fmt.Fprintf(stdout, "Review: risk %s\n", risk)
		for _, l := range e.GetReachabilityDiff() {
			fmt.Fprintf(stdout, "  %s\n", l)
		}
		if h := e.GetChangedHosts(); len(h) > 0 {
			fmt.Fprintf(stdout, "  New configuration: %s\n", strings.Join(h, ", "))
		}
		if c := e.GetNewCertificates(); len(c) > 0 {
			fmt.Fprintf(stdout, "  New certificate: %s\n", strings.Join(c, ", "))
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
