//go:build !magrathea_agent && !(mips || mipsle || mips64 || mips64le || (netbsd && arm64))

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"filippo.io/age"
	"github.com/scm2342/magrathea/internal/generation"
	"github.com/scm2342/magrathea/internal/rootsign"
	"github.com/scm2342/magrathea/internal/server"
	"github.com/scm2342/magrathea/internal/servernode"
	"github.com/scm2342/magrathea/internal/sign"
	"github.com/scm2342/magrathea/internal/zone"
)

// serverCommand is `magrathea server` and its commands.
func serverCommand() *command {
	return &command{name: "server",
		usage: "usage: magrathea server init|prepare-join|join|revoke-local|recover|rejoin|run [flags]\n" +
			"       magrathea server [-dir <dir>] -make-wrapping-keys   (root; the unit magrathea-server-key)",
		setup: nodeOnly(serverNodeUnsupported, "server", serverKeysSetup),
		subs: []*command{
			leaf("init", nodeOnly(serverNodeUnsupported, "server init", serverInit)),
			leaf("prepare-join", nodeOnly(serverNodeUnsupported, "server prepare-join", serverPrepareJoin)),
			leaf("join", nodeOnly(serverNodeUnsupported, "server join", serverJoin)),
			leaf("revoke-local", nodeOnly(serverNodeUnsupported, "server revoke-local", serverRevokeLocal)),
			leaf("recover", nodeOnly(serverNodeUnsupported, "server recover", serverRecover)),
			leaf("rejoin", nodeOnly(serverNodeUnsupported, "server rejoin", serverRejoin)),
			{name: "run", setup: nodeOnly(serverNodeUnsupported, "server run", serverRun), values: logValues},
		}}
}

// serverKeysSetup is the function of `magrathea server` itself: -make-wrapping-keys (ADR-0100); else the subcommand.
func serverKeysSetup(fs *flag.FlagSet, x cmdIO) func() int {
	dir := fs.String("dir", defaultServerDir, "data `dir`ectory of the node (with -make-wrapping-keys)")
	makeKeys := fs.Bool("make-wrapping-keys", false, "make the credentials of the wrapping keys of the server process "+
		"(dir/server-key.cred, dir/server-nebula-key.cred, with systemd-creds: the TPM when the host has one) and "+
		"dir/key-protection, when there are none, then end (as root)")
	return func() int {
		if !*makeKeys {
			dirSet := false
			fs.Visit(func(f *flag.Flag) { dirSet = dirSet || f.Name == "dir" })
			if dirSet {
				// SR-2026-12-26b C-01: else the subcommand ignores it and opens the default dir.
				fmt.Fprintln(x.stderr, "magrathea server: -dir here is only for -make-wrapping-keys; "+
					"give -dir after the command (magrathea server <command> -dir <dir>)")
				return usageCode
			}
			return next
		}
		if fs.NArg() != 0 {
			return usageCode
		}
		if err := makeServerKeys(*dir); err != nil {
			fmt.Fprintf(x.stderr, "magrathea server: %v\n", err)
			return exitCode(err)
		}
		return 0
	}
}

func serverInit(fs *flag.FlagSet, x cmdIO) func() int {
	stdin := x.stdin
	stdout := x.stdout
	stderr := x.stderr
	dir := fs.String("dir", defaultServerDir, "data `dir`ectory of the node")
	network := fs.String("network", "", "name of the network (DNS label)")
	owner := fs.String("owner", "", "login of the first owner (DNS label)")
	nodeName := fs.String("node-name", "", "name of this node (DNS label; default: the host name)")
	var endpoints listFlag
	fs.Var(&endpoints, "endpoint", "public host name or address of this node (more than once possible)")
	cidr4 := fs.String("cidr4", "", "IPv4 network of the overlay (default: a random /16 in 10.0.0.0/8)")
	cidr6 := fs.String("cidr6", "", "IPv6 network of the overlay (default: a random ULA /64)")
	zone := fs.String("zone", "", "DNS zone of the overlay (default: <network>.internal)")
	apiPort := fs.Int("api-port", server.DefaultAPIPort, "TCP port of the Magrathea API")
	nebulaPort := fs.Int("nebula-port", 4242, "UDP port of the Nebula lighthouse of this node")
	noRoot := fs.Bool("no-offline-root", false, "make no offline root key (trust on first use)")
	rootPub := fs.String("root-pub", "", "the public key of the offline root (MGK1:…, from magrathea root init on your machine); "+
		"the root signs the requests of the init there")
	requestDir := fs.String("root-request-dir", ".", "`dir`ectory for the requests of the offline root (-root-pub)")
	onNode := fs.Bool("root-on-node", false, "with -root-key: make the root key on this server node (only for a lab)")
	rootFile := fs.String("root-key", "", "`file` for the encrypted offline root key on this node (with -root-on-node)")
	passFile := fs.String("root-passphrase-file", "", "`file` with the passphrase of the root key (default: read stdin)")
	socket := fs.String("nebula-socket", defaultServerNebulaSocket, "control socket `file` of the node's Nebula")
	socketGroup := fs.String("nebula-socket-group", "", "group of the control socket")
	return func() int {
		fail := func(format string, a ...any) int {
			fmt.Fprintf(stderr, "magrathea server init: "+format+"\n", a...)
			return 1
		}
		if err := checkEndpointHosts(endpoints); err != nil {
			fmt.Fprintf(stderr, "magrathea server init: %v\n", err)
			return 2
		}
		if *network == "" || *owner == "" || len(endpoints) == 0 {
			return fail("-network, -owner and -endpoint are necessary")
		}
		if *nodeName == "" {
			h, _ := os.Hostname()
			*nodeName = strings.ToLower(strings.Split(h, ".")[0])
		}
		params := server.NetworkParams{Name: *network, NodeName: *nodeName, OwnerLogin: *owner, DNSZone: *zone}
		var apiEndpoints []string
		for _, e := range endpoints {
			params.Endpoints = append(params.Endpoints, net.JoinHostPort(e, strconv.Itoa(*nebulaPort)))
			apiEndpoints = append(apiEndpoints, "https://"+net.JoinHostPort(e, strconv.Itoa(*apiPort)))
		}
		var err error
		if *cidr4 != "" {
			if params.Cidr4, err = netip.ParsePrefix(*cidr4); err != nil {
				return fail("-cidr4: %v", err)
			}
		}
		if *cidr6 != "" {
			if params.Cidr6, err = netip.ParsePrefix(*cidr6); err != nil {
				return fail("-cidr6: %v", err)
			}
		}
		params.Avoid = hostNetworks()
		switch {
		case *noRoot:
			if *rootPub != "" || *rootFile != "" {
				return fail("-no-offline-root with a root")
			}
		case *rootPub != "":
			if *rootFile != "" {
				return fail("-root-pub or -root-key, not both")
			}
			pub, err := rootsign.ParsePublicKey(*rootPub)
			if err != nil {
				return fail("-root-pub: %v", err)
			}
			params.Root = &rootsign.Detached{Pub: pub, Dir: *requestDir, In: askingReader{stdin}, Out: stdout}
		case *rootFile != "":
			if !*onNode {
				return fail("-root-key makes the offline root on this server node: make it on your machine with " +
					"magrathea root init and give -root-pub (or add -root-on-node, only for a lab)")
			}
			fmt.Fprintln(stderr, "magrathea server init: WARNING: the offline root key is made on this server node "+
				"(-root-on-node): move it off the node now")
			priv, err := makeRootKey(*rootFile, *passFile, stdin, stderr)
			if err != nil {
				return fail("%v", err)
			}
			params.Root = sign.NewEd25519Signer(priv)
		default:
			return fail("-root-pub <public key of magrathea root init> is necessary (or -no-offline-root)")
		}
		res, err := servernode.Init(context.Background(), servernode.InitOptions{Dir: *dir, Network: params,
			NodeConfig: servernode.NodeConfig{Listen: fmt.Sprintf("[::]:%d", *apiPort), APIPort: uint16(*apiPort),
				APIEndpoints: apiEndpoints, NebulaSocket: *socket, NebulaGroup: *socketGroup},
			Logger: slog.New(slog.NewTextHandler(stderr, nil))})
		if err != nil {
			return fail("%v", err)
		}
		fmt.Fprintf(stdout, "Network %s made. Node %s. Network fingerprint: %x\n", *network, res.Network.NodeID, res.Network.Fingerprint)
		if *rootFile != "" {
			fmt.Fprintf(stdout, "Offline root key: %s (move it to an offline place)\n", *rootFile)
		}
		fmt.Fprintf(stdout, "Join the first device of %s (valid 24 hours, single use) with the file %s or:\n", *owner, res.JoinFile)
		fmt.Fprintln(secretWriter(stdout), res.JoinText)
		return 0
	}
}

// hostNetworks returns the networks of the interfaces of the host; the random cidr4 avoids them (plans/15).
func hostNetworks() []netip.Prefix {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	var out []netip.Prefix
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil {
			out = append(out, p.Masked())
		}
	}
	return out
}

// testCAOptions reads the times of the CA rotation (ADR-0047) for the VM tests from the environment:
// MAGRATHEA_TEST_CA_ROTATE_BEFORE and MAGRATHEA_TEST_CA_OVERLAP (Go durations). Not for production: a short overlap
// can make the devices refuse the certificates of the new CA.
func testCAOptions(o *servernode.RunOptions) error {
	for name, dst := range map[string]*time.Duration{"MAGRATHEA_TEST_CA_ROTATE_BEFORE": &o.CARotateBefore,
		"MAGRATHEA_TEST_CA_OVERLAP": &o.CAOverlap, "MAGRATHEA_TEST_GUARD_EVERY": &o.GuardEvery} {
		if v := os.Getenv(name); v != "" {
			d, err := time.ParseDuration(v)
			if err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
			*dst = d
		}
	}
	return nil
}

func serverRun(fs *flag.FlagSet, x cmdIO) func() int {
	stderr := x.stderr
	dir := fs.String("dir", defaultServerDir, "data `dir`ectory of the node")
	logFlags := addLogFlags(fs)
	metrics := fs.String("metrics-listen", "127.0.0.1:9464", "address of /metrics, /healthz and /readyz (empty: none)")
	signerSocket := fs.String("signer-socket", "", "the socket of magrathea signer, which has the keys; "+
		"empty: the key files of the node")
	auditSyslog := fs.String("audit-syslog", "", "send the audit events of this node to syslog (RFC 5424): "+
		"tls://host:port[?ca=<file>], or tcp://, udp:// to the loopback, or unix:///dev/log")
	tokenFile := fs.String("metrics-token-file", "", "`file` with a bearer token that /metrics needs")
	dns := fs.Bool("dns", true, "the overlay DNS on this host: the stub resolver and dns.json for systemd-resolved")
	dnsPort := fs.Int("dns-port", zone.StubPort, "port of the stub resolver on the overlay addresses (the BSDs: the "+
		"port that unbound forwards the zone to)")
	oidcPublic := fs.Bool("oidc-public-only", false, "connect to an IdP only at a public address: not to the loopback, "+
		"private, link-local or shared addresses, and not through a proxy")
	spool := fs.String("backup-spool", "", "the spool `dir`ectory of the automatic backups (a spool target; empty: none)")
	wrapFile := fs.String("wrapping-key", "", "`file` with the wrapping key of the credential key and the share key (32 "+
		"bytes); default: $CREDENTIALS_DIRECTORY/server-key (systemd)")
	nebulaWrapFile := fs.String("nebula-wrapping-key", "", "`file` with the wrapping key of the Nebula key and the keys "+
		"of the bridges (32 bytes); default: $CREDENTIALS_DIRECTORY/nebula-key (systemd)")
	allowPlain := fs.Bool("allow-plain-keys", false, "start without wrapping keys: the key files stay plain (a lab, "+
		"an emergency); the node reports the protection none. Encrypted key files always need their wrapping keys")
	return func() int {
		log, err := logFlags.logger(stderr)
		if err != nil {
			fmt.Fprintf(stderr, "magrathea server run: %v\n", err)
			return 2
		}
		wrap, err := serverWrapKeys(*dir, *wrapFile, *nebulaWrapFile, *allowPlain)
		if err != nil {
			log.Error("server not started", "error", err)
			return 1
		}
		if wrap == nil {
			log.Warn("-allow-plain-keys: the key files of the server process stay plain files; root and a copy of the " +
				"disk have the credential key and the Nebula key of the node")
		}
		token, err := readToken(*tokenFile)
		if err != nil {
			log.Error("metrics token", "error", err)
			return 1
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		server.Version = Version
		o := servernode.RunOptions{Logger: log, MetricsListen: *metrics, AuditSyslog: *auditSyslog, SignerSocket: *signerSocket,
			MetricsToken: token, NoDNS: !*dns, DNSPort: *dnsPort, OidcPublicOnly: *oidcPublic, BackupSpool: *spool,
			WrapKeys: wrap}
		if err := testCAOptions(&o); err != nil {
			log.Error("test options", "error", err)
			return 2
		}
		if err := servernode.RunWith(ctx, *dir, o); err != nil {
			log.Error("server stopped", "error", err)
			if errors.Is(err, servernode.ErrStaleVoter) {
				return servernode.ExitStaleVoter // ADR-0063: systemd does not start it again (RestartPreventExitStatus)
			}
			return 1
		}
		return 0
	}
}

// serverPrepareJoin makes the keys and the request of a new server node (plans/23).
func serverPrepareJoin(fs *flag.FlagSet, x cmdIO) func() int {
	stdout := x.stdout
	stderr := x.stderr
	dir := fs.String("dir", defaultServerDir, "data `dir`ectory of the node")
	name := fs.String("name", "", "name of this node (DNS label; default: the host name)")
	var endpoints listFlag
	fs.Var(&endpoints, "endpoint", "public host name or address of this node (more than once possible)")
	apiPort := fs.Int("api-port", server.DefaultAPIPort, "TCP port of the Magrathea API")
	nebulaPort := fs.Int("nebula-port", 4242, "UDP port of the Nebula lighthouse of this node")
	out := fs.String("out", "", "write the request (MGN1 text) to this `file`")
	socket := fs.String("nebula-socket", defaultServerNebulaSocket, "control socket `file` of the node's Nebula")
	socketGroup := fs.String("nebula-socket-group", "", "group of the control socket")
	return func() int {
		if fs.NArg() != 0 {
			return 2
		}
		if err := checkEndpointHosts(endpoints); err != nil {
			fmt.Fprintf(stderr, "magrathea server prepare-join: %v\n", err)
			return 2
		}
		if len(endpoints) == 0 {
			fmt.Fprintln(stderr, "magrathea server prepare-join: -endpoint is necessary")
			return 2
		}
		if *name == "" {
			h, _ := os.Hostname()
			*name = strings.ToLower(strings.Split(h, ".")[0])
		}
		var nebEPs, apiEPs []string
		for _, e := range endpoints {
			nebEPs = append(nebEPs, net.JoinHostPort(e, strconv.Itoa(*nebulaPort)))
			apiEPs = append(apiEPs, "https://"+net.JoinHostPort(e, strconv.Itoa(*apiPort)))
		}
		text, err := servernode.PrepareJoin(servernode.PrepareOptions{Dir: *dir, Name: *name, NebulaEndpoints: nebEPs,
			NodeConfig: servernode.NodeConfig{Listen: fmt.Sprintf("[::]:%d", *apiPort), APIPort: uint16(*apiPort),
				APIEndpoints: apiEPs, NebulaSocket: *socket, NebulaGroup: *socketGroup}})
		if err != nil {
			fmt.Fprintf(stderr, "magrathea server prepare-join: %v\n", err)
			return exitCode(err)
		}
		if *out != "" {
			if err := generation.WriteFileAtomic(*out, []byte(text+"\n"), 0o644); err != nil {
				fmt.Fprintf(stderr, "magrathea server prepare-join: %v\n", err)
				return exitCode(err)
			}
		}
		fmt.Fprintf(stdout, "Node %s prepared. Give this request to an owner or admin (it has no secret):\n"+
			"  magrathea admin node add [-root-key <file>] <request file>\n%s\n", *name, text)
		return 0
	}
}

// serverJoin completes a prepared node after `admin node add` (plans/23).
func serverJoin(fs *flag.FlagSet, x cmdIO) func() int {
	stdout := x.stdout
	stderr := x.stderr
	dir := fs.String("dir", defaultServerDir, "data `dir`ectory of the node")
	fingerprint := fs.String("fingerprint", "", "the network fingerprint (64 hex characters; magrathea admin node list shows it)")
	return func() int {
		if fs.NArg() != 1 || *fingerprint == "" {
			fmt.Fprintln(stderr, "usage: magrathea server join -fingerprint <hex> https://<a node>:<api port>")
			return 2
		}
		ctx, cancel := deadline(time.Minute)
		defer cancel()
		cfg, err := servernode.Join(ctx, *dir, fs.Arg(0), *fingerprint)
		if err != nil {
			fmt.Fprintf(stderr, "magrathea server join: %v\n", err)
			return exitCode(err)
		}
		fmt.Fprintf(stdout, "Node %s joined network %s. Start it: magrathea server run (or the systemd units); the leader "+
			"sends the state.\n", cfg.NodeID, cfg.NetworkID)
		return 0
	}
}

// serverRevokeLocal revokes a device on this node without quorum and without a session (plans/07, root access).
func serverRevokeLocal(fs *flag.FlagSet, x cmdIO) func() int {
	stdout := x.stdout
	stderr := x.stderr
	dir := fs.String("dir", defaultServerDir, "data `dir`ectory of the node")
	return func() int {
		if fs.NArg() != 1 {
			fmt.Fprintln(stderr, "usage: magrathea server revoke-local [-dir <dir>] <device name or ID>")
			return 2
		}
		id, err := servernode.RevokeLocal(context.Background(), *dir, fs.Arg(0))
		if err != nil {
			fmt.Fprintf(stderr, "magrathea server revoke-local: %v\n", err)
			return exitCode(err)
		}
		fmt.Fprintf(stdout, "Device %s is revoked on this node: its next configuration blocks it, and it gets no new "+
			"certificates here. The cluster does not get this revocation (no admin signature): revoke the device in "+
			"the cluster too (magrathea admin device revoke).\n", id)
		return 0
	}
}

// serverRecover makes this stopped node a new cluster with one voter after the permanent loss of the quorum (plans/08
// G8): `magrathea server recover`.
func serverRecover(fs *flag.FlagSet, x cmdIO) func() int {
	stdin := x.stdin
	stdout := x.stdout
	stderr := x.stderr
	dir := fs.String("dir", defaultServerDir, "data `dir`ectory of the node (the node must be stopped)")
	detached := fs.Bool("root-detached", false, "the offline root signs on your machine (magrathea root sign): the "+
		"node writes a request into -root-request-dir and waits for the signature file")
	requestDir := fs.String("root-request-dir", ".", "`dir`ectory for the request of the offline root (-root-detached)")
	onNode := fs.Bool("root-on-node", false, "with -root-key: the root key file is on this server node (only for a lab)")
	rootFile := fs.String("root-key", "", "the offline root key `file` on this node (with -root-on-node)")
	passFile := fs.String("root-passphrase-file", "", "`file` with the passphrase of the root key (default: ask)")
	yes := fs.Bool("yes", false, "do not ask")
	// The restore from a backup on a new host (ADR-0046).
	fromBackup := fs.String("from-backup", "", "make a new node in -dir from this encrypted backup `file` (magrathea admin backup)")
	identity := fs.String("identity", "", "the age identity `file` of a backup recipient (with -from-backup)")
	name := fs.String("name", "", "with -from-backup: the name of the new node (DNS label; default: the host name)")
	var endpoints listFlag
	fs.Var(&endpoints, "endpoint", "with -from-backup: public host name or address of the new node (more than once possible)")
	apiPort := fs.Int("api-port", server.DefaultAPIPort, "with -from-backup: TCP port of the Magrathea API")
	nebulaPort := fs.Int("nebula-port", 4242, "with -from-backup: UDP port of the Nebula lighthouse")
	socket := fs.String("nebula-socket", defaultServerNebulaSocket, "with -from-backup: control socket `file` of the node's Nebula")
	socketGroup := fs.String("nebula-socket-group", "", "with -from-backup: group of the control socket")
	return func() int {
		if fs.NArg() != 0 {
			return 2
		}
		ctx := context.Background()
		if *fromBackup != "" {
			return restoreMain(ctx, x, restoreArgs{dir: *dir, file: *fromBackup, identity: *identity, name: *name,
				endpoints: endpoints, apiPort: *apiPort, nebulaPort: *nebulaPort, socket: *socket, socketGroup: *socketGroup,
				detached: *detached, requestDir: *requestDir, onNode: *onNode, rootFile: *rootFile, passFile: *passFile, yes: *yes})
		}
		info, err := servernode.ReplicaInfo(ctx, *dir)
		if err != nil {
			fmt.Fprintf(stderr, "magrathea server recover: %v\n", err)
			return exitCode(err)
		}
		age := "unknown"
		if !info.FreshAt.IsZero() {
			age = remaining(time.Since(info.FreshAt))
		}
		fmt.Fprintf(stdout, "Replica of this node: last applied index %d, last confirmed current %s ago, %d active nodes.\n"+
			"Use the node with the newest replica. This node becomes the only voter of a new cluster; the other nodes "+
			"must join it with magrathea server rejoin, or stay stopped.\n", info.AppliedIndex, age, info.Nodes)
		var root sign.Signer
		switch {
		case *detached && *rootFile != "":
			fmt.Fprintln(stderr, "magrathea server recover: -root-detached or -root-key, not both")
			return 2
		case *detached:
			pub, err := servernode.NetworkRoot(ctx, *dir)
			if err != nil || pub == nil {
				fmt.Fprintf(stderr, "magrathea server recover: the network has no offline root (%v)\n", err)
				return exitCode(err)
			}
			root = &rootsign.Detached{Pub: pub, Dir: *requestDir, In: askingReader{stdin}, Out: stdout}
		case *rootFile != "":
			if !*onNode {
				fmt.Fprintln(stderr, "magrathea server recover: -root-key reads the root key on this server node: "+
					"use -root-detached (or add -root-on-node, only for a lab)")
				return 2
			}
			key, err := loadRootKey(*rootFile, *passFile, stderr)
			if err != nil {
				fmt.Fprintf(stderr, "magrathea server recover: %v\n", err)
				return exitCode(err)
			}
			root = sign.NewEd25519Signer(key)
		}
		if !*yes {
			fmt.Fprint(stderr, "Type yes to continue: ")
			line, _ := askLine(stdin)
			if strings.TrimSpace(line) != "yes" {
				fmt.Fprintln(stderr, "magrathea server recover: canceled (-yes continues without a question)")
				return 1
			}
		}
		if err := servernode.Recover(ctx, *dir, root); err != nil {
			fmt.Fprintf(stderr, "magrathea server recover: %v\n", err)
			return exitCode(err)
		}
		fmt.Fprintln(stdout, "Recovered. Start the node (magrathea server run, or the systemd units).")
		return 0
	}
}

// restoreArgs are the flags of server recover -from-backup.
type restoreArgs struct {
	dir, file, identity, name      string
	endpoints                      []string
	apiPort, nebulaPort            int
	socket, socketGroup            string
	detached, onNode, yes          bool
	requestDir, rootFile, passFile string
}

// restoreMain is server recover -from-backup (ADR-0046, ADR-0050): a new node from a backup, signed by the root.
// restoreText is the text before the question of a restore. S-594: the changes after the backup are not in the restored
// state; a device that was revoked after it is active again.
func restoreText(a restoreArgs, summary string) string {
	return fmt.Sprintf("Restore of a lost network from %s into a new node %s in %s. The backup: %s. The credentials of "+
		"all users go: each user sets them again; the owner gets a new invitation.\n"+
		"WARNING: the changes after the time of the backup are not in it. A device that was revoked or suspended after it is "+
		"active again, and a user that was removed or disabled after it is back. Do these actions again at once: the audit "+
		"events of an external target (syslog, OTLP) show them.\n", a.file, a.name, a.dir, summary)
}

func restoreMain(ctx context.Context, x cmdIO, a restoreArgs) int {
	stdout, stderr := x.stdout, x.stderr
	fail := func(err error) int {
		fmt.Fprintf(stderr, "magrathea server recover: %v\n", err)
		return exitCode(err)
	}
	if a.identity == "" || len(a.endpoints) == 0 {
		fmt.Fprintln(stderr, "magrathea server recover: -from-backup needs -identity and -endpoint")
		return 2
	}
	if err := checkEndpointHosts(a.endpoints); err != nil { // S-154 (SR-2026-12-05b)
		fmt.Fprintf(stderr, "magrathea server recover: %v\n", err)
		return 2
	}
	data, err := os.ReadFile(a.file)
	if err != nil {
		return fail(err)
	}
	idf, err := os.Open(a.identity)
	if err != nil {
		return fail(err)
	}
	ids, err := age.ParseIdentities(idf)
	idf.Close()
	if err != nil {
		return fail(err)
	}
	if a.name == "" {
		h, _ := os.Hostname()
		a.name = strings.ToLower(strings.Split(h, ".")[0])
	}
	var root sign.Signer
	switch {
	case a.detached && a.rootFile != "":
		fmt.Fprintln(stderr, "magrathea server recover: -root-detached or -root-key, not both")
		return 2
	case a.detached:
		tmp, err := os.MkdirTemp("", "magrathea-restore-") // S-162: the checkpoint in clear, private (0700)
		if err != nil {
			return fail(err)
		}
		defer os.RemoveAll(tmp)
		pub, err := servernode.BackupRoot(ctx, data, ids, tmp)
		if err != nil {
			return fail(err)
		}
		root = &rootsign.Detached{Pub: pub, Dir: a.requestDir, In: askingReader{x.stdin}, Out: stdout}
	case a.rootFile != "" && a.onNode:
		key, err := loadRootKey(a.rootFile, a.passFile, stderr)
		if err != nil {
			return fail(err)
		}
		root = sign.NewEd25519Signer(key)
	default:
		fmt.Fprintln(stderr, "magrathea server recover: a restore needs the offline root: -root-detached (or -root-key "+
			"with -root-on-node, only for a lab)")
		return 2
	}
	summary, err := servernode.BackupSummary(data, ids)
	if err != nil {
		return fail(err)
	}
	fmt.Fprint(stdout, restoreText(a, summary))
	if !a.yes {
		fmt.Fprint(stderr, "Type yes to continue: ")
		line, _ := askLine(x.stdin)
		if strings.TrimSpace(line) != "yes" {
			fmt.Fprintln(stderr, "magrathea server recover: canceled (-yes continues without a question)")
			return 1
		}
	}
	var nebEPs, apiEPs []string
	for _, e := range a.endpoints {
		nebEPs = append(nebEPs, net.JoinHostPort(e, strconv.Itoa(a.nebulaPort)))
		apiEPs = append(apiEPs, "https://"+net.JoinHostPort(e, strconv.Itoa(a.apiPort)))
	}
	res, err := servernode.RestoreBackup(ctx, servernode.RestoreOptions{Dir: a.dir, Backup: data, Identities: ids, Root: root,
		Name: a.name, NebulaEndpoints: nebEPs, NodeConfig: servernode.NodeConfig{Listen: fmt.Sprintf("[::]:%d", a.apiPort),
			APIPort: uint16(a.apiPort), APIEndpoints: apiEPs, NebulaSocket: a.socket, NebulaGroup: a.socketGroup}})
	if err != nil {
		return fail(err)
	}
	fmt.Fprintf(stdout, "Restored the state up to entry %d. Start the node (magrathea server run, or the systemd units).\n"+
		"The invitation of the owner %s (%s; valid for 24 hours):\n", res.LastIndex, res.OwnerLogin, res.JoinFile)
	fmt.Fprintln(secretWriter(stdout), res.JoinText)
	return 0
}

// serverRejoin makes this stopped node of the old cluster a member of the recovered cluster (plans/08 G8).
func serverRejoin(fs *flag.FlagSet, x cmdIO) func() int {
	stdout := x.stdout
	stderr := x.stderr
	dir := fs.String("dir", defaultServerDir, "data `dir`ectory of the node (the node must be stopped)")
	return func() int {
		if fs.NArg() != 1 {
			fmt.Fprintln(stderr, "usage: magrathea server rejoin [-dir <dir>] https://<recovered node>:<api port>")
			return 2
		}
		ctx, cancel := deadline(time.Minute)
		defer cancel()
		if err := servernode.Rejoin(ctx, *dir, fs.Arg(0)); err != nil {
			fmt.Fprintf(stderr, "magrathea server rejoin: %v\n", err)
			return exitCode(err)
		}
		fmt.Fprintln(stdout, "The node joins the recovered cluster at its next start; the leader sends the state. Its "+
			"local queues and issue logs go to the cluster.")
		return 0
	}
}
