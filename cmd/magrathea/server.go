//go:build !(mips || mipsle || mips64 || mips64le || (netbsd && arm64))

package main

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/term"

	"github.com/scm2342/magrathea/internal/generation"
	"github.com/scm2342/magrathea/internal/rootkey"
	"github.com/scm2342/magrathea/internal/rootsign"
	"github.com/scm2342/magrathea/internal/server"
	"github.com/scm2342/magrathea/internal/servernode"
	"github.com/scm2342/magrathea/internal/sign"
)

const defaultServerDir = "/var/lib/magrathea-server"

// listFlag is a flag that can be given more than once.
type listFlag []string

func (l *listFlag) String() string     { return strings.Join(*l, ",") }
func (l *listFlag) Set(v string) error { *l = append(*l, v); return nil }

// serverCommand is `magrathea server` and its commands.
func serverCommand() *command {
	return &command{name: "server",
		usage: "usage: magrathea server init|prepare-join|join|revoke-local|recover|rejoin|run [flags]",
		subs: []*command{
			leaf("init", serverInit),
			leaf("prepare-join", serverPrepareJoin),
			leaf("join", serverJoin),
			leaf("revoke-local", serverRevokeLocal),
			leaf("recover", serverRecover),
			leaf("rejoin", serverRejoin),
			{name: "run", setup: serverRun, values: logValues},
		}}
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
	noRoot := fs.Bool("no-offline-root", false, "make no offline root key (trust on first use, ADR-0006)")
	rootPub := fs.String("root-pub", "", "the public key of the offline root (MGK1:…, from magrathea root init on your machine); "+
		"the root signs the requests of the init there")
	requestDir := fs.String("root-request-dir", ".", "`dir`ectory for the requests of the offline root (-root-pub)")
	onNode := fs.Bool("root-on-node", false, "with -root-key: make the root key on this server node (only for a lab, ADR-0044)")
	rootFile := fs.String("root-key", "", "`file` for the encrypted offline root key on this node (with -root-on-node)")
	passFile := fs.String("root-passphrase-file", "", "`file` with the passphrase of the root key (default: read stdin)")
	socket := fs.String("nebula-socket", "/run/magrathea-server/nebula.sock", "control socket `file` of the node's Nebula")
	socketGroup := fs.String("nebula-socket-group", "", "group of the control socket")
	return func() int {
		fail := func(format string, a ...any) int {
			fmt.Fprintf(stderr, "magrathea server init: "+format+"\n", a...)
			return 1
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
			params.Root = &rootsign.Detached{Pub: pub, Dir: *requestDir, In: stdin, Out: stdout}
		case *rootFile != "":
			if !*onNode {
				return fail("-root-key makes the offline root on this server node: make it on your machine with " +
					"magrathea root init and give -root-pub (or add -root-on-node, only for a lab)")
			}
			fmt.Fprintln(stderr, "magrathea server init: WARNING: the offline root key is made on this server node "+
				"(-root-on-node): move it off the node now (ADR-0044)")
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
		fmt.Fprintf(stdout, "Join the first device of %s (valid 24 hours, single use) with the file %s or:\n%s\n", *owner, res.JoinFile, res.JoinText)
		return 0
	}
}

// readPassphrase reads the passphrase of a new root key from a file, from a terminal (without echo, two times), or
// from the first line of stdin.
func readPassphrase(file string, stdin io.Reader, stderr io.Writer) (string, error) {
	if file != "" {
		b, err := os.ReadFile(file)
		return strings.TrimRight(string(b), "\r\n"), err
	}
	prompt := fmt.Sprintf("Passphrase for the offline root key (at least %d characters): ", rootkey.MinPassphraseLength)
	if f, ok := stdin.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		fmt.Fprint(stderr, prompt)
		first, err := term.ReadPassword(int(f.Fd()))
		fmt.Fprintln(stderr)
		if err != nil {
			return "", err
		}
		fmt.Fprint(stderr, "The same passphrase again: ")
		second, err := term.ReadPassword(int(f.Fd()))
		fmt.Fprintln(stderr)
		if err != nil {
			return "", err
		}
		if string(first) != string(second) {
			return "", errors.New("the two passphrases are not the same")
		}
		return string(first), nil
	}
	fmt.Fprint(stderr, prompt)
	line, err := bufio.NewReader(stdin).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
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

func serverRun(fs *flag.FlagSet, x cmdIO) func() int {
	stderr := x.stderr
	dir := fs.String("dir", defaultServerDir, "data `dir`ectory of the node")
	logFlags := addLogFlags(fs)
	metrics := fs.String("metrics-listen", "127.0.0.1:9464", "address of /metrics, /healthz and /readyz (empty: none)")
	tokenFile := fs.String("metrics-token-file", "", "`file` with a bearer token that /metrics needs")
	dns := fs.Bool("dns", true, "the overlay DNS on this host: the stub resolver and dns.json for systemd-resolved (plan 26)")
	dnsPort := fs.Int("dns-port", 53, "port of the stub resolver on the overlay addresses")
	return func() int {
		log, err := logFlags.logger(stderr)
		if err != nil {
			fmt.Fprintf(stderr, "magrathea server run: %v\n", err)
			return 2
		}
		token, err := readToken(*tokenFile)
		if err != nil {
			log.Error("metrics token", "error", err)
			return 1
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		server.Version = Version
		if err := servernode.RunWith(ctx, *dir, servernode.RunOptions{Logger: log, MetricsListen: *metrics,
			MetricsToken: token, NoDNS: !*dns, DNSPort: *dnsPort}); err != nil {
			log.Error("server stopped", "error", err)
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
	socket := fs.String("nebula-socket", "/run/magrathea-server/nebula.sock", "control socket `file` of the node's Nebula")
	socketGroup := fs.String("nebula-socket-group", "", "group of the control socket")
	return func() int {
		if fs.NArg() != 0 {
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
			return 1
		}
		if *out != "" {
			if err := generation.WriteFileAtomic(*out, []byte(text+"\n"), 0o644); err != nil {
				fmt.Fprintf(stderr, "magrathea server prepare-join: %v\n", err)
				return 1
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
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		cfg, err := servernode.Join(ctx, *dir, fs.Arg(0), *fingerprint)
		if err != nil {
			fmt.Fprintf(stderr, "magrathea server join: %v\n", err)
			return 1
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
			return 1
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
	return func() int {
		if fs.NArg() != 0 {
			return 2
		}
		ctx := context.Background()
		info, err := servernode.ReplicaInfo(ctx, *dir)
		if err != nil {
			fmt.Fprintf(stderr, "magrathea server recover: %v\n", err)
			return 1
		}
		age := "unknown"
		if !info.FreshAt.IsZero() {
			age = time.Since(info.FreshAt).Round(time.Minute).String()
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
				return 1
			}
			root = &rootsign.Detached{Pub: pub, Dir: *requestDir, In: stdin, Out: stdout}
		case *rootFile != "":
			if !*onNode {
				fmt.Fprintln(stderr, "magrathea server recover: -root-key reads the root key on this server node: "+
					"use -root-detached (or add -root-on-node, only for a lab)")
				return 2
			}
			key, err := loadRootKey(*rootFile, *passFile, stderr)
			if err != nil {
				fmt.Fprintf(stderr, "magrathea server recover: %v\n", err)
				return 1
			}
			root = sign.NewEd25519Signer(key)
		}
		if !*yes {
			fmt.Fprint(stdout, "Type yes to continue: ")
			line, _ := bufio.NewReader(stdin).ReadString('\n')
			if strings.TrimSpace(line) != "yes" {
				fmt.Fprintln(stderr, "magrathea server recover: canceled")
				return 1
			}
		}
		if err := servernode.Recover(ctx, *dir, root); err != nil {
			fmt.Fprintf(stderr, "magrathea server recover: %v\n", err)
			return 1
		}
		fmt.Fprintln(stdout, "Recovered. Start the node (magrathea server run, or the systemd units).")
		return 0
	}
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
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		if err := servernode.Rejoin(ctx, *dir, fs.Arg(0)); err != nil {
			fmt.Fprintf(stderr, "magrathea server rejoin: %v\n", err)
			return 1
		}
		fmt.Fprintln(stdout, "The node joins the recovered cluster at its next start; the leader sends the state. Its "+
			"local queues and issue logs go to the cluster.")
		return 0
	}
}

// makeRootKey makes the offline root key in file (encrypted with a passphrase, mode 0600). file must not exist.
func makeRootKey(file, passFile string, stdin io.Reader, stderr io.Writer) (ed25519.PrivateKey, error) {
	if _, err := os.Stat(file); err == nil {
		return nil, fmt.Errorf("%s exists", file)
	}
	// Before the passphrase: can this user write the key there?
	probe, err := os.OpenFile(file+".tmp", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, fmt.Errorf("can not write the root key: %w", err)
	}
	probe.Close()
	os.Remove(file + ".tmp")
	pass, err := readPassphrase(passFile, stdin, stderr)
	if err != nil {
		return nil, err
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	enc, err := rootkey.Encrypt(priv, pass, 0)
	if err != nil {
		return nil, err
	}
	return priv, generation.WriteFileAtomic(file, enc, 0o600)
}
