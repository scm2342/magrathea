//go:build !magrathea_agent

package main

// magrathea gatekeeper (release 0.60, plan 79 §4.13): the client of a gatekeeper with its token MGK1:…. It sends
// signed batches of verdicts and reads the verdicts, the scope and the chain file. After each batch it reads the
// verdicts from another server node of the token and reports each difference (a false node can answer "applied").

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/admin"
	"github.com/scm2342/magrathea/internal/textsafe"
	"github.com/scm2342/magrathea/pkg/deviceproof"
)

const gatekeeperUsage = "usage: magrathea gatekeeper [-token-file <file>] verdict -device <ID> (-restrict | -ok)\n" +
	"  [-reason <code>] [-text <text>] [-end <time>] | sync -file <file> | verdicts | scope | presence | show |\n" +
	"  chain [-out <file>] | verify-proof -audience <name> -data <hex> [-nonce <hex>] [-chain <file>]\n" +
	"  [-nonce-file <file>] <proof>\n" +
	"The token of the gatekeeper (MGK1:…) comes from -token-file, MAGRATHEA_GATEKEEPER_TOKEN_FILE or\n" +
	"MAGRATHEA_GATEKEEPER_TOKEN. The file of sync is a JSON list: [{\"device\": \"dev_…\", \"state\": \"restrict\",\n" +
	"\"reason\": \"no-agent\", \"text\": \"…\", \"end\": \"2027-01-31T00:00:00Z\"}, …].\n"

// gatekeeperAPI is the part of admin.GatekeeperClient that the command uses (a test replaces it).
type gatekeeperAPI interface {
	Info(ctx context.Context) (*apiv1.GetGatekeeperResponse, error)
	Verdicts(ctx context.Context, devices []string) (*apiv1.ListVerdictsResponse, error)
	Scope(ctx context.Context) ([]*apiv1.ScopeDevice, error)
	Presence(ctx context.Context) (*apiv1.ListPresenceResponse, error)
	ChainFile(ctx context.Context) ([]byte, error)
	Pin() string
	Send(ctx context.Context, verdicts []*signv1.GatekeeperVerdict) ([]*admin.BatchResult, error)
}

// newGatekeeper makes the client of the token text.
var newGatekeeper = func(ctx context.Context, text string) (gatekeeperAPI, error) {
	tok, err := admin.ParseGatekeeperToken(text)
	if err != nil {
		return nil, err
	}
	return admin.NewGatekeeperClient(ctx, tok)
}

type gatekeeperCtx struct {
	token  string // the text of the token
	g      gatekeeperAPI
	ctx    context.Context
	cancel context.CancelFunc
}

// connect makes the client of the token: it reads and checks the manifest chain from a server node.
func (st *gatekeeperCtx) connect(x cmdIO) (err error) {
	st.ctx, st.cancel = x.deadline(2 * time.Minute)
	st.g, err = newGatekeeper(st.ctx, st.token)
	return err
}

func (st *gatekeeperCtx) done() {
	if st.cancel != nil {
		st.cancel()
	}
}

// gatekeeperCommand is `magrathea gatekeeper`.
func gatekeeperCommand() *command {
	st := &gatekeeperCtx{}
	fail := func(stderr io.Writer, err error) int {
		fmt.Fprintf(stderr, "magrathea gatekeeper: %s\n", textsafe.CleanLines(err.Error())) // S-681: also of a server node
		return exitCode(err)
	}
	// noArgs refuses positional arguments.
	noArgs := func(fs *flag.FlagSet, x cmdIO) bool {
		if fs.NArg() != 0 {
			fmt.Fprint(x.stderr, gatekeeperUsage)
			return false
		}
		return true
	}
	// online is a subcommand that needs a server node. verify-proof with -chain needs none (S-676).
	online := func(name string, setup func(fs *flag.FlagSet, x cmdIO) func() int) *command {
		return leaf(name, func(fs *flag.FlagSet, x cmdIO) func() int {
			run := setup(fs, x)
			return func() int {
				if err := st.connect(x); err != nil {
					return fail(x.stderr, err)
				}
				return run()
			}
		})
	}
	return &command{name: "gatekeeper", usage: gatekeeperUsage, after: st.done,
		setup: func(fs *flag.FlagSet, x cmdIO) func() int {
			file := fs.String("token-file", "", "the `file` with the gatekeeper token (MGK1:…)")
			return func() int {
				text, err := admin.GatekeeperTokenText(*file)
				if err != nil {
					return fail(x.stderr, err)
				}
				st.token = text
				return next
			}
		},
		subs: []*command{
			online("verdict", func(fs *flag.FlagSet, x cmdIO) func() int {
				device := fs.String("device", "", "the `ID` of the device")
				restrict := fs.Bool("restrict", false, "restrict the device (the cause of this gatekeeper)")
				ok := fs.Bool("ok", false, "end the restriction of this gatekeeper on the device")
				reason := fs.String("reason", "", "the reason `code` (a-z, 0-9 and -, at most 32; necessary with -restrict)")
				text := fs.String("text", "", "the `text` for the user (plain text, one line, at most 200 characters)")
				end := fs.String("end", "", "the end of the restriction: a `time` (RFC 3339) or a duration (72h, 7d)")
				return func() int {
					if !noArgs(fs, x) || *device == "" || *restrict == *ok {
						fmt.Fprint(x.stderr, gatekeeperUsage)
						return codeUsage
					}
					v := &signv1.GatekeeperVerdict{DeviceId: *device, State: "ok", Reason: *reason, Text: *text}
					if *restrict {
						v.State = "restrict"
					}
					if *end != "" {
						ms, err := endTime(*end, time.Now())
						if err != nil {
							return fail(x.stderr, err)
						}
						v.EndMs = ms
					}
					return gatekeeperSend(st, x, []*signv1.GatekeeperVerdict{v}, fail)
				}
			}),
			online("sync", func(fs *flag.FlagSet, x cmdIO) func() int {
				file := fs.String("file", "", "the JSON `file` with the verdicts (- for the standard input)")
				return func() int {
					if !noArgs(fs, x) || *file == "" {
						fmt.Fprint(x.stderr, gatekeeperUsage)
						return codeUsage
					}
					var raw []byte
					var err error
					if *file == "-" {
						raw, err = io.ReadAll(io.LimitReader(x.stdin, 64<<20))
					} else {
						raw, err = os.ReadFile(*file)
					}
					if err != nil {
						return fail(x.stderr, err)
					}
					list, err := parseVerdictFile(raw, time.Now())
					if err != nil {
						return fail(x.stderr, err)
					}
					return gatekeeperSend(st, x, list, fail)
				}
			}),
			online("verdicts", func(fs *flag.FlagSet, x cmdIO) func() int {
				return func() int {
					if !noArgs(fs, x) {
						return codeUsage
					}
					r, err := st.g.Verdicts(st.ctx, nil)
					if err != nil {
						return fail(x.stderr, err)
					}
					if j := jsonResult(x.stdout); j != nil {
						j.set("verdicts", protoJSON(r.GetVerdicts()))
						return 0
					}
					t := newTable(x.stdout, "DEVICE", "STATE", "REASON", "CAUSE", "RESULT", "TIME", "END", "TEXT")
					for _, v := range r.GetVerdicts() {
						cause := "-"
						if v.GetCause() {
							cause = "yes"
						}
						t.row(v.GetDeviceId(), v.GetState(), dash(v.GetReason()), cause, v.GetResult(), msText(v.GetTimeMs()),
							msText(v.GetEndMs()), dash(textsafe.Clean(v.GetText())))
					}
					t.flush()
					return 0
				}
			}),
			online("scope", func(fs *flag.FlagSet, x cmdIO) func() int {
				return func() int {
					if !noArgs(fs, x) {
						return codeUsage
					}
					list, err := st.g.Scope(st.ctx)
					if err != nil {
						return fail(x.stderr, err)
					}
					if j := jsonResult(x.stdout); j != nil {
						j.set("devices", protoJSON(list))
						return 0
					}
					t := newTable(x.stdout, "DEVICE", "NAME", "STATE", "KEY-EPOCH", "KEY-ID", "RESTRICTED")
					for _, d := range list {
						restricted := "-"
						if d.GetRestricted() {
							restricted = "yes"
						}
						t.row(d.GetDeviceId(), textsafe.Clean(d.GetName()), d.GetState(), fmt.Sprint(d.GetKeyEpoch()),
							d.GetKeyId(), restricted)
					}
					t.flush()
					return 0
				}
			}),
			online("presence", func(fs *flag.FlagSet, x cmdIO) func() int {
				return func() int {
					if !noArgs(fs, x) {
						return codeUsage
					}
					r, err := st.g.Presence(st.ctx)
					if err != nil {
						return fail(x.stderr, err)
					}
					if j := jsonResult(x.stdout); j != nil {
						j.set("devices", protoJSON(r.GetDevices()))
						j.set("state_time_ms", r.GetStateTimeMs())
						return 0
					}
					t := newTable(x.stdout, "DEVICE", "SEEN")
					for _, d := range r.GetDevices() {
						t.row(d.GetDeviceId(), msText(d.GetSeenMs()))
					}
					t.flush()
					return 0
				}
			}),
			online("show", func(fs *flag.FlagSet, x cmdIO) func() int {
				return func() int {
					if !noArgs(fs, x) {
						return codeUsage
					}
					g, err := st.g.Info(st.ctx)
					if err != nil {
						return fail(x.stderr, err)
					}
					if j := jsonResult(x.stdout); j != nil {
						j.set("gatekeeper", protoJSON([]*apiv1.GetGatekeeperResponse{g})[0])
						return 0
					}
					state := "active"
					if g.GetPaused() {
						state = "paused (no new restriction; ok still applies)"
					}
					presence := "no"
					if g.GetPresence() {
						presence = "yes (magrathea gatekeeper presence)"
					}
					fmt.Fprintf(x.stdout, "gatekeeper %s (%s)\nscope:      %s %s\nmode:       %s\nstate:      %s\n"+
						"presence:   %s\nexpires:    %s\nlast batch: %s\nstate time: %s\n", textsafe.Clean(g.GetName()),
						textsafe.Clean(g.GetId()), textsafe.Clean(g.GetScopeKind()), textsafe.Clean(g.GetScopeName()),
						textsafe.Clean(g.GetMode()), state, presence,
						msText(g.GetExpiresMs()), msText(g.GetLastTimeMs()), msText(g.GetStateTimeMs()))
					return 0
				}
			}),
			leaf("verify-proof", func(fs *flag.FlagSet, x cmdIO) func() int {
				audience := fs.String("audience", "", "the `name` of this system (the audience of the proof)")
				dataHex := fs.String("data", "", "the data that this system gave: a SHA-256 in `hex`")
				nonceHex := fs.String("nonce", "", "the nonce that this system gave, in `hex`: a proof with another nonce is "+
					"refused (default: no check of the nonce, except -nonce-file)")
				chainFile := fs.String("chain", "", "the chain `file` of gatekeeper chain: no server node is necessary "+
					"(default: the chain of the server nodes)")
				nonceFile := fs.String("nonce-file", "", "a `file` of the used nonces: a nonce in it is refused, and a "+
					"valid proof adds its nonce; parallel calls are safe (default: no check across calls)")
				return func() int {
					if fs.NArg() != 1 || *audience == "" || *dataHex == "" {
						fmt.Fprint(x.stderr, gatekeeperUsage)
						return codeUsage
					}
					// An empty value (a variable of a script that is not set) must not switch a check off.
					var empty error
					fs.Visit(func(f *flag.Flag) {
						if f.Value.String() == "" {
							empty = fmt.Errorf("-%s is empty", f.Name)
						}
					})
					if empty != nil {
						return fail(x.stderr, empty)
					}
					return gatekeeperVerifyProof(st, x, fs.Arg(0), *audience, *dataHex, *nonceHex, *chainFile, *nonceFile, fail)
				}
			}),
			online("chain", func(fs *flag.FlagSet, x cmdIO) func() int {
				out := fs.String("out", "", "write the chain file to this `file` (default: the standard output)")
				return func() int {
					if !noArgs(fs, x) {
						return codeUsage
					}
					b, err := st.g.ChainFile(st.ctx)
					if err != nil {
						return fail(x.stderr, err)
					}
					if *out != "" {
						if err := checkOldChain(*out, st.g.Pin(), b); err != nil {
							return fail(x.stderr, err)
						}
						if err := os.WriteFile(*out, b, 0o644); err != nil {
							return fail(x.stderr, err)
						}
						return 0
					}
					_, _ = x.stdout.Write(b)
					return 0
				}
			}),
		},
	}
}

// checkOldChain refuses to replace the chain file with a shorter chain, or with one that does not continue it. A file that
// is not there or empty, and a path that is not a file (/dev/stdout), have no old chain.
func checkOldChain(path, pin string, next []byte) error {
	if fi, err := os.Stat(path); err != nil || !fi.Mode().IsRegular() || fi.Size() == 0 {
		return nil // an error of the path comes at the write
	}
	old, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if err := admin.CheckNewerChain(pin, old, next); err != nil {
		return fmt.Errorf("the chain file %s stays as it is: %w", path, err)
	}
	return nil
}

// errDifference: another node does not confirm the results of a batch.
var errDifference = errors.New("another server node does not confirm all results of the batch: a server node can " +
	"answer with a false result; send the batch again and tell the admins of the network")

// gatekeeperSend sends the verdicts and prints the result of each entry and the check on another node.
func gatekeeperSend(st *gatekeeperCtx, x cmdIO, list []*signv1.GatekeeperVerdict, fail func(io.Writer, error) int) int {
	res, err := st.g.Send(st.ctx, list)
	var results []*apiv1.VerdictResult
	var differences []string
	for _, r := range res {
		results = append(results, r.Results...)
		differences = append(differences, r.Differences...)
	}
	if j := jsonResult(x.stdout); j != nil {
		j.set("results", protoJSON(results))
		j.set("differences", differences)
	} else {
		t := newTable(x.stdout, "DEVICE", "RESULT")
		for _, r := range results {
			t.row(r.GetDeviceId(), r.GetResult())
		}
		t.flush()
		for _, r := range res {
			switch {
			case r.Checked == "":
				fmt.Fprintf(x.stderr, "batch %s: applied by %s; the token has no other server node for the check\n",
					msText(r.TimeMs), r.Node)
			case len(r.Differences) == 0:
				fmt.Fprintf(x.stderr, "batch %s: applied by %s, checked on %s\n", msText(r.TimeMs), r.Node, r.Checked)
			default:
				fmt.Fprintf(x.stderr, "batch %s: applied by %s; the node %s has differences:\n", msText(r.TimeMs), r.Node,
					r.Checked)
				for _, d := range r.Differences {
					fmt.Fprintf(x.stderr, "  %s\n", textsafe.Clean(d))
				}
			}
		}
	}
	if err != nil {
		return fail(x.stderr, err)
	}
	if len(differences) > 0 {
		return fail(x.stderr, errDifference)
	}
	return 0
}

// verdictLine is one entry of the file of sync.
type verdictLine struct {
	Device string `json:"device"`
	State  string `json:"state"`
	Reason string `json:"reason"`
	Text   string `json:"text"`
	End    string `json:"end"` // RFC 3339 or a duration; empty: no end
}

// parseVerdictFile reads the JSON list of the verdicts of sync.
func parseVerdictFile(raw []byte, now time.Time) ([]*signv1.GatekeeperVerdict, error) {
	var lines []verdictLine
	d := json.NewDecoder(strings.NewReader(string(raw)))
	d.DisallowUnknownFields()
	if err := d.Decode(&lines); err != nil {
		return nil, fmt.Errorf("the file of the verdicts: %w", err)
	}
	if len(lines) == 0 {
		return nil, errors.New("the file of the verdicts has no entry")
	}
	out := make([]*signv1.GatekeeperVerdict, 0, len(lines))
	for i, l := range lines {
		v := &signv1.GatekeeperVerdict{DeviceId: l.Device, State: l.State, Reason: l.Reason, Text: l.Text}
		if l.End != "" {
			ms, err := endTime(l.End, now)
			if err != nil {
				return nil, fmt.Errorf("entry %d: %w", i+1, err)
			}
			v.EndMs = ms
		}
		out = append(out, v)
	}
	return out, nil
}

// endTime reads the end of a verdict: a time (RFC 3339) or a duration after now.
func endTime(s string, now time.Time) (int64, error) {
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t.UnixMilli(), nil
	}
	d, err := admin.ParseDuration(s)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("the end %q is not a time (RFC 3339) and not a duration (72h, 7d)", s)
	}
	return now.Add(d).UnixMilli(), nil
}

// msText is a time in milliseconds as RFC 3339 in UTC ("-" for 0).
func msText(ms int64) string {
	if ms == 0 {
		return "-"
	}
	return time.UnixMilli(ms).UTC().Format(time.RFC3339)
}

// dash is the text, or "-" for an empty text.
func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// gatekeeperVerifyProof verifies a proof of the device ID (plan 79 §4.11) with pkg/deviceproof: the pin of the token,
// the chain of the server nodes, or the chain of the file without a server node. proof is the text or - (the standard input).
func gatekeeperVerifyProof(st *gatekeeperCtx, x cmdIO, proof, audience, dataHex, nonceHex, chainFile, nonceFile string,
	fail func(io.Writer, error) int) int {
	data, err := hex.DecodeString(dataHex)
	if err != nil {
		return fail(x.stderr, errors.New("-data is hex"))
	}
	nonce, err := hex.DecodeString(nonceHex)
	if err != nil {
		return fail(x.stderr, errors.New("-nonce is hex"))
	}
	if proof == "-" {
		b, err := io.ReadAll(io.LimitReader(x.stdin, deviceproof.MaxProof+1))
		if err != nil {
			return fail(x.stderr, err)
		}
		proof = string(b)
	}
	var chain []byte
	var pin string
	if chainFile != "" { // offline: only the pin of the token
		var tok *apiv1.GatekeeperToken
		if tok, err = admin.ParseGatekeeperToken(st.token); err == nil {
			pin = hex.EncodeToString(tok.GetNetworkFingerprint())
			chain, err = os.ReadFile(chainFile)
		}
	} else if err = st.connect(x); err == nil {
		pin = st.g.Pin()
		chain, err = st.g.ChainFile(st.ctx)
	}
	if err != nil {
		return fail(x.stderr, err)
	}
	var nonces deviceproof.Nonces
	if nonceFile != "" {
		nonces = &fileNonces{path: nonceFile, now: time.Now}
	}
	v, err := deviceproof.New(deviceproof.Policy{Pin: pin, Chain: chain, Audience: audience, Nonces: nonces})
	if err != nil {
		return fail(x.stderr, err)
	}
	verify := v.Verify
	if nonceHex != "" {
		verify = func(text string, data []byte) (*deviceproof.Result, error) { return v.VerifyNonce(text, data, nonce) }
	}
	res, err := verify(proof, data)
	if err != nil {
		if j := jsonResult(x.stdout); j != nil {
			j.set("valid", false)
			j.set("reason", string(deviceproof.ReasonOf(err)))
		}
		fmt.Fprintf(x.stderr, "magrathea gatekeeper: the proof is not valid: %v\n", err)
		return codeError
	}
	if j := jsonResult(x.stdout); j != nil {
		j.set("valid", true)
		j.set("device_id", res.DeviceID)
		j.set("network_id", res.NetworkID)
		j.set("key_epoch", res.KeyEpoch)
		j.set("key_id", res.KeyID)
		j.set("time_ms", res.Time.UnixMilli())
		j.set("voters", res.Voters)
	}
	fmt.Fprintf(x.stdout, "valid: the device %s (key epoch %d, key %s) at %s, the statements of the voters %s\n",
		res.DeviceID, res.KeyEpoch, res.KeyID, res.Time.UTC().Format(time.RFC3339), strings.Join(res.Voters, ", "))
	fmt.Fprintln(x.stdout, "A proof does not say that the device is active: read its state with magrathea gatekeeper scope.")
	return 0
}

// fileNonces is a store of the used nonces in a file: one line "<SHA-256 of the nonce in hex> <end in Unix
// milliseconds>" for each nonce; ended lines go at the next write. The lock of the file <path>.lock is around the read,
// the check and the write, so parallel calls accept a nonce one time and lose none (S-671).
type fileNonces struct {
	path string
	now  func() time.Time
}

// maxNonceFile is the largest nonce file (bytes).
const maxNonceFile = 16 << 20

func (f *fileNonces) Use(nonce []byte, until time.Time) error {
	unlock, err := lockFile(f.path + ".lock")
	if err != nil {
		return err
	}
	defer unlock()
	b, err := os.ReadFile(f.path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if len(b) > maxNonceFile {
		return fmt.Errorf("the nonce file %s has more than %d bytes", f.path, maxNonceFile)
	}
	sum := sha256.Sum256(nonce)
	key := hex.EncodeToString(sum[:])
	now := f.now().UnixMilli()
	var keep []string
	for _, l := range strings.Split(string(b), "\n") {
		k, end, ok := strings.Cut(strings.TrimSpace(l), " ")
		ms, err := strconv.ParseInt(end, 10, 64)
		if !ok || err != nil || ms <= now {
			continue
		}
		if k == key {
			return deviceproof.ErrUsed
		}
		keep = append(keep, l)
	}
	keep = append(keep, fmt.Sprintf("%s %d", key, until.UnixMilli()))
	tmp := f.path + ".tmp"
	if err := os.WriteFile(tmp, []byte(strings.Join(keep, "\n")+"\n"), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, f.path)
}
