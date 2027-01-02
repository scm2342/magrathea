//go:build !magrathea_agent

package main

// magrathea gatekeeper (release 0.60, plan 79 §4.13): the client of a gatekeeper with its token MGK1:…. It sends
// signed batches of verdicts and reads the verdicts, the scope and the chain file. After each batch it reads the
// verdicts from another server node of the token and reports each difference (a false node can answer "applied").

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/admin"
	"github.com/scm2342/magrathea/internal/textsafe"
)

const gatekeeperUsage = "usage: magrathea gatekeeper [-token-file <file>] verdict -device <ID> (-restrict | -ok)\n" +
	"  [-reason <code>] [-text <text>] [-end <time>] | sync -file <file> | verdicts | scope | presence | show |\n" +
	"  chain [-out <file>]\n" +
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
	g      gatekeeperAPI
	ctx    context.Context
	cancel context.CancelFunc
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
		fmt.Fprintf(stderr, "magrathea gatekeeper: %v\n", err)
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
	return &command{name: "gatekeeper", usage: gatekeeperUsage, after: st.done,
		setup: func(fs *flag.FlagSet, x cmdIO) func() int {
			file := fs.String("token-file", "", "the `file` with the gatekeeper token (MGK1:…)")
			return func() int {
				text, err := admin.GatekeeperTokenText(*file)
				if err != nil {
					return fail(x.stderr, err)
				}
				st.ctx, st.cancel = x.deadline(2 * time.Minute)
				if st.g, err = newGatekeeper(st.ctx, text); err != nil {
					return fail(x.stderr, err)
				}
				return next
			}
		},
		subs: []*command{
			leaf("verdict", func(fs *flag.FlagSet, x cmdIO) func() int {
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
			leaf("sync", func(fs *flag.FlagSet, x cmdIO) func() int {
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
			leaf("verdicts", func(fs *flag.FlagSet, x cmdIO) func() int {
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
			leaf("scope", func(fs *flag.FlagSet, x cmdIO) func() int {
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
			leaf("presence", func(fs *flag.FlagSet, x cmdIO) func() int {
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
			leaf("show", func(fs *flag.FlagSet, x cmdIO) func() int {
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
						g.GetId(), g.GetScopeKind(), textsafe.Clean(g.GetScopeName()), g.GetMode(), state, presence,
						msText(g.GetExpiresMs()), msText(g.GetLastTimeMs()), msText(g.GetStateTimeMs()))
					return 0
				}
			}),
			leaf("chain", func(fs *flag.FlagSet, x cmdIO) func() int {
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

// errDifference: another node does not have the verdicts of a batch that a node answered as applied.
var errDifference = errors.New("another server node does not have all verdicts of the batch: a server node can " +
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
					fmt.Fprintf(x.stderr, "  %s\n", d)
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
