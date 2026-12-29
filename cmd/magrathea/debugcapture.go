//go:build !magrathea_agent

package main

// The local diagnostic capture (plan 75, ADR-0103): `magrathea debug capture` on the device.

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

	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	"github.com/scm2342/magrathea/internal/admin"
	"github.com/scm2342/magrathea/internal/capture"
	"github.com/scm2342/magrathea/internal/textsafe"
)

const captureUsage = `usage: magrathea debug capture [status | start [-for 30m] | stop | export <file>|- | delete |
       show [-kind <kind>] <file>|-]

The local diagnostic capture of this device: the log of the agent and of Nebula at the level debug, the
changes of the network interfaces, snapshots of the network, the new tunnels, the DNS queries with their
names, and the metrics, in one file on this device. Nothing goes to the server nodes; an admin can not
start it. You export the file and give it to a person that you select.
  status      the state of the capture (also without a command)
  start       start a capture (a new one replaces the last file); needs the right of the settings
    -for D      the time (default 30m, from 1s to 24h)
  stop        stop the capture
  export F    write the file of the stopped capture to F (a new file, mode 0600), or - for the standard
              output; needs the right of the settings. The file has the names that this device looked up,
              the addresses of the local networks and of the peers, and the names of the devices.
  delete      delete the capture file (a running capture stops)
  show F      print an exported file as text, one line for each record
    -kind K     only the records of the kind K (header, log, event, snapshot, connect, dns, metrics, cut,
                restart, end); -kind metrics prints the whole Prometheus text of each record
`

// captureMain runs `magrathea debug capture`.
func captureMain(x cmdIO, socket string, args []string) int {
	if helpRequested(args) {
		fmt.Fprint(x.stdout, captureUsage)
		return 0
	}
	cmd := "status"
	if len(args) > 0 {
		cmd, args = args[0], args[1:]
	}
	sub := flag.NewFlagSet("debug capture "+cmd, flag.ContinueOnError)
	sub.SetOutput(x.stderr)
	d := durationFlag(sub, "for", capture.DefaultDuration, "the time (from 1s to 24h)")
	kind := sub.String("kind", "", "only the records of this kind")
	if err := sub.Parse(args); err != nil {
		fmt.Fprint(x.stderr, captureUsage)
		return 2
	}
	wantArgs := map[string]int{"status": 0, "start": 0, "stop": 0, "delete": 0, "export": 1, "show": 1}
	if n, ok := wantArgs[cmd]; !ok || sub.NArg() != n {
		fmt.Fprint(x.stderr, captureUsage)
		return 2
	}
	if cmd == "show" {
		return captureShowFile(x, sub.Arg(0), *kind)
	}
	if cmd == "start" && *d < time.Second {
		// S-659: the agent takes 0 as the default time; a short time from a typo must not start 30 minutes.
		fmt.Fprintf(x.stderr, "magrathea debug capture start: -for must be at least 1s (at most %s)\n", capture.MaxDuration)
		return 2
	}
	ctx, cancel := x.deadline(5 * time.Minute)
	defer cancel()
	socket = frontendSocket(socket)
	s, err := admin.DialSocket(ctx, socket)
	if err != nil {
		fmt.Fprintf(x.stderr, "magrathea debug capture: %v\n", socketErr(socket, err))
		return exitCode(err)
	}
	var st *localv1.CaptureStatus
	switch cmd {
	case "status":
		st, err = s.Capture(ctx)
	case "start":
		st, err = s.StartCapture(ctx, *d)
	case "stop":
		st, err = s.StopCapture(ctx)
	case "delete":
		if err = s.DeleteCapture(ctx); err == nil {
			st, err = s.Capture(ctx)
		}
	case "export":
		return captureExport(x, s, sub.Arg(0))
	}
	if err != nil {
		fmt.Fprintf(x.stderr, "magrathea debug capture: %v\n", err)
		return exitCode(err)
	}
	captureText(x.stdout, st)
	return 0
}

// captureExporter is the export of the socket client (a fake in the tests).
type captureExporter interface {
	ExportCapture(ctx context.Context, w io.Writer) (int64, error)
}

// captureExport writes the file to path (a new file with the mode 0600) or to the standard output (-), after the
// warning about its content on the standard error.
func captureExport(x cmdIO, s captureExporter, path string) int {
	fmt.Fprintln(x.stderr, "The capture file has the names that this device looked up, the addresses of the local "+
		"networks and of the peers, and the names of the devices of the network. Give it only to a person that you trust.")
	var w io.Writer = x.stdout
	var f *os.File
	if path != "-" {
		var err error
		f, err = os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			fmt.Fprintf(x.stderr, "magrathea debug capture export: %v\n", err)
			return exitCode(err)
		}
		w = f
	} else if out, ok := x.stdout.(*os.File); !ok || isTerminal(out) {
		// S-658: only a file or a pipe; not a terminal, and not the output of the TUI palette.
		fmt.Fprintln(x.stderr, "magrathea debug capture export: the file is gzip: write it to a file or a pipe")
		return 2
	}
	ctx, cancel := x.deadline(10 * time.Minute)
	defer cancel()
	n, err := s.ExportCapture(ctx, w)
	if f != nil {
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			_ = os.Remove(path)
		}
	}
	if err != nil {
		fmt.Fprintf(x.stderr, "magrathea debug capture export: %v\n", err)
		return exitCode(err)
	}
	if f != nil {
		fmt.Fprintf(x.stderr, "Wrote %s (%s). Read it with: magrathea debug capture show %s\n", path, sizeText(n), path)
	}
	return 0
}

func captureShowFile(x cmdIO, path, kind string) int {
	r := x.stdin // S-658: the input of the command (the TUI palette gives its own)
	if r == nil {
		r = os.Stdin
	}
	if path != "-" {
		f, err := os.Open(path)
		if err != nil {
			fmt.Fprintf(x.stderr, "magrathea debug capture show: %v\n", err)
			return exitCode(err)
		}
		defer func() { _ = f.Close() }()
		r = f
	}
	out, _ := x.stdout.(*os.File)
	if err := captureShow(x.stdout, r, kind, out != nil && isTerminal(out)); err != nil {
		fmt.Fprintf(x.stderr, "magrathea debug capture show: %v\n", err)
		return exitCode(err)
	}
	return 0
}

// captureShow prints each record of an exported file as one line: the time, the kind and a summary. On a terminal,
// the control characters of the data are escaped (the data comes from the device).
func captureShow(out io.Writer, r io.Reader, kind string, terminal bool) error {
	err := capture.Read(r, func(rec capture.Record) error {
		if kind != "" && rec.Kind != kind {
			return nil
		}
		if kind == capture.KindMetrics { // S-663: the whole Prometheus text of each record
			var m struct {
				Text string `json:"text"`
			}
			_ = json.Unmarshal(rec.Data, &m)
			var b strings.Builder
			b.WriteString(rec.T + " " + rec.Kind + "\n")
			for _, l := range strings.Split(strings.TrimRight(m.Text, "\n"), "\n") {
				if terminal {
					l = textsafe.Clean(l)
				}
				b.WriteString(l + "\n")
			}
			_, err := io.WriteString(out, b.String())
			return err
		}
		line := rec.T + " " + rec.Kind + " " + recordSummary(rec)
		if terminal {
			line = textsafe.Clean(line)
		}
		_, err := fmt.Fprintln(out, line)
		return err
	})
	if errors.Is(err, io.ErrUnexpectedEOF) {
		return errors.New("the file ends early (a part of it is missing)")
	}
	return err
}

// recordSummary is the summary of a record: the main fields of the known kinds, else the JSON of the data.
func recordSummary(rec capture.Record) string {
	var m map[string]any
	if json.Unmarshal(rec.Data, &m) != nil {
		return string(rec.Data)
	}
	str := func(keys ...string) string {
		var parts []string
		for _, k := range keys {
			if v, ok := m[k]; ok && v != nil && v != "" {
				parts = append(parts, fmt.Sprint(v))
			}
		}
		return strings.Join(parts, " ")
	}
	switch rec.Kind {
	case capture.KindLog:
		return str("src", "level", "line")
	case capture.KindDNS:
		return str("name", "type", "path", "rcode") + fmt.Sprintf(" %v answers, %v ms", m["answers"], m["ms"])
	case capture.KindEvent:
		return str("event", "interface")
	case capture.KindEnd, capture.KindCut, capture.KindRestart:
		return str("reason")
	case capture.KindConnect:
		return str("name", "peer", "path", "remote", "cause") + fmt.Sprintf(" %v ms, %v tries", m["duration_ms"], m["tries"])
	case capture.KindHeader:
		return str("agent_version", "platform", "config_version")
	case capture.KindSnapshot:
		return str("cause")
	case capture.KindMetrics:
		return "(the Prometheus text: -kind metrics shows it)"
	}
	return string(rec.Data)
}

// captureText prints the state of the capture.
func captureText(out io.Writer, st *localv1.CaptureStatus) {
	switch {
	case st.GetRunning():
		fmt.Fprintf(out, "Capture: runs until %s (started %s), %s. End it with: magrathea debug capture stop\n",
			localTime(time.UnixMilli(st.GetUntilMs())), localTime(time.UnixMilli(st.GetStartMs())), sizeText(st.GetSize()))
	case st.GetFile():
		end := "ended"
		if st.GetEndMs() > 1 {
			end = "ended at " + localTime(time.UnixMilli(st.GetEndMs()))
		}
		reason := ""
		if st.GetReason() != "" {
			reason = " (" + st.GetReason() + ")"
		}
		fmt.Fprintf(out, "Capture: %s%s, %s. Export it with: magrathea debug capture export <file>\n", end, reason,
			sizeText(st.GetSize()))
	default:
		fmt.Fprintln(out, "Capture: none")
	}
	if st.GetError() != "" {
		fmt.Fprintf(out, "  The last error of a write: %s\n", st.GetError())
	}
	switch {
	case !st.GetAllowed() && st.GetLocked():
		fmt.Fprintln(out, "  A new capture is forbidden by the admin (the client setting debug.capture, locked).")
	case !st.GetAllowed():
		fmt.Fprintln(out, "  A new capture is refused: the client setting debug.capture is deny.")
	}
}

// sizeText is a size in bytes, KiB or MiB.
func sizeText(n int64) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MiB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KiB", float64(n)/(1<<10))
	}
	return fmt.Sprintf("%d bytes", n)
}
