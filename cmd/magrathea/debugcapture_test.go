//go:build !magrathea_agent

package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
)

// TestCaptureText (plan 75 step e): the status of the capture for the CLI.
func TestCaptureText(t *testing.T) {
	now := time.Unix(1767225600, 0)
	for _, c := range []struct {
		st   *localv1.CaptureStatus
		want []string
	}{
		{&localv1.CaptureStatus{Allowed: true}, []string{"Capture: none"}},
		{&localv1.CaptureStatus{Allowed: true, Running: true, File: true, StartMs: now.Add(-time.Minute).UnixMilli(),
			UntilMs: now.Add(29 * time.Minute).UnixMilli(), Size: 2 << 20},
			[]string{"Capture: runs until", "2.0 MiB", "magrathea debug capture stop"}},
		{&localv1.CaptureStatus{Allowed: true, File: true, StartMs: now.Add(-time.Hour).UnixMilli(),
			EndMs: now.Add(-time.Minute).UnixMilli(), Reason: "stopped by the user", Size: 4096},
			[]string{"Capture: ended at", "stopped by the user", "4.0 KiB", "magrathea debug capture export <file>"}},
		{&localv1.CaptureStatus{Allowed: false, Locked: true}, []string{"Capture: none", "forbidden by the admin"}},
		{&localv1.CaptureStatus{Allowed: false}, []string{"debug.capture is deny"}},
		{&localv1.CaptureStatus{Allowed: true, File: true, EndMs: 1, Error: "no space left on device"},
			[]string{"no space left on device"}},
	} {
		var b strings.Builder
		captureText(&b, c.st)
		for _, w := range c.want {
			if !strings.Contains(b.String(), w) {
				t.Errorf("no %q in\n%s", w, b.String())
			}
		}
	}
}

// TestCaptureShow: the exported file as text, one line for each record; control characters of the data are escaped
// on a terminal.
func TestCaptureShow(t *testing.T) {
	var file bytes.Buffer
	zw := gzip.NewWriter(&file)
	for _, l := range []string{
		`{"t":"2026-01-01T00:00:00Z","kind":"header","data":{"agent_version":"0.59.0","platform":"linux/amd64"}}`,
		`{"t":"2026-01-01T00:00:01Z","kind":"log","data":{"src":"nebula","level":"DEBUG","line":"handshake \u001b[31m"}}`,
		`{"t":"2026-01-01T00:00:02Z","kind":"dns","data":{"name":"nas.home.internal","type":"A","path":"zone","rcode":"NOERROR","answers":1,"ms":0.2}}`,
		`{"t":"2026-01-01T00:00:03Z","kind":"event","data":{"event":"interface-changed","interface":"wlan0"}}`,
		`{"t":"2026-01-01T00:00:04Z","kind":"metrics","data":{"text":"# TYPE magrathea_agent_up gauge\nmagrathea_agent_up 1\n"}}`,
		`{"t":"2026-01-01T00:00:05Z","kind":"end","data":{"reason":"stopped by the user"}}`,
	} {
		_, _ = zw.Write([]byte(l + "\n"))
	}
	_ = zw.Close()
	var out strings.Builder
	if err := captureShow(&out, bytes.NewReader(file.Bytes()), "", true); err != nil {
		t.Fatal(err)
	}
	for _, w := range []string{"header", "0.59.0", "log nebula DEBUG handshake \\x1b[31m", "dns nas.home.internal A zone NOERROR",
		"event interface-changed wlan0", "end stopped by the user"} {
		if !strings.Contains(out.String(), w) {
			t.Errorf("no %q in\n%s", w, out.String())
		}
	}
	out.Reset()
	if err := captureShow(&out, bytes.NewReader(file.Bytes()), "dns", false); err != nil {
		t.Fatal(err)
	}
	if strings.Count(out.String(), "\n") != 1 || !strings.Contains(out.String(), "nas.home.internal") {
		t.Errorf("only the kind dns:\n%s", out.String())
	}
	// S-663: the summary names -kind metrics; -kind metrics prints the Prometheus text.
	if strings.Contains(out.String(), "magrathea_agent_up 1") {
		t.Errorf("the Prometheus text with -kind dns:\n%s", out.String())
	}
	out.Reset()
	if err := captureShow(&out, bytes.NewReader(file.Bytes()), "", false); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "metrics (the Prometheus text: -kind metrics shows it)") ||
		strings.Contains(out.String(), "magrathea_agent_up 1") {
		t.Errorf("the summary of the metrics:\n%s", out.String())
	}
	out.Reset()
	if err := captureShow(&out, bytes.NewReader(file.Bytes()), "metrics", true); err != nil {
		t.Fatal(err)
	}
	if want := "2026-01-01T00:00:04Z metrics\n# TYPE magrathea_agent_up gauge\nmagrathea_agent_up 1\n"; out.String() != want {
		t.Errorf("-kind metrics:\n%q\nwant\n%q", out.String(), want)
	}
}

type fakeExporter struct {
	data []byte
	err  error
}

func (f fakeExporter) ExportCapture(_ context.Context, w io.Writer) (int64, error) {
	n, _ := w.Write(f.data)
	return int64(n), f.err
}

// TestCaptureExport: the export writes a new file with the mode 0600 after the warning; it does not replace a file,
// and an error removes the half file.
func TestCaptureExport(t *testing.T) {
	path := filepath.Join(t.TempDir(), "capture.gz")
	var out, errb strings.Builder
	x := cmdIO{stdout: &out, stderr: &errb}
	if code := captureExport(x, fakeExporter{data: []byte("gzip")}, path); code != 0 {
		t.Fatalf("code %d: %s", code, errb.String())
	}
	if !strings.Contains(errb.String(), "names that this device looked up") {
		t.Errorf("no warning: %s", errb.String())
	}
	fi, err := os.Stat(path)
	if err != nil || (runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600) || fi.Size() != 4 {
		t.Fatalf("the file: %v %v", fi, err)
	}
	if code := captureExport(x, fakeExporter{data: []byte("other")}, path); code == 0 {
		t.Fatal("the export replaced a file")
	}
	other := filepath.Join(t.TempDir(), "half.gz")
	if code := captureExport(x, fakeExporter{data: []byte("ha"), err: errors.New("broken")}, other); code == 0 {
		t.Fatal("an error gave 0")
	}
	if _, err := os.Stat(other); !os.IsNotExist(err) {
		t.Fatalf("the half file stays: %v", err)
	}
}

// TestCaptureDash (S-658, SR-2026-12-29b): "-" uses the input and the output of the command, not of the process (the
// TUI palette gives its own): show - reads x.stdin, and export - refuses an output that is not a file or a pipe.
func TestCaptureDash(t *testing.T) {
	var file bytes.Buffer
	zw := gzip.NewWriter(&file)
	_, _ = zw.Write([]byte(`{"t":"2026-12-29T10:00:00Z","kind":"end","data":{"reason":"the end"}}` + "\n"))
	_ = zw.Close()
	var out, errb strings.Builder
	x := cmdIO{stdin: bytes.NewReader(file.Bytes()), stdout: &out, stderr: &errb}
	if code := captureShowFile(x, "-", ""); code != 0 || !strings.Contains(out.String(), "end the end") {
		t.Fatalf("show -: %d %q %q", code, out.String(), errb.String())
	}
	out.Reset()
	if code := captureExport(x, fakeExporter{data: []byte("gzip")}, "-"); code == 0 || out.Len() != 0 {
		t.Fatalf("export - into a buffer of the TUI: %d %q", code, out.String())
	}
}

// TestCaptureForShort: S-659: a time under 1 s (also 0) is refused before the CLI opens the socket; it does
// not start a capture of the default time.
func TestCaptureForShort(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "none.sock")
	for _, v := range []string{"0", "500ms", "1ns"} {
		var out, errb strings.Builder
		x := cmdIO{stdout: &out, stderr: &errb}
		code := captureMain(x, sock, []string{"start", "-for", v})
		if code != 2 || !strings.Contains(errb.String(), "at least 1s") {
			t.Fatalf("-for %s: %d %q", v, code, errb.String())
		}
	}
}
