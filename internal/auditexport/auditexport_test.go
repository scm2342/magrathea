package auditexport

import (
	"bufio"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/scm2342/magrathea/internal/auditchain"
	"github.com/scm2342/magrathea/internal/store"
)

func event(seq uint64, action string) auditchain.Linked {
	return auditchain.Linked{Event: auditchain.Event{ID: "aud_" + strconv.FormatUint(seq, 10),
		TimeMs: time.Date(2026, 11, 28, 3, 0, 0, 123e6, time.UTC).UnixMilli(), NodeID: "nod_1", Actor: `usr_"a"`,
		Action: action, Target: "ses_]x", Details: []byte(`{"ip":"192.0.2.7"}`)}, Seq: seq, Prev: []byte{1, 2}, Hash: []byte{0xab}}
}

// TestFormat: one RFC 5424 message: facility 13 (log audit), the severity from the action, the structured data with
// the place in the hash chain (escaped), the details as the message (UTF-8 with the BOM).
func TestFormat(t *testing.T) {
	got := string(Format(event(7, "login"), "n1"))
	want := "<109>1 2026-11-28T03:00:00.123Z n1 magrathea - login [audit@32473 id=\"aud_7\" seq=\"7\" node=\"nod_1\" " +
		"actor=\"usr_\\\"a\\\"\" target=\"ses_\\]x\" prev=\"0102\" hash=\"ab\"] \ufeff{\"ip\":\"192.0.2.7\"}"
	if got != want {
		t.Errorf("\n got %q\nwant %q", got, want)
	}
	for action, pri := range map[string]string{"login.failed": "<108>", "alert.break_glass": "<105>",
		"a very long action name with spaces in it": "<109>"} {
		m := string(Format(event(1, action), "n1"))
		if !strings.HasPrefix(m, pri) {
			t.Errorf("%s: %s", action, m)
		}
		if msgid := strings.Fields(m)[5]; len(msgid) > 32 || strings.ContainsAny(msgid, " ") {
			t.Errorf("MSGID %q", msgid)
		}
	}
}

// TestTargets: only TLS to another host; plain TCP and UDP only on the loopback (the audit log must not go
// unencrypted over a network).
func TestTargets(t *testing.T) {
	for target, ok := range map[string]bool{
		"tls://siem.example.org:6514": true, "tcp://127.0.0.1:514": true, "udp://[::1]:514": true,
		"unix:///dev/log": true, "tcp://192.0.2.1:514": false, "udp://siem:514": false, "http://x": false,
		"tls://siem.example.org": false, "": false,
	} {
		if _, err := NewSyslog(target, "n1"); (err == nil) != ok {
			t.Errorf("%q: %v", target, err)
		}
	}
}

// TestSyslogTCP: octet counting (RFC 6587, as RFC 5425 for TLS); after a lost connection, the next Send connects
// again.
func TestSyslogTCP(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	got := make(chan string, 10)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				r := bufio.NewReader(c)
				for {
					n, err := r.ReadString(' ')
					if err != nil {
						return
					}
					size, _ := strconv.Atoi(strings.TrimSpace(n))
					b := make([]byte, size)
					if _, err := io.ReadFull(r, b); err != nil {
						return
					}
					got <- string(b)
					if strings.Contains(string(b), "drop") {
						c.Close()
						return
					}
				}
			}()
		}
	}()
	s, err := NewSyslog("tcp://"+l.Addr().String(), "n1")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	for _, batch := range [][]auditchain.Linked{{event(1, "login"), event(2, "drop")}, {event(3, "logout")}} {
		for try := 0; ; try++ {
			if err := s.Send(ctx, batch); err == nil {
				break
			} else if try > 50 {
				t.Fatal(err)
			}
			time.Sleep(20 * time.Millisecond)
		}
		time.Sleep(100 * time.Millisecond) // the receiver closes the connection after "drop"
	}
	var actions []string
	timeout := time.After(5 * time.Second)
	for len(actions) < 3 {
		select {
		case m := <-got:
			if a := strings.Fields(m)[5]; !contains(actions, a) {
				actions = append(actions, a)
			}
		case <-timeout:
			t.Fatalf("received %v", actions)
		}
	}
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

type fakeSink struct {
	name string
	got  []uint64
	fail bool
}

func (f *fakeSink) Name() string { return f.name }
func (f *fakeSink) Send(_ context.Context, events []auditchain.Linked) error {
	if f.fail {
		return errors.New("down")
	}
	for _, e := range events {
		f.got = append(f.got, e.Seq)
	}
	return nil
}
func (f *fakeSink) Close() error { return nil }

// TestExporter: each sink has its own cursor in the local database; a failed send keeps the cursor (the events
// go again); a new sink starts at the first event.
func TestExporter(t *testing.T) {
	ctx := context.Background()
	local, err := store.Open(ctx, filepath.Join(t.TempDir(), "local.db"), store.KindLocal)
	if err != nil {
		t.Fatal(err)
	}
	defer local.Close()
	var all []auditchain.Linked
	for i := uint64(1); i <= 5; i++ {
		all = append(all, event(i, "login"))
	}
	source := func(_ context.Context, after uint64, limit int) ([]auditchain.Linked, error) {
		var out []auditchain.Linked
		for _, e := range all {
			if e.Seq > after && len(out) < limit {
				out = append(out, e)
			}
		}
		return out, nil
	}
	a, b := &fakeSink{name: "syslog a"}, &fakeSink{name: "otlp b", fail: true}
	x := &Exporter{Local: local, Events: source, Batch: 3, Log: slog.New(slog.DiscardHandler)}
	x.Round(ctx, []Sink{a, b})
	x.Round(ctx, []Sink{a, b})
	if len(a.got) != 5 || a.got[4] != 5 || len(b.got) != 0 {
		t.Fatalf("a %v, b %v", a.got, b.got)
	}
	b.fail = false
	all = append(all, event(6, "logout"))
	x.Round(ctx, []Sink{a, b})
	if len(a.got) != 6 || len(b.got) != 3 || b.got[0] != 1 {
		t.Fatalf("a %v, b %v", a.got, b.got)
	}
	// A new exporter (a restart): the cursors stay.
	x = &Exporter{Local: local, Events: source, Batch: 3, Log: slog.New(slog.DiscardHandler)}
	x.Round(ctx, []Sink{a, b})
	if len(a.got) != 6 || len(b.got) != 6 {
		t.Fatalf("after a restart: a %v, b %v", a.got, b.got)
	}
}
