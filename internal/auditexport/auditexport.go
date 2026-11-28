// Package auditexport exports the audit events of a server node (F22, F36 of the security review; plans/11,
// plans/12): to syslog (RFC 5424) and to OTLP. Each node exports only its own events, after the state machine put
// them into the hash chain (with their number and hash), so that the receiver can check the chain too. Each sink
// has a cursor in the local database: an event that a sink did not take goes again (at least once).
package auditexport

import (
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"log/slog"
	"strconv"
	"strings"
	"time"

	"github.com/scm2342/magrathea/internal/auditchain"
)

// Sink takes audit events.
type Sink interface {
	// Name is the key of the cursor: a new target starts at the first event.
	Name() string
	Send(ctx context.Context, events []auditchain.Linked) error
	Close() error
}

// Exporter sends the events of the node to the sinks.
type Exporter struct {
	Local *sql.DB // the local database (table local_audit_export)
	// Events returns up to limit events of this node after the number after, in their order.
	Events func(ctx context.Context, after uint64, limit int) ([]auditchain.Linked, error)
	Batch  int // events for each sink and round; 0: 500
	Log    *slog.Logger
	// Sent, when set, counts the events (ok) and the failed sends (!ok) of a sink.
	Sent func(sink string, n int, ok bool)
}

// Round sends the next batch of events to each sink.
func (x *Exporter) Round(ctx context.Context, sinks []Sink) {
	batch := x.Batch
	if batch <= 0 {
		batch = 500
	}
	for _, s := range sinks {
		n, err := x.round(ctx, s, batch)
		if x.Sent != nil && (n > 0 || err != nil) {
			x.Sent(s.Name(), n, err == nil)
		}
		if err != nil && ctx.Err() == nil {
			x.Log.Warn("audit export", "sink", s.Name(), "error", err)
		}
	}
}

func (x *Exporter) round(ctx context.Context, s Sink, batch int) (int, error) {
	var cursor uint64
	err := x.Local.QueryRowContext(ctx, `SELECT seq FROM local_audit_export WHERE sink = ?`, s.Name()).Scan(&cursor)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return 0, err
	}
	events, err := x.Events(ctx, cursor, batch)
	if err != nil || len(events) == 0 {
		return 0, err
	}
	if err := s.Send(ctx, events); err != nil {
		return 0, err
	}
	_, err = x.Local.ExecContext(ctx, `INSERT INTO local_audit_export VALUES (?, ?)
		ON CONFLICT (sink) DO UPDATE SET seq = excluded.seq`, s.Name(), events[len(events)-1].Seq)
	return len(events), err
}

// Format returns one syslog message (RFC 5424) of an event: facility 13 (log audit); the severity alert (1) for
// the actions alert.*, warning (4) for *.failed, else notice (5); MSGID the action; the structured data audit@32473
// (the enterprise number of the examples of RFC 5612: Magrathea has none) with the ID, the place in the chain, the
// node, the actor and the target; the message the details (JSON), in UTF-8 with the BOM.
func Format(e auditchain.Linked, hostname string) []byte {
	severity := 5
	switch {
	case strings.HasPrefix(e.Action, "alert."):
		severity = 1
	case strings.HasSuffix(e.Action, ".failed"):
		severity = 4
	}
	var b strings.Builder
	b.WriteString("<" + strconv.Itoa(13*8+severity) + ">1 ")
	b.WriteString(time.UnixMilli(e.TimeMs).UTC().Format("2006-01-02T15:04:05.000Z") + " ")
	b.WriteString(header(hostname, 255) + " magrathea - " + header(e.Action, 32) + " [audit@32473")
	for _, p := range [][2]string{{"id", e.ID}, {"seq", strconv.FormatUint(e.Seq, 10)}, {"node", e.NodeID},
		{"actor", e.Actor}, {"target", e.Target}, {"prev", hex.EncodeToString(e.Prev)}, {"hash", hex.EncodeToString(e.Hash)}} {
		b.WriteString(" " + p[0] + `="` + paramEscaper.Replace(p[1]) + `"`)
	}
	b.WriteString("]")
	if len(e.Details) > 0 {
		b.WriteString(" \ufeff")
		b.Write(e.Details)
	}
	return []byte(b.String())
}

var paramEscaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`, `]`, `\]`)

// header returns a header field of RFC 5424: printable US-ASCII without space, at most max characters; "-" when
// empty.
func header(s string, max int) string {
	out := []byte{}
	for i := 0; i < len(s) && len(out) < max; i++ {
		if c := s[i]; c > 32 && c < 127 {
			out = append(out, c)
		} else {
			out = append(out, '_')
		}
	}
	if len(out) == 0 {
		return "-"
	}
	return string(out)
}
