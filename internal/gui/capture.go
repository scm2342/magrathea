package gui

// The local diagnostic capture (plan 75, ADR-0103) on "This device": start, stop, export (a download) and delete.

import (
	"bytes"
	"context"
	"net/http"
	"strconv"
	"time"

	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	"github.com/scm2342/magrathea/internal/admin"
)

// captureView is the section of "This device".
type captureView struct {
	Running, File       bool
	Allowed, Locked     bool
	Until, Start, Ended string
	Reason, Size, Error string
}

// localCapture reads the state of the capture; nil when this frontend has no capture (the Android app).
func (s *Server) localCapture(r *http.Request) *captureView {
	var st *localv1.CaptureStatus
	if err := s.local(r, func(ctx context.Context) (err error) { st, err = s.b.LocalCapture(ctx); return err }); err != nil {
		return nil
	}
	day := func(ms int64) string { return time.UnixMilli(ms).Local().Format(time.DateTime) }
	v := &captureView{Running: st.GetRunning(), File: st.GetFile(), Allowed: st.GetAllowed(), Locked: st.GetLocked(),
		Reason: st.GetReason(), Size: byteSize(st.GetSize()), Error: st.GetError()}
	if st.GetRunning() {
		v.Until, v.Start = day(st.GetUntilMs()), day(st.GetStartMs())
	} else if st.GetEndMs() > 1 {
		v.Ended = day(st.GetEndMs())
	}
	return v
}

// byteSize is a size in bytes, KiB or MiB.
func byteSize(n int64) string {
	switch {
	case n >= 1<<20:
		return strconv.FormatFloat(float64(n)/(1<<20), 'f', 1, 64) + " MiB"
	case n >= 1<<10:
		return strconv.FormatFloat(float64(n)/(1<<10), 'f', 1, 64) + " KiB"
	}
	return strconv.FormatInt(n, 10) + " bytes"
}

// localCapturePost starts, stops or deletes the capture.
func (s *Server) localCapturePost(w http.ResponseWriter, r *http.Request) {
	var notice string
	var err error
	switch r.PostFormValue("action") {
	case "start":
		d, perr := admin.ParseDuration(r.PostFormValue("for"))
		if perr != nil {
			fail(w, r, "/device", "Local diagnostic capture: the time "+r.PostFormValue("for"))
			return
		}
		err = s.local(r, func(ctx context.Context) error { _, err := s.b.StartLocalCapture(ctx, d); return err })
		notice = "Local diagnostic capture: started for " + d.String() + "."
	case "stop":
		err = s.local(r, func(ctx context.Context) error { _, err := s.b.StopLocalCapture(ctx); return err })
		notice = "Local diagnostic capture: stopped. Export the file, or delete it."
	case "delete":
		err = s.local(r, func(ctx context.Context) error { return s.b.DeleteLocalCapture(ctx) })
		notice = "Local diagnostic capture: the file is deleted."
	default:
		http.Error(w, "unknown action", http.StatusBadRequest)
		return
	}
	if err != nil {
		fail(w, r, "/device", "Local diagnostic capture: "+errText(err))
		return
	}
	redirect(w, r, "/device", notice)
}

// localCaptureExport sends the capture file as a download. The file is read completely first, so that an error
// gives a page and not half a file (at most 64 MiB).
func (s *Server) localCaptureExport(w http.ResponseWriter, r *http.Request) {
	// S-657: its own time of 10 minutes (Server.local has the short time of the other local calls), and not the
	// lock of the local calls: the other local actions do not wait for the export.
	var buf bytes.Buffer
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Minute)
	defer cancel()
	_, err := s.b.ExportLocalCapture(ctx, &buf)
	if err != nil {
		fail(w, r, "/device", "Local diagnostic capture: "+errText(err))
		return
	}
	name := "magrathea-capture-" + s.o.Now().UTC().Format("20060102-150405") + ".jsonl.gz"
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(buf.Bytes())
}
