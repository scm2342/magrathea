// Package runstate is the state of the processes of a supervisor on a host (S-430, SR-2026-12-18): the supervisor of
// the WireGuard bridges and the supervisor of the service proxies write the file supervisor.json into their runtime
// directory; the agent (or a server node) reads it and reports the state of each bridge and each proxy. Thus an admin
// sees a bridge or a proxy that does not run, without the log of the host.
package runstate

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/scm2342/magrathea/internal/generation"
)

// FileName is the name of the file of a supervisor in its runtime directory.
const FileName = "supervisor.json"

// The states of a process.
const (
	Runs    = "runs"    // the process runs
	Stopped = "stopped" // the process does not run on purpose (the reason says why)
	Fails   = "fails"   // the process stopped with an error; the supervisor starts it again
	Starts  = "starts"  // the supervisor did not start the process yet
)

// WriteEvery is the time between two writes of the file without a change; Fresh is the age of a file whose
// supervisor still runs.
const (
	WriteEvery = 30 * time.Second
	Fresh      = 2 * time.Minute
)

// Stable is the time after which a process that failed before counts as running again.
const Stable = time.Minute

// maxSize limits the file (the bridges and the services of one host).
const maxSize = 256 << 10

// File is the file of a supervisor.
type File struct {
	TimeMs int64 `json:"time_ms"`
	// Reason is set when the supervisor runs no process on purpose (for example the user disconnected the device, or
	// the firewall mode of the host is not managed).
	Reason string          `json:"reason,omitempty"`
	Units  map[string]Unit `json:"units"`
}

// Unit is the state of the process of one bridge or one service.
type Unit struct {
	Running bool  `json:"running"`
	SinceMs int64 `json:"since_ms,omitempty"` // the start of the process, or of the failure
	// Exits counts the failures since the process ran for Stable; Code is the last exit code.
	Exits int    `json:"exits,omitempty"`
	Code  int    `json:"code,omitempty"`
	Error string `json:"error,omitempty"` // the error of the last start
}

// Write writes the file atomically (mode 0640: the group of the unit, the agent, reads it).
func Write(dir string, f *File) error {
	b, err := json.Marshal(f)
	if err != nil {
		return err
	}
	return generation.WriteFileAtomic(filepath.Join(dir, FileName), b, 0o640)
}

// Read reads the file in dir. A file that does not exist is fs.ErrNotExist.
func Read(dir string) (*File, error) {
	fh, err := os.Open(filepath.Join(dir, FileName))
	if err != nil {
		return nil, err
	}
	defer fh.Close()
	f := &File{}
	if err := json.NewDecoder(io.LimitReader(fh, maxSize)).Decode(f); err != nil {
		return nil, err
	}
	return f, nil
}

// State returns the state of the process of id and the reason, from the file in dir. unit names the unit for the
// texts (for example magrathea-wgbridge). The reason has no time and no count: a report changes only with the state.
func State(dir, unit, id string, now time.Time) (state, reason string) {
	f, err := Read(dir)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return Stopped, "the unit " + unit + " does not run"
	case err != nil:
		return Stopped, "the status of the unit " + unit + " can not be read"
	case now.Sub(time.UnixMilli(f.TimeMs)).Abs() > Fresh:
		return Stopped, "the unit " + unit + " does not run (its status is old)"
	case f.Reason != "":
		return Stopped, f.Reason
	}
	u, ok := f.Units[id]
	switch {
	case !ok:
		return Starts, ""
	case u.Running && (u.Exits == 0 || now.Sub(time.UnixMilli(u.SinceMs)) >= Stable):
		return Runs, ""
	case u.Error != "":
		return Fails, "the start fails: " + u.Error + " (the log of the unit " + unit + ")"
	}
	return Fails, fmt.Sprintf("the process stops with the exit code %d (the log of the unit %s)", u.Code, unit)
}

// Tracker keeps the File of a supervisor and writes it when it changed, or after WriteEvery.
type Tracker struct {
	Dir     string // "": no file
	f       File
	written string
	at      time.Time
}

// SetReason sets the reason why no process runs ("": the processes run).
func (t *Tracker) SetReason(r string) { t.f.Reason = r }

// Started records the start of the process of id.
func (t *Tracker) Started(id string, now time.Time) {
	u := t.unit(id)
	u.Running, u.SinceMs, u.Error = true, now.UnixMilli(), ""
	t.f.Units[id] = u
}

// Exited records the end of the process of id with its exit code. A process that ran for Stable starts a new count.
func (t *Tracker) Exited(id string, code int, now time.Time) {
	u := t.unit(id)
	if u.Running && now.Sub(time.UnixMilli(u.SinceMs)) >= Stable {
		u.Exits = 0
	}
	u.Running, u.SinceMs, u.Code, u.Exits = false, now.UnixMilli(), code, u.Exits+1
	t.f.Units[id] = u
}

// Failed records a start that failed.
func (t *Tracker) Failed(id string, err error, now time.Time) {
	u := t.unit(id)
	u.Running, u.SinceMs, u.Error, u.Exits = false, now.UnixMilli(), err.Error(), u.Exits+1
	t.f.Units[id] = u
}

// Gone removes id (its process stopped because its configuration is gone).
func (t *Tracker) Gone(id string) { delete(t.f.Units, id) }

func (t *Tracker) unit(id string) Unit {
	if t.f.Units == nil {
		t.f.Units = map[string]Unit{}
	}
	return t.f.Units[id]
}

// Flush writes the file when its content changed or after WriteEvery.
func (t *Tracker) Flush(now time.Time) error {
	if t.Dir == "" {
		return nil
	}
	if t.f.Units == nil {
		t.f.Units = map[string]Unit{}
	}
	t.f.TimeMs = 0
	b, err := json.Marshal(t.f)
	if err != nil {
		return err
	}
	if string(b) == t.written && now.Sub(t.at) < WriteEvery {
		return nil
	}
	t.f.TimeMs = now.UnixMilli()
	if err := Write(t.Dir, &t.f); err != nil {
		return err
	}
	t.written, t.at = string(b), now
	return nil
}
