package hooks

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// DefaultDir is the hook directory.
const DefaultDir = "/etc/magrathea/hooks.d"

// DefaultTimeout is the longest run of one hook.
const DefaultTimeout = 30 * time.Second

// nameRE are the names of the files that run (the rule of run-parts): no editor copies, no package backups.
var nameRE = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// maxOutput is the part of the output of a hook in the log.
const maxOutput = 2048

// Runner runs the hooks of a directory for one event.
type Runner struct {
	Dir     string
	Timeout time.Duration
	Log     *slog.Logger
	rootUID uint32 // the owner that the checks require (0; tests: the user of the test)
	// trustAbove: the directories above this path are not checked (tests only; empty: all up to /).
	trustAbove string
	skipped    map[string]bool // the names that do not run, logged once (S-250)
}

// Run runs each hook of the directory for the event, one after the other, in the order of the names. A hook that
// fails or runs too long does not stop the next one.
func (r *Runner) Run(ctx context.Context, ev Event) {
	paths, err := r.hooks()
	if err != nil {
		r.Log.Warn("hooks: the hook directory not used", "dir", r.Dir, "error", err)
		return
	}
	in, err := json.Marshal(ev)
	if err != nil {
		r.Log.Error("hooks: the event", "error", err)
		return
	}
	for _, p := range paths {
		if err := r.check(p); err != nil {
			r.Log.Warn("hooks: a hook not run", "hook", p, "error", err)
			continue
		}
		r.run(ctx, p, ev.Event, in)
	}
}

// hooks returns the files of the directory with a name of run-parts, in the order of the names; an error when the
// directory itself fails the checks. No directory: no hooks.
// The directory is resolved first (S-245, SR-2026-12-10): the checks go up the real path, and the hooks run from it.
func (r *Runner) hooks() ([]string, error) {
	dir, err := filepath.EvalSymlinks(r.Dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	if err := r.checkDirs(dir); err != nil {
		return nil, err
	}
	var out []string
	for _, e := range entries {
		switch {
		case e.IsDir():
		case nameRE.MatchString(e.Name()):
			out = append(out, filepath.Join(dir, e.Name()))
		case !r.skipped[e.Name()]: // S-250 (SR-2026-12-10): the host admin sees why a file does not run
			if r.skipped == nil {
				r.skipped = map[string]bool{}
			}
			r.skipped[e.Name()] = true
			r.Log.Warn("hooks: a file not run: the name has a character other than letters, digits, - and _",
				"file", filepath.Join(dir, e.Name()))
		}
	}
	slices.Sort(out)
	return out, nil
}

// check: the hook is a regular file of root that root can run, and that the group and the others can not write; the
// same for each directory above it (else another user could replace it).
func (r *Runner) check(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return errors.New("not a regular file (a link is not permitted)")
	}
	if err := r.checkInfo(path, fi); err != nil {
		return err
	}
	if fi.Mode().Perm()&0o100 == 0 {
		return errors.New("root can not run it (chmod u+x)")
	}
	return r.checkDirs(filepath.Dir(path))
}

func (r *Runner) checkInfo(path string, fi os.FileInfo) error {
	uid, ok := owner(fi)
	if !ok {
		return errors.New("the owner is not known on this platform")
	}
	if uid != r.rootUID {
		return fmt.Errorf("the owner is the user %d, not root", uid)
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s: the group or the others can write it (mode %s)", path, fi.Mode().Perm())
	}
	return nil
}

// checkDirs checks the real path of dir (no links: S-245) and each directory above it.
func (r *Runner) checkDirs(dir string) error {
	dir, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	if dir, err = filepath.EvalSymlinks(dir); err != nil {
		return err
	}
	trust := r.trustAbove
	if trust != "" {
		if t, err := filepath.EvalSymlinks(trust); err == nil {
			trust = t
		}
	}
	for {
		if trust != "" && (dir == trust || !strings.HasPrefix(dir, trust)) {
			return nil
		}
		fi, err := os.Stat(dir)
		if err != nil {
			return err
		}
		if err := r.checkInfo(dir, fi); err != nil {
			return fmt.Errorf("the directory %s: %w", dir, err)
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return nil
		}
		dir = parent
	}
}

// run runs one hook with the event in argv[1], the JSON on stdin and a clean environment.
func (r *Runner) run(ctx context.Context, path, event string, in []byte) {
	timeout := r.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, event)
	cmd.Stdin = bytes.NewReader(in)
	path0 := os.Getenv("PATH")
	if path0 == "" {
		path0 = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
	}
	cmd.Env = []string{"PATH=" + path0, "MAGRATHEA_HOOK_VERSION=" + strconv.Itoa(Version)}
	out := &capped{max: maxOutput + 1} // the log has maxOutput bytes (S-247: not all output of a hook in memory)
	cmd.Stdout, cmd.Stderr = out, out
	processGroup(cmd) // the timeout ends the children of the hook too
	cmd.WaitDelay = 2 * time.Second
	start := time.Now()
	err := cmd.Run()
	text := out.String()
	if len(text) > maxOutput {
		text = text[:maxOutput] + "…"
	}
	attrs := []any{"hook", path, "event", event, "duration", time.Since(start).Round(time.Millisecond).String()}
	if text != "" {
		attrs = append(attrs, "output", strings.TrimSpace(text))
	}
	switch {
	case ctx.Err() == context.DeadlineExceeded:
		r.Log.Warn("hooks: a hook ran longer than the timeout and was stopped", append(attrs, "timeout", timeout.String())...)
	case err != nil:
		r.Log.Warn("hooks: a hook failed", append(attrs, "error", err)...)
	default:
		r.Log.Info("hooks: a hook ran", attrs...)
	}
}

// capped keeps the first max bytes of the output of a hook and drops the rest.
type capped struct {
	bytes.Buffer
	max int
}

func (c *capped) Write(p []byte) (int, error) {
	if room := c.max - c.Len(); room > 0 {
		c.Buffer.Write(p[:min(len(p), room)])
	}
	return len(p), nil
}

