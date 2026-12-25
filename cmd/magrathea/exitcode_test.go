package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/scm2342/magrathea/internal/errtext"
)

// Plan 67 B24, question 577: one table of exit codes; exitCode is the only map from an error to a code.
func TestExitCodeOfErrors(t *testing.T) {
	for _, c := range []struct {
		name string
		err  error
		want int
	}{
		{"nil", nil, 0},
		{"local", errors.New("no such file"), 1},
		{"invalid", connect.NewError(connect.CodeInvalidArgument, errors.New("bad name")), 1},
		{"not found", connect.NewError(connect.CodeNotFound, errors.New("no user bob")), 1},
		{"role", connect.NewError(connect.CodePermissionDenied, errors.New("the user has no role for this")), 4},
		{"step-up", fmt.Errorf("admin: %w", connect.NewError(connect.CodePermissionDenied, errors.New("step-up necessary"))), 4},
		{"login", connect.NewError(connect.CodeUnauthenticated, errors.New("no session")), 4},
		// S-537: the state machine refuses a change set with FailedPrecondition (also a conflict): 1.
		{"change set refused", connect.NewError(connect.CodeFailedPrecondition,
			errors.New("approval 0: risk high needs a step-up (magrathea login -step-up)")), 1},
		{"no server", connect.NewError(connect.CodeUnavailable, errors.New("all nodes")), 5},
		{"deadline", fmt.Errorf("list: %w", context.DeadlineExceeded), 5},
		{"joined", errors.Join(errors.New("node a"), connect.NewError(connect.CodeUnavailable, errors.New("down"))), 5},
		{"agent", errtext.Agent(connect.NewError(connect.CodeUnavailable, errors.New("dial unix"))), 1},
		{"socket", socketErr("/run/x.sock", errors.New("connection refused")), 1},
	} {
		if got := exitCode(c.err); got != c.want {
			t.Errorf("%s: exitCode = %d, want %d", c.name, got, c.want)
		}
	}
}

// The table of doc/frontends.md is the table of the code.
func TestExitCodeDoc(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "doc", "frontends.md"))
	if err != nil {
		t.Fatal(err)
	}
	_, after, ok := strings.Cut(string(b), "### Exit codes")
	if !ok {
		t.Fatal("doc/frontends.md has no section \"Exit codes\"")
	}
	row := regexp.MustCompile(`(?m)^\| ([0-9]+) \| ([^|]+) \|`)
	rows := row.FindAllStringSubmatch(after, -1)
	if len(rows) < len(exitCodes) {
		t.Fatalf("doc/frontends.md: %d rows of exit codes, want %d", len(rows), len(exitCodes))
	}
	for i, e := range exitCodes {
		n, _ := strconv.Atoi(rows[i][1])
		if n != e.code || strings.TrimSpace(rows[i][2]) != e.meaning {
			t.Errorf("doc/frontends.md row %d: %s %q, want %d %q", i, rows[i][1], strings.TrimSpace(rows[i][2]),
				e.code, e.meaning)
		}
	}
}

// No command returns a code of the table as a literal, and no command returns 1 after it printed an error: each uses
// exitCode (or a constant of the table).
func TestExitCodeOnePlace(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	literal := regexp.MustCompile(`\breturn [3-5]\b`)
	afterErr := regexp.MustCompile(`Fprint.*\berr\b`)
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") || f == "exitcode.go" || strings.HasPrefix(f, "tray") ||
			strings.HasPrefix(f, "nmplugin") || strings.HasPrefix(f, "scm_") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(string(b), "\n")
		for i, l := range lines {
			s := strings.TrimSpace(l)
			if literal.MatchString(s) && !strings.HasPrefix(s, "//") {
				t.Errorf("%s:%d: %s: use a constant of exitcode.go", f, i+1, s)
			}
			if s == "return 1" && i > 0 && afterErr.MatchString(lines[i-1]) {
				t.Errorf("%s:%d: return 1 after an error: return exitCode(err)", f, i+1)
			}
		}
	}
}
