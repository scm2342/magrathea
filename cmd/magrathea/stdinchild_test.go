package main

import (
	"bytes"
	"io"
	"log/slog"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// stdinChildEnv makes the test binary a child that ends at the end of its input (TestStdinChild).
const stdinChildEnv = "MAGRATHEA_TEST_STDIN_CHILD"

func init() {
	switch os.Getenv(stdinChildEnv) {
	case "eof":
		_, _ = io.Copy(io.Discard, os.Stdin)
		os.Stdout.WriteString("stopped at the end of the input\n")
		os.Exit(0)
	case "stuck":
		os.Stdout.WriteString("stuck\n")
		time.Sleep(time.Hour)
	}
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}
func (s *syncBuffer) String() string { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

// TestStdinChild: the service of Windows stops its child through the end of the input (plan 52 §4), and kills a child
// that does not stop.
func TestStdinChild(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"eof", "stuck"} {
		t.Run(mode, func(t *testing.T) {
			out := &syncBuffer{}
			c := &stdinChild{path: self, args: []string{"-test.run=^$"}, env: append(os.Environ(), stdinChildEnv+"="+mode),
				out: out, log: slog.New(slog.NewTextHandler(io.Discard, nil)), grace: 2 * time.Second}
			c.ensure(true)
			if !c.running() {
				t.Fatal("the child does not run")
			}
			c.ensure(true) // runs already: no second child
			deadline := time.Now().Add(10 * time.Second)
			for !strings.Contains(out.String(), "stuck") && mode == "stuck" && time.Now().Before(deadline) {
				time.Sleep(10 * time.Millisecond)
			}
			start := time.Now()
			c.ensure(false)
			if c.running() {
				t.Fatal("the child runs after the stop")
			}
			took := time.Since(start)
			switch mode {
			case "eof":
				if !strings.Contains(out.String(), "stopped at the end of the input") || took >= 2*time.Second {
					t.Errorf("the child did not stop at the end of the input (%v): %q", took, out.String())
				}
			case "stuck":
				if took < 2*time.Second {
					t.Errorf("the stuck child ended before the grace time (%v)", took)
				}
			}
		})
	}
}
