package main

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"
)

// TestDeadlineWaitsForPerson (plan 67 B2, CLI-01, CLI-02): the time of a question to a person does not count. A slow
// answer does not end the deadline; after the answer the call has its full time again; without a question the
// deadline ends as a deadline.
func TestDeadlineWaitsForPerson(t *testing.T) {
	ctx, cancel := deadline(80 * time.Millisecond)
	defer cancel()
	done := asking()
	time.Sleep(200 * time.Millisecond) // the person reads the review
	done()
	if err := ctx.Err(); err != nil {
		t.Fatalf("the deadline ended while the person answered: %v", err)
	}
	time.Sleep(40 * time.Millisecond)
	if err := ctx.Err(); err != nil {
		t.Fatalf("no full time after the answer: %v", err)
	}
	select {
	case <-ctx.Done():
	case <-time.After(time.Second):
		t.Fatal("the deadline does not end")
	}
	if !errors.Is(ctx.Err(), context.DeadlineExceeded) {
		t.Fatalf("err %v", ctx.Err())
	}
	// A context made from it ends with it, as a deadline.
	ctx2, cancel2 := deadline(30 * time.Millisecond)
	defer cancel2()
	child, cancelChild := context.WithCancel(ctx2)
	defer cancelChild()
	<-child.Done()
	if !errors.Is(child.Err(), context.DeadlineExceeded) {
		t.Fatalf("child err %v", child.Err())
	}
}

// TestAskingReader: a read of the input is a question to a person.
func TestAskingReader(t *testing.T) {
	ctx, cancel := deadline(50 * time.Millisecond)
	defer cancel()
	r := askingReader{slowReader{strings.NewReader("y\n"), 150 * time.Millisecond}}
	if line, _ := askLine(r); line != "y\n" {
		t.Fatalf("line %q", line)
	}
	if err := ctx.Err(); err != nil {
		t.Fatalf("the deadline ended during the read: %v", err)
	}
	if !strings.Contains(deadlineText(context.DeadlineExceeded), "magrathea status") {
		t.Fatal("the text of an ended deadline has no next step")
	}
}

type slowReader struct {
	r io.Reader
	d time.Duration
}

func (s slowReader) Read(p []byte) (int, error) {
	time.Sleep(s.d)
	return s.r.Read(p)
}
