package svcstop

import (
	"context"
	"testing"
	"time"
)

func TestRequest(t *testing.T) {
	ctx, cancel := NotifyContext(context.Background())
	defer cancel()
	select {
	case <-ctx.Done():
		t.Fatal("the context ended before the request")
	default:
	}
	Request()
	Request() // a second request does nothing
	select {
	case <-ctx.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("the context did not end after the request")
	}
	select {
	case <-Requested():
	default:
		t.Fatal("Requested is not closed")
	}
	// A context after the request ends at once.
	ctx2, cancel2 := NotifyContext(context.Background())
	defer cancel2()
	select {
	case <-ctx2.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("a new context did not end after the request")
	}
}
