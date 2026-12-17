// Package svcstop carries a stop request to the code that else stops on SIGTERM. Windows has no SIGTERM: the service
// control manager (SCM) stops a service through its handler, and the service `Magrathea` stops its Nebula child
// through the end of the standard input of the child (plan 52 §4). Both call Request.
package svcstop

import (
	"context"
	"os"
	"os/signal"
	"sync"
	"syscall"
)

var (
	once sync.Once
	ch   = make(chan struct{})
)

// Request asks the process to stop. A second call does nothing.
func Request() { once.Do(func() { close(ch) }) }

// Requested is closed after Request.
func Requested() <-chan struct{} { return ch }

// NotifyContext is signal.NotifyContext with os.Interrupt and SIGTERM, and it also ends after Request.
func NotifyContext(parent context.Context) (context.Context, context.CancelFunc) {
	ctx, cancel := signal.NotifyContext(parent, os.Interrupt, syscall.SIGTERM)
	go func() {
		select {
		case <-ch:
			cancel()
		case <-ctx.Done():
		}
	}()
	return ctx, cancel
}
