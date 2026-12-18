//go:build !linux

package wgbridge

import (
	"context"
	"errors"
)

// Run is not there: a WireGuard bridge runs only on Linux (plan 58).
func Run(context.Context, Options) error { return errors.ErrUnsupported }

// Supervise is not there: a WireGuard bridge runs only on Linux (plan 58).
func Supervise(context.Context, SuperviseOptions) error { return errors.ErrUnsupported }
