//go:build !linux

package runner

import (
	"context"
	"errors"
	"io"
)

// Run is not there: the proxies of services run only on Linux (plan 61 §8).
func Run(context.Context, io.Reader, Options) error { return errors.ErrUnsupported }

// Supervise is not there: the proxies of services run only on Linux (plan 61 §8).
func Supervise(context.Context, SuperviseOptions) error { return errors.ErrUnsupported }
