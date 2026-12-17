//go:build !windows

package dpapi

import (
	"errors"
	"testing"
)

func TestUnsupported(t *testing.T) {
	if _, err := Protect([]byte{1}, "x"); !errors.Is(err, ErrUnsupported) {
		t.Fatal(err)
	}
	if _, err := Unprotect([]byte{1}, "x"); !errors.Is(err, ErrUnsupported) {
		t.Fatal(err)
	}
}
