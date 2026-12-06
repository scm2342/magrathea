//go:build !darwin

// Package keychain keeps secrets of Magrathea in the keychain of macOS (ADR-0080); other systems have none.
package keychain

import "errors"

// ErrNoKeychain: this system has no keychain of macOS.
var ErrNoKeychain = errors.New("keychain: only on macOS")

// Key is not available outside macOS.
func Key(string, string, int) ([]byte, error) { return nil, ErrNoKeychain }

// Delete is not available outside macOS.
func Delete(string, string) error { return ErrNoKeychain }
