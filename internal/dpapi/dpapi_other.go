//go:build !windows

package dpapi

// Protect is not available outside Windows.
func Protect([]byte, string) ([]byte, error) { return nil, ErrUnsupported }

// Unprotect is not available outside Windows.
func Unprotect([]byte, string) ([]byte, error) { return nil, ErrUnsupported }
