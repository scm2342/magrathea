package dpapi

import (
	"errors"
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

// entropy returns the additional entropy of the name.
func entropy(name string) []byte { return []byte("magrathea/v1/" + name) }

const flags = windows.CRYPTPROTECT_LOCAL_MACHINE | windows.CRYPTPROTECT_UI_FORBIDDEN

func blob(b []byte) *windows.DataBlob {
	return &windows.DataBlob{Size: uint32(len(b)), Data: unsafe.SliceData(b)}
}

// out copies the output of DPAPI, clears it and frees it.
func out(o windows.DataBlob) []byte {
	if o.Data == nil {
		return nil
	}
	s := unsafe.Slice(o.Data, o.Size)
	b := append([]byte(nil), s...)
	clear(s)
	_, _ = windows.LocalFree(windows.Handle(unsafe.Pointer(o.Data)))
	return b
}

// Protect encrypts data in the scope of the machine, bound to name.
func Protect(data []byte, name string) ([]byte, error) {
	if len(data) == 0 {
		return nil, errors.New("dpapi: no data")
	}
	var o windows.DataBlob
	if err := windows.CryptProtectData(blob(data), nil, blob(entropy(name)), 0, nil, flags, &o); err != nil {
		return nil, fmt.Errorf("dpapi: protect %s: %w", name, err)
	}
	return out(o), nil
}

// Unprotect decrypts a blob of Protect with the same name.
func Unprotect(b []byte, name string) ([]byte, error) {
	if len(b) == 0 {
		return nil, errors.New("dpapi: an empty blob")
	}
	var o windows.DataBlob
	if err := windows.CryptUnprotectData(blob(b), nil, blob(entropy(name)), 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN,
		&o); err != nil {
		return nil, fmt.Errorf("dpapi: unprotect %s: %w", name, err)
	}
	return out(o), nil
}
