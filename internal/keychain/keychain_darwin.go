//go:build darwin

// Package keychain keeps secrets of Magrathea in the keychain of macOS (ADR-0080): the Security framework through
// purego (no cgo). As root, the items are in the system keychain. No command uses it now (ADR-0081): it waits for a
// binary with a Developer ID, whose identity stays the same across updates.
package keychain

import (
	"crypto/rand"
	"errors"
	"fmt"
	"sync"
	"unsafe"

	"github.com/ebitengine/purego"
)

type cfRef uintptr

const (
	errSecItemNotFound = -25300
	cfUTF8             = 0x08000100
)

var (
	loadOnce sync.Once
	loadErr  error

	cfStringCreate func(alloc cfRef, s string, enc uint32) cfRef
	cfDataCreate   func(alloc cfRef, b *byte, n int) cfRef
	cfDataLen      func(d cfRef) int
	cfDataPtr      func(d cfRef) *byte
	cfDictCreate   func(alloc cfRef, keys, values *cfRef, n int, kcb, vcb uintptr) cfRef
	cfRelease      func(r cfRef)
	secItemAdd     func(attrs cfRef, result *cfRef) int32
	secItemCopy    func(query cfRef, result *cfRef) int32
	secItemDelete  func(query cfRef) int32

	kcb, vcb uintptr
	k        = map[string]cfRef{}
)

// constant is the value of a global CFTypeRef of a framework (for example kSecClass): p is the address of a C global,
// not Go memory.
func constant(lib uintptr, name string) (cfRef, error) {
	p, err := purego.Dlsym(lib, name)
	if err != nil {
		return 0, err
	}
	return **(**cfRef)(unsafe.Pointer(&p)), nil
}

func load() error {
	loadOnce.Do(func() {
		cf, err := purego.Dlopen("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation", purego.RTLD_GLOBAL|purego.RTLD_LAZY)
		if err != nil {
			loadErr = err
			return
		}
		sec, err := purego.Dlopen("/System/Library/Frameworks/Security.framework/Security", purego.RTLD_GLOBAL|purego.RTLD_LAZY)
		if err != nil {
			loadErr = err
			return
		}
		purego.RegisterLibFunc(&cfStringCreate, cf, "CFStringCreateWithCString")
		purego.RegisterLibFunc(&cfDataCreate, cf, "CFDataCreate")
		purego.RegisterLibFunc(&cfDataLen, cf, "CFDataGetLength")
		purego.RegisterLibFunc(&cfDataPtr, cf, "CFDataGetBytePtr")
		purego.RegisterLibFunc(&cfDictCreate, cf, "CFDictionaryCreate")
		purego.RegisterLibFunc(&cfRelease, cf, "CFRelease")
		purego.RegisterLibFunc(&secItemAdd, sec, "SecItemAdd")
		purego.RegisterLibFunc(&secItemCopy, sec, "SecItemCopyMatching")
		purego.RegisterLibFunc(&secItemDelete, sec, "SecItemDelete")
		if kcb, err = purego.Dlsym(cf, "kCFTypeDictionaryKeyCallBacks"); err != nil {
			loadErr = err
			return
		}
		if vcb, err = purego.Dlsym(cf, "kCFTypeDictionaryValueCallBacks"); err != nil {
			loadErr = err
			return
		}
		for _, n := range []string{"kSecClass", "kSecClassGenericPassword", "kSecAttrService", "kSecAttrAccount",
			"kSecValueData", "kSecReturnData", "kSecMatchLimit", "kSecMatchLimitOne"} {
			if k[n], err = constant(sec, n); err != nil {
				loadErr = err
				return
			}
		}
		k["kCFBooleanTrue"], loadErr = constant(cf, "kCFBooleanTrue")
	})
	return loadErr
}

// dict makes a CFDictionary of the pairs (the caller releases it).
func dict(kv ...cfRef) cfRef {
	var keys, vals []cfRef
	for i := 0; i < len(kv); i += 2 {
		keys, vals = append(keys, kv[i]), append(vals, kv[i+1])
	}
	return cfDictCreate(0, &keys[0], &vals[0], len(keys), kcb, vcb)
}

// item are the attributes of the item of service and account (the caller releases the strings).
func item(service, account string) (base []cfRef, release func()) {
	s, a := cfStringCreate(0, service, cfUTF8), cfStringCreate(0, account, cfUTF8)
	return []cfRef{k["kSecClass"], k["kSecClassGenericPassword"], k["kSecAttrService"], s, k["kSecAttrAccount"], a},
		func() { cfRelease(s); cfRelease(a) }
}

// Get returns the secret of service and account; nil when the keychain has no such item.
func Get(service, account string) ([]byte, error) {
	if err := load(); err != nil {
		return nil, fmt.Errorf("keychain: %w", err)
	}
	base, release := item(service, account)
	defer release()
	q := dict(append(base, k["kSecReturnData"], k["kCFBooleanTrue"], k["kSecMatchLimit"], k["kSecMatchLimitOne"])...)
	defer cfRelease(q)
	var out cfRef
	switch st := secItemCopy(q, &out); st {
	case 0:
	case errSecItemNotFound:
		return nil, nil
	default:
		return nil, fmt.Errorf("keychain: SecItemCopyMatching %s/%s: OSStatus %d", service, account, st)
	}
	defer cfRelease(out)
	return append([]byte{}, unsafe.Slice(cfDataPtr(out), cfDataLen(out))...), nil
}

// Add stores a new item of service and account with the secret.
func Add(service, account string, secret []byte) error {
	if err := load(); err != nil {
		return fmt.Errorf("keychain: %w", err)
	}
	if len(secret) == 0 {
		return errors.New("keychain: an empty secret")
	}
	base, release := item(service, account)
	defer release()
	data := cfDataCreate(0, &secret[0], len(secret))
	defer cfRelease(data)
	attrs := dict(append(base, k["kSecValueData"], data)...)
	defer cfRelease(attrs)
	if st := secItemAdd(attrs, nil); st != 0 {
		return fmt.Errorf("keychain: SecItemAdd %s/%s: OSStatus %d", service, account, st)
	}
	return nil
}

// Delete removes the item of service and account (no item: no error).
func Delete(service, account string) error {
	if err := load(); err != nil {
		return fmt.Errorf("keychain: %w", err)
	}
	base, release := item(service, account)
	defer release()
	q := dict(base...)
	defer cfRelease(q)
	if st := secItemDelete(q); st != 0 && st != errSecItemNotFound {
		return fmt.Errorf("keychain: SecItemDelete %s/%s: OSStatus %d", service, account, st)
	}
	return nil
}

// Key returns the key of n random bytes of service and account; it makes and stores it the first time.
func Key(service, account string, n int) ([]byte, error) {
	b, err := Get(service, account)
	if err != nil || b != nil {
		if b != nil && len(b) != n {
			return nil, fmt.Errorf("keychain: the key %s/%s has %d bytes, not %d", service, account, len(b), n)
		}
		return b, err
	}
	b = make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	if err := Add(service, account, b); err != nil {
		return nil, err
	}
	return b, nil
}
