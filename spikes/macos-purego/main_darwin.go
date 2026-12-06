// The spike of questions 379 and 381 (plan 51): calls into the frameworks of macOS from Go without cgo (purego).
//
//	macospurego menubar   # as the user, in the desktop session: an icon in the menu bar, a menu, updates from
//	                      # other goroutines, a notification (level C)
//	macospurego keychain  # as root (level B) and as the user (level C): a secret in the keychain, read back, deleted
//	macospurego report    # the versions, for the record of the spike
//
// Build on Linux: CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -o macospurego .
package main

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"time"
	"unsafe"

	"github.com/ebitengine/purego"
	"github.com/ebitengine/purego/objc"
)

func init() {
	runtime.LockOSThread() // AppKit: the main thread
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: macospurego menubar | keychain | report")
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "menubar":
		err = menubar()
	case "keychain":
		err = keychain()
	case "report":
		report()
	default:
		err = errors.New("unknown command " + os.Args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "FAIL:", err)
		os.Exit(1)
	}
}

func report() {
	out, _ := exec.Command("sw_vers").CombinedOutput()
	fmt.Printf("%s%s %s/%s, uid %d\n", out, runtime.Version(), runtime.GOOS, runtime.GOARCH, os.Getuid())
}

// ---- The menu bar (question 379) ----

var (
	selAlloc    = objc.RegisterName("alloc")
	selInit     = objc.RegisterName("init")
	selString   = objc.RegisterName("stringWithUTF8String:")
	selSetTitle = objc.RegisterName("setTitle:")
	selTick     = objc.RegisterName("tick:")
	selNotify   = objc.RegisterName("notify:")
	selOnMain   = objc.RegisterName("performSelectorOnMainThread:withObject:waitUntilDone:")
)

func nsString(s string) objc.ID {
	return objc.ID(objc.GetClass("NSString")).Send(selString, s)
}

var (
	button objc.ID
	ticks  int
)

func menubar() error {
	if _, err := purego.Dlopen("/System/Library/Frameworks/Cocoa.framework/Cocoa", purego.RTLD_GLOBAL|purego.RTLD_LAZY); err != nil {
		return err
	}
	// The target of the menu and of the updates: a class of Go with two methods.
	cls, err := objc.RegisterClass("MagratheaSpikeTarget", objc.GetClass("NSObject"), nil, nil, []objc.MethodDef{
		{Cmd: selTick, Fn: func(self objc.ID, _ objc.SEL, _ objc.ID) {
			ticks++
			button.Send(selSetTitle, nsString(fmt.Sprintf("M %d", ticks)))
		}},
		{Cmd: selNotify, Fn: func(self objc.ID, _ objc.SEL, _ objc.ID) {
			// An unsigned binary without a bundle has no UNUserNotificationCenter: osascript is the way.
			out, err := exec.Command("osascript", "-e", `display notification "a notification of the spike" with title "Magrathea"`).CombinedOutput()
			fmt.Printf("notification: %v %s\n", err, out)
		}},
	})
	if err != nil {
		return err
	}
	target := objc.ID(cls).Send(selAlloc).Send(selInit)

	app := objc.ID(objc.GetClass("NSApplication")).Send(objc.RegisterName("sharedApplication"))
	app.Send(objc.RegisterName("setActivationPolicy:"), 1) // accessory: no icon in the Dock
	bar := objc.ID(objc.GetClass("NSStatusBar")).Send(objc.RegisterName("systemStatusBar"))
	item := bar.Send(objc.RegisterName("statusItemWithLength:"), -1.0) // NSVariableStatusItemLength
	item.Send(objc.RegisterName("retain"))
	button = item.Send(objc.RegisterName("button"))
	button.Send(selSetTitle, nsString("M"))

	menu := objc.ID(objc.GetClass("NSMenu")).Send(selAlloc).Send(objc.RegisterName("initWithTitle:"), nsString("Magrathea"))
	add := func(title string, action objc.SEL, key string) {
		mi := objc.ID(objc.GetClass("NSMenuItem")).Send(selAlloc).Send(
			objc.RegisterName("initWithTitle:action:keyEquivalent:"), nsString(title), action, nsString(key))
		if action == selNotify {
			mi.Send(objc.RegisterName("setTarget:"), target)
		}
		menu.Send(objc.RegisterName("addItem:"), mi)
	}
	add("Connected (spike)", 0, "")
	add("Send a notification", selNotify, "n")
	menu.Send(objc.RegisterName("addItem:"), objc.ID(objc.GetClass("NSMenuItem")).Send(objc.RegisterName("separatorItem")))
	add("Quit", objc.RegisterName("terminate:"), "q")
	item.Send(objc.RegisterName("setMenu:"), menu)

	// The updates come from another goroutine (as tray.UI.Show): to the main thread.
	go func() {
		for range time.Tick(2 * time.Second) {
			target.Send(selOnMain, selTick, objc.ID(0), false)
		}
	}()
	fmt.Println("the icon \"M\" is in the menu bar; its number counts every 2 seconds; Quit ends the spike")
	app.Send(objc.RegisterName("run"))
	return nil
}

// ---- The keychain (question 381) ----

type cfRef uintptr

var (
	cfStringCreate func(alloc cfRef, s string, enc uint32) cfRef
	cfDataCreate   func(alloc cfRef, b *byte, n int) cfRef
	cfDataLen      func(d cfRef) int
	cfDataPtr      func(d cfRef) *byte
	cfDictCreate   func(alloc cfRef, keys, values *cfRef, n int, kcb, vcb uintptr) cfRef
	cfRelease      func(r cfRef)
	secItemAdd     func(attrs cfRef, result *cfRef) int32
	secItemCopy    func(query cfRef, result *cfRef) int32
	secItemDelete  func(query cfRef) int32
)

// sym is the value of a global CFTypeRef constant of a framework (for example kSecClass).
func sym(lib uintptr, name string) (cfRef, error) {
	p, err := purego.Dlsym(lib, name)
	if err != nil {
		return 0, err
	}
	return **(**cfRef)(unsafe.Pointer(&p)), nil // p is the address of a C global (not Go memory)
}

func keychain() error {
	cf, err := purego.Dlopen("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation", purego.RTLD_GLOBAL|purego.RTLD_LAZY)
	if err != nil {
		return err
	}
	sec, err := purego.Dlopen("/System/Library/Frameworks/Security.framework/Security", purego.RTLD_GLOBAL|purego.RTLD_LAZY)
	if err != nil {
		return err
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
	kcb, err := purego.Dlsym(cf, "kCFTypeDictionaryKeyCallBacks")
	if err != nil {
		return err
	}
	vcb, err := purego.Dlsym(cf, "kCFTypeDictionaryValueCallBacks")
	if err != nil {
		return err
	}
	k := map[string]cfRef{}
	for _, n := range []string{"kSecClass", "kSecClassGenericPassword", "kSecAttrService", "kSecAttrAccount",
		"kSecValueData", "kSecReturnData", "kSecMatchLimit", "kSecMatchLimitOne"} {
		if k[n], err = sym(sec, n); err != nil {
			return err
		}
	}
	if k["kCFBooleanTrue"], err = sym(cf, "kCFBooleanTrue"); err != nil {
		return err
	}
	const utf8 = 0x08000100
	service := cfStringCreate(0, "org.magrathea.spike", utf8)
	account := cfStringCreate(0, fmt.Sprintf("spike-%d", os.Getpid()), utf8)
	dict := func(kv ...cfRef) cfRef {
		var keys, vals []cfRef
		for i := 0; i < len(kv); i += 2 {
			keys, vals = append(keys, kv[i]), append(vals, kv[i+1])
		}
		return cfDictCreate(0, &keys[0], &vals[0], len(keys), kcb, vcb)
	}
	secret := make([]byte, 32)
	_, _ = rand.Read(secret)
	data := cfDataCreate(0, &secret[0], len(secret))
	base := []cfRef{k["kSecClass"], k["kSecClassGenericPassword"], k["kSecAttrService"], service, k["kSecAttrAccount"], account}

	if st := secItemAdd(dict(append(base, k["kSecValueData"], data)...), nil); st != 0 {
		return fmt.Errorf("SecItemAdd: OSStatus %d", st)
	}
	fmt.Println("SecItemAdd: ok")
	var out cfRef
	if st := secItemCopy(dict(append(base, k["kSecReturnData"], k["kCFBooleanTrue"], k["kSecMatchLimit"], k["kSecMatchLimitOne"])...), &out); st != 0 {
		return fmt.Errorf("SecItemCopyMatching: OSStatus %d", st)
	}
	got := unsafe.Slice(cfDataPtr(out), cfDataLen(out))
	if !bytes.Equal(got, secret) {
		return fmt.Errorf("the secret read back differs (%d bytes)", len(got))
	}
	fmt.Println("SecItemCopyMatching: ok, the same 32 bytes")
	cfRelease(out)
	if st := secItemDelete(dict(base...)); st != 0 {
		return fmt.Errorf("SecItemDelete: OSStatus %d", st)
	}
	fmt.Println("SecItemDelete: ok")
	fmt.Println("PASS: keychain")
	return nil
}
