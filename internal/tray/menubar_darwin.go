//go:build darwin

package tray

// The menu bar of macOS (plan 51, ADR-0080): the icon and the menu of the tray through AppKit, called with purego
// (no cgo). AppKit runs only on the main thread: RunMain runs the event loop there; Show changes the menu on the main
// thread (performSelectorOnMainThread), from the goroutine of Run.

import (
	"context"
	"fmt"
	"os/exec"
	"runtime"
	"structs"
	"sync"
	"time"

	"github.com/ebitengine/purego"
	"github.com/ebitengine/purego/objc"
)

func init() {
	// The main goroutine stays on the main thread of the process: the event loop of AppKit needs it (RunMain).
	runtime.LockOSThread()
}

type nsSize struct {
	_             structs.HostLayout
	Width, Height float64
}

var (
	selAlloc     = objc.RegisterName("alloc")
	selInit      = objc.RegisterName("init")
	selRelease   = objc.RegisterName("release")
	selRetain    = objc.RegisterName("retain")
	selString    = objc.RegisterName("stringWithUTF8String:")
	selApply     = objc.RegisterName("magratheaApply:")
	selClick     = objc.RegisterName("magratheaClick:")
	selOnMain    = objc.RegisterName("performSelectorOnMainThread:withObject:waitUntilDone:")
	selTag       = objc.RegisterName("tag")
	selSetTag    = objc.RegisterName("setTag:")
	selAddItem   = objc.RegisterName("addItem:")
	selSetTarget = objc.RegisterName("setTarget:")

	barOnce sync.Once
	barErr  error
	theBar  *MenuBar // the target class calls it
)

// MenuBar is the icon and the menu of the tray in the menu bar of macOS; it is a UI of Run.
type MenuBar struct {
	onAction func(Action)
	app      objc.ID
	item     objc.ID // NSStatusItem
	target   objc.ID // the object of the class MagratheaTarget
	mu       sync.Mutex
	pending  *View
	admin    bool
	menu     MenuItem // the menu that the user sees (the click finds its action)
}

func nsString(s string) objc.ID {
	return objc.ID(objc.GetClass("NSString")).Send(selString, s)
}

// NewMenuBar makes the icon in the menu bar. onAction gets the actions of the menu (on the main thread). Call it on
// the main goroutine, then RunMain.
func NewMenuBar(onAction func(Action)) (*MenuBar, error) {
	barOnce.Do(func() {
		if _, err := purego.Dlopen("/System/Library/Frameworks/Cocoa.framework/Cocoa", purego.RTLD_GLOBAL|purego.RTLD_LAZY); err != nil {
			barErr = fmt.Errorf("tray: AppKit: %w", err)
			return
		}
		_, barErr = objc.RegisterClass("MagratheaTarget", objc.GetClass("NSObject"), nil, nil, []objc.MethodDef{
			{Cmd: selApply, Fn: func(_ objc.ID, _ objc.SEL, _ objc.ID) { theBar.apply() }},
			{Cmd: selClick, Fn: func(_ objc.ID, _ objc.SEL, sender objc.ID) { theBar.click(objc.Send[int](sender, selTag)) }},
		})
	})
	if barErr != nil {
		return nil, barErr
	}
	m := &MenuBar{onAction: onAction}
	theBar = m
	m.target = objc.ID(objc.GetClass("MagratheaTarget")).Send(selAlloc).Send(selInit)
	m.app = objc.ID(objc.GetClass("NSApplication")).Send(objc.RegisterName("sharedApplication"))
	m.app.Send(objc.RegisterName("setActivationPolicy:"), 1) // accessory: no icon in the Dock
	bar := objc.ID(objc.GetClass("NSStatusBar")).Send(objc.RegisterName("systemStatusBar"))
	m.item = bar.Send(objc.RegisterName("statusItemWithLength:"), -1.0) // NSVariableStatusItemLength
	m.item.Send(selRetain)
	return m, nil
}

// RunMain runs the event loop of AppKit on the main thread until Stop.
func (m *MenuBar) RunMain() { m.app.Send(objc.RegisterName("run")) }

// Stop ends the event loop and the program (after the loop of the tray ended).
func (m *MenuBar) Stop() {
	m.app.Send(objc.RegisterName("performSelectorOnMainThread:withObject:waitUntilDone:"),
		objc.RegisterName("terminate:"), objc.ID(0), false)
}

// Show keeps the view and changes the icon and the menu on the main thread.
func (m *MenuBar) Show(v View, admin bool) error {
	m.mu.Lock()
	m.pending, m.admin = &v, admin
	m.mu.Unlock()
	m.target.Send(selOnMain, selApply, objc.ID(0), false)
	return nil
}

// Notify shows a notification through osascript. A click on it does not open a page (no bundle, ADR-0080).
func (m *MenuBar) Notify(n Notification) error {
	if n.Close { // osascript can not close a notification
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(ctx, "/usr/bin/osascript", notifyArgs(n)...).CombinedOutput(); err != nil {
		return fmt.Errorf("tray: osascript: %w: %s", err, out)
	}
	return nil
}

// apply runs on the main thread: the icon, the tooltip and a new menu of the last view.
func (m *MenuBar) apply() {
	m.mu.Lock()
	v, admin := m.pending, m.admin
	m.pending = nil
	m.mu.Unlock()
	if v == nil {
		return
	}
	button := m.item.Send(objc.RegisterName("button"))
	if png, err := iconFiles.ReadFile("icons/" + v.IconName() + "-48.png"); err == nil {
		data := objc.ID(objc.GetClass("NSData")).Send(objc.RegisterName("dataWithBytes:length:"), &png[0], len(png))
		img := objc.ID(objc.GetClass("NSImage")).Send(selAlloc).Send(objc.RegisterName("initWithData:"), data)
		img.Send(objc.RegisterName("setSize:"), nsSize{Width: 18, Height: 18})
		button.Send(objc.RegisterName("setImage:"), img)
		img.Send(selRelease)
	}
	button.Send(objc.RegisterName("setToolTip:"), nsString(tipText(*v)))
	menu := Menu(*v, admin)
	m.mu.Lock()
	m.menu = menu
	m.mu.Unlock()
	ns := m.build(menu.Children)
	m.item.Send(objc.RegisterName("setMenu:"), ns)
	ns.Send(selRelease)
}

// build makes an NSMenu of the items (owned by the caller).
func (m *MenuBar) build(items []MenuItem) objc.ID {
	menu := objc.ID(objc.GetClass("NSMenu")).Send(selAlloc).Send(objc.RegisterName("initWithTitle:"), nsString("Magrathea"))
	menu.Send(objc.RegisterName("setAutoenablesItems:"), false)
	for _, it := range items {
		if it.Sep {
			menu.Send(selAddItem, objc.ID(objc.GetClass("NSMenuItem")).Send(objc.RegisterName("separatorItem")))
			continue
		}
		var action objc.SEL
		if len(it.Children) == 0 {
			action = selClick
		}
		mi := objc.ID(objc.GetClass("NSMenuItem")).Send(selAlloc).Send(
			objc.RegisterName("initWithTitle:action:keyEquivalent:"), nsString(it.Label), action, nsString(""))
		mi.Send(selSetTag, int(it.ID))
		mi.Send(selSetTarget, m.target)
		mi.Send(objc.RegisterName("setEnabled:"), it.Enabled)
		if it.Radio != nil {
			state := 0
			if *it.Radio {
				state = 1
			}
			mi.Send(objc.RegisterName("setState:"), state)
		}
		if len(it.Children) > 0 {
			sub := m.build(it.Children)
			mi.Send(objc.RegisterName("setSubmenu:"), sub)
			sub.Send(selRelease)
		}
		menu.Send(selAddItem, mi)
		mi.Send(selRelease)
	}
	return menu
}

// click runs on the main thread: the action of the item with the ID.
func (m *MenuBar) click(id int) {
	m.mu.Lock()
	it, ok := m.menu.Find(int32(id)) //nolint:gosec // the IDs of Menu are small
	m.mu.Unlock()
	if ok && it.Enabled {
		go m.onAction(it.Action) // not on the main thread: the channel of Run may wait
	}
}
