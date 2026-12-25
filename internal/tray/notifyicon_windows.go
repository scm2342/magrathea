package tray

// The tray of Windows (plan 52 step i): the icon in the notification area through Shell_NotifyIconW, its popup menu,
// and the notifications as balloons of the icon (Windows 10 and 11 show them as toasts). Win32 through x/sys/windows
// (no cgo, ADR-0061). The window of the icon and its message loop run on one locked OS thread; Show and Notify post
// a message to it.

import (
	"errors"
	"fmt"
	"runtime"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	user32  = windows.NewLazySystemDLL("user32.dll")
	shell32 = windows.NewLazySystemDLL("shell32.dll")

	pRegisterClassExW         = user32.NewProc("RegisterClassExW")
	pCreateWindowExW          = user32.NewProc("CreateWindowExW")
	pDefWindowProcW           = user32.NewProc("DefWindowProcW")
	pDestroyWindow            = user32.NewProc("DestroyWindow")
	pGetMessageW              = user32.NewProc("GetMessageW")
	pTranslateMessage         = user32.NewProc("TranslateMessage")
	pDispatchMessageW         = user32.NewProc("DispatchMessageW")
	pPostMessageW             = user32.NewProc("PostMessageW")
	pPostQuitMessage          = user32.NewProc("PostQuitMessage")
	pRegisterWindowMessageW   = user32.NewProc("RegisterWindowMessageW")
	pCreatePopupMenu          = user32.NewProc("CreatePopupMenu")
	pAppendMenuW              = user32.NewProc("AppendMenuW")
	pTrackPopupMenu           = user32.NewProc("TrackPopupMenu")
	pDestroyMenu              = user32.NewProc("DestroyMenu")
	pSetForegroundWindow      = user32.NewProc("SetForegroundWindow")
	pGetCursorPos             = user32.NewProc("GetCursorPos")
	pCreateIconFromResourceEx = user32.NewProc("CreateIconFromResourceEx")
	pDestroyIcon              = user32.NewProc("DestroyIcon")
	pGetSystemMetrics         = user32.NewProc("GetSystemMetrics")
	pShellNotifyIconW         = shell32.NewProc("Shell_NotifyIconW")
)

const (
	wmNull        = 0x0000
	wmDestroy     = 0x0002
	wmClose       = 0x0010
	wmContextMenu = 0x007b
	wmUser        = 0x0400
	wmApp         = 0x8000
	wmTray        = wmApp + 1 // the callback message of the icon
	wmApply       = wmApp + 2 // Show: apply the last view
	wmNotify      = wmApp + 3 // Notify: show the last notification
	ninSelect     = wmUser + 0
	ninKeySelect  = wmUser + 1
	ninBalloonClk = wmUser + 5
	nimAdd        = 0
	nimModify     = 1
	nimDelete     = 2
	nimSetVersion = 4
	nifMessage    = 0x1
	nifIcon       = 0x2
	nifTip        = 0x4
	nifInfo       = 0x10
	nifShowTip    = 0x80
	iconVersion4  = 4
	tpmRightBtn   = 0x2
	tpmNoNotify   = 0x80
	tpmReturnCmd  = 0x100
	smCxSmIcon    = 49
)

type wndClassEx struct {
	Size       uint32
	Style      uint32
	WndProc    uintptr
	ClsExtra   int32
	WndExtra   int32
	Instance   windows.Handle
	Icon       windows.Handle
	Cursor     windows.Handle
	Background windows.Handle
	MenuName   *uint16
	ClassName  *uint16
	IconSm     windows.Handle
}

type point struct{ X, Y int32 }

type msg struct {
	Wnd     windows.HWND
	Message uint32
	WParam  uintptr
	LParam  uintptr
	Time    uint32
	Pt      point
	Private uint32
}

type notifyIconData struct {
	Size            uint32
	Wnd             windows.HWND
	ID              uint32
	Flags           uint32
	CallbackMessage uint32
	Icon            windows.Handle
	Tip             [tipChars + 1]uint16
	State           uint32
	StateMask       uint32
	Info            [infoChars + 1]uint16
	Version         uint32 // the union uTimeout/uVersion
	InfoTitle       [infoTitleLen + 1]uint16
	InfoFlags       uint32
	GUIDItem        windows.GUID
	BalloonIcon     windows.Handle
}

// NotifyIcon is the icon of the tray in the notification area of Windows; it is a UI of Run.
type NotifyIcon struct {
	onAction func(Action)
	wnd      windows.HWND
	icon     windows.Handle // the icon now (destroyed when the next one replaces it)
	created  uint32         // the message TaskbarCreated: Explorer started again, the icon must be added again
	done     chan struct{}

	mu       sync.Mutex
	pending  *View
	admin    bool
	notes    []Notification // the notifications since the last wmNotify, in order
	balloons balloons       // the open notifications (the thread of the window only)
	balloon  *Notification  // the balloon that shows now (the thread of the window only)
	menu     MenuItem       // the menu of the last view (a command finds its action)
	notePage string         // the page of the last balloon (a click opens it)
	view     View
}

var (
	iconMu sync.Mutex
	icons  = map[windows.HWND]*NotifyIcon{} // the window procedure finds its icon
	wndCB  = windows.NewCallback(wndProc)
)

// NewNotifyIcon makes the window and the icon on a new locked OS thread and runs its message loop there until Close.
// onAction gets the actions of the menu, of a click on the icon (the page "start") and of a click on a balloon.
func NewNotifyIcon(onAction func(Action)) (*NotifyIcon, error) {
	n := &NotifyIcon{onAction: onAction, done: make(chan struct{})}
	errc := make(chan error, 1)
	go func() {
		runtime.LockOSThread() // the window belongs to this thread: the loop must run here
		defer close(n.done)
		if err := n.create(); err != nil {
			errc <- err
			return
		}
		errc <- nil
		n.loop()
	}()
	if err := <-errc; err != nil {
		return nil, err
	}
	return n, nil
}

func (n *NotifyIcon) create() error {
	class, _ := windows.UTF16PtrFromString("MagratheaTray")
	var inst windows.Handle
	if err := windows.GetModuleHandleEx(0, nil, &inst); err != nil {
		return fmt.Errorf("tray: GetModuleHandleEx: %w", err)
	}
	wc := wndClassEx{WndProc: wndCB, Instance: inst, ClassName: class}
	wc.Size = uint32(unsafe.Sizeof(wc))
	// A second NotifyIcon of the process finds the class already registered (ERROR_CLASS_ALREADY_EXISTS).
	if r, _, err := pRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc))); r == 0 &&
		!errors.Is(err, windows.ERROR_CLASS_ALREADY_EXISTS) {
		return fmt.Errorf("tray: RegisterClassExW: %w", err)
	}
	created, _ := windows.UTF16PtrFromString("TaskbarCreated")
	r, _, _ := pRegisterWindowMessageW.Call(uintptr(unsafe.Pointer(created)))
	n.created = uint32(r)
	title, _ := windows.UTF16PtrFromString("Magrathea")
	// A top-level window that is never shown: a message-only window does not get the broadcast TaskbarCreated.
	w, _, err := pCreateWindowExW.Call(0, uintptr(unsafe.Pointer(class)), uintptr(unsafe.Pointer(title)), 0,
		0, 0, 0, 0, 0, 0, uintptr(inst), 0)
	if w == 0 {
		return fmt.Errorf("tray: CreateWindowExW: %w", err)
	}
	n.wnd = windows.HWND(w)
	iconMu.Lock()
	icons[n.wnd] = n
	iconMu.Unlock()
	return n.add()
}

// add adds the icon (also after a new start of Explorer) with the version 4 of the callback.
func (n *NotifyIcon) add() error {
	d := n.data(nifMessage | nifTip | nifShowTip)
	d.CallbackMessage = wmTray
	copy(d.Tip[:], fixedUTF16("Magrathea", tipChars))
	if n.icon != 0 {
		d.Flags |= nifIcon
		d.Icon = n.icon
	}
	if r, _, err := pShellNotifyIconW.Call(nimAdd, uintptr(unsafe.Pointer(&d))); r == 0 {
		return fmt.Errorf("tray: Shell_NotifyIconW(NIM_ADD): %w", err)
	}
	d.Version = iconVersion4
	_, _, _ = pShellNotifyIconW.Call(nimSetVersion, uintptr(unsafe.Pointer(&d)))
	return nil
}

func (n *NotifyIcon) data(flags uint32) notifyIconData {
	d := notifyIconData{Wnd: n.wnd, ID: 1, Flags: flags}
	d.Size = uint32(unsafe.Sizeof(d))
	return d
}

func (n *NotifyIcon) loop() {
	var m msg
	for {
		r, _, _ := pGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(r) <= 0 { // WM_QUIT or an error
			return
		}
		_, _, _ = pTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
		_, _, _ = pDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
	}
}

func wndProc(hwnd, message, wParam, lParam uintptr) uintptr {
	iconMu.Lock()
	n := icons[windows.HWND(hwnd)]
	iconMu.Unlock()
	if n != nil {
		if r, ok := n.handle(uint32(message), wParam, lParam); ok {
			return r
		}
	}
	r, _, _ := pDefWindowProcW.Call(hwnd, message, wParam, lParam)
	return r
}

// handle runs on the thread of the window.
func (n *NotifyIcon) handle(message uint32, _, lParam uintptr) (uintptr, bool) {
	switch {
	case message == wmTray:
		switch uint32(lParam & 0xffff) { // version 4: the event in the low word
		case ninSelect, ninKeySelect: // version 4 sends them for a click and for Enter (not also WM_LBUTTONUP)
			go n.onAction(Action{"open", "start"}) // as a click on the icon of Linux
		case wmContextMenu:
			n.popup()
		case ninBalloonClk:
			n.mu.Lock()
			page := n.notePage
			n.mu.Unlock()
			if page != "" {
				go n.onAction(Action{"open", page})
			}
		}
		return 0, true
	case message == wmApply:
		n.apply()
		return 0, true
	case message == wmNotify:
		n.showNote()
		return 0, true
	case message == wmClose:
		_, _, _ = pDestroyWindow.Call(uintptr(n.wnd))
		return 0, true
	case message == wmDestroy:
		d := n.data(0)
		_, _, _ = pShellNotifyIconW.Call(nimDelete, uintptr(unsafe.Pointer(&d)))
		if n.icon != 0 {
			_, _, _ = pDestroyIcon.Call(uintptr(n.icon))
		}
		iconMu.Lock()
		delete(icons, n.wnd)
		iconMu.Unlock()
		_, _, _ = pPostQuitMessage.Call(0)
		return 0, true
	case n.created != 0 && message == n.created:
		_ = n.add()
		n.mu.Lock()
		v := n.view
		n.pending = &v
		n.mu.Unlock()
		n.apply()
		return 0, true
	}
	return 0, false
}

// Show keeps the view; the thread of the window changes the icon, the tooltip and the menu.
func (n *NotifyIcon) Show(v View, admin bool) error {
	n.mu.Lock()
	n.pending, n.admin = &v, admin
	n.mu.Unlock()
	return n.post(wmApply)
}

// Notify shows the notification as a balloon of the icon; Close removes the balloon.
func (n *NotifyIcon) Notify(note Notification) error {
	n.mu.Lock()
	n.notes = append(n.notes, note) // a queue: a step can give several notifications (TRAY-03)
	n.mu.Unlock()
	return n.post(wmNotify)
}

func (n *NotifyIcon) post(message uint32) error {
	if r, _, err := pPostMessageW.Call(uintptr(n.wnd), uintptr(message), 0, 0); r == 0 {
		return fmt.Errorf("tray: PostMessageW: %w", err)
	}
	return nil
}

// Close removes the icon and ends the message loop.
func (n *NotifyIcon) Close() {
	if n.post(wmClose) == nil {
		<-n.done
	}
}

func (n *NotifyIcon) apply() {
	n.mu.Lock()
	v, admin := n.pending, n.admin
	n.pending = nil
	if v != nil {
		n.view = *v
		n.menu = Menu(*v, admin)
	}
	n.mu.Unlock()
	if v == nil {
		return
	}
	d := n.data(nifTip | nifShowTip)
	copy(d.Tip[:], winTip(*v))
	if png, err := iconFiles.ReadFile("icons/" + v.IconName() + "-32.png"); err == nil {
		size, _, _ := pGetSystemMetrics.Call(smCxSmIcon)
		h, _, _ := pCreateIconFromResourceEx.Call(uintptr(unsafe.Pointer(&png[0])), uintptr(len(png)), 1, 0x00030000,
			size, size, 0)
		if h != 0 {
			d.Flags |= nifIcon
			d.Icon = windows.Handle(h)
		}
	}
	_, _, _ = pShellNotifyIconW.Call(nimModify, uintptr(unsafe.Pointer(&d)))
	if d.Icon != 0 {
		if n.icon != 0 {
			_, _, _ = pDestroyIcon.Call(uintptr(n.icon))
		}
		n.icon = d.Icon
	}
}

func (n *NotifyIcon) showNote() {
	n.mu.Lock()
	notes := n.notes
	n.notes = nil
	n.mu.Unlock()
	for _, note := range notes {
		n.balloons.add(note)
	}
	c := n.balloons.current()
	if c == nil && n.balloon == nil || c != nil && n.balloon != nil && *c == *n.balloon {
		return // no change: the balloon that shows stays
	}
	d := n.data(nifInfo)
	page := ""
	if c != nil { // else an empty text removes the balloon
		title, text, flags := balloon(*c)
		copy(d.InfoTitle[:], title)
		copy(d.Info[:], text)
		d.InfoFlags = flags
		page = c.Page
		shown := *c
		n.balloon = &shown
	} else {
		n.balloon = nil
	}
	n.mu.Lock()
	n.notePage = page
	n.mu.Unlock()
	_, _, _ = pShellNotifyIconW.Call(nimModify, uintptr(unsafe.Pointer(&d)))
}

// popup shows the menu at the mouse and runs the action of the selected item.
func (n *NotifyIcon) popup() {
	n.mu.Lock()
	menu := n.menu
	n.mu.Unlock()
	h := buildMenu(winMenu(menu.Children))
	if h == 0 {
		return
	}
	defer func() { _, _, _ = pDestroyMenu.Call(h) }() // also the submenus
	var p point
	_, _, _ = pGetCursorPos.Call(uintptr(unsafe.Pointer(&p)))
	// The menu closes on a click outside it only when the window is in the foreground (TrackPopupMenu).
	_, _, _ = pSetForegroundWindow.Call(uintptr(n.wnd))
	cmd, _, _ := pTrackPopupMenu.Call(h, tpmRightBtn|tpmNoNotify|tpmReturnCmd, uintptr(p.X), uintptr(p.Y), 0,
		uintptr(n.wnd), 0)
	_, _, _ = pPostMessageW.Call(uintptr(n.wnd), wmNull, 0, 0)
	id, ok := menuCmdID(cmd)
	if !ok {
		return
	}
	if it, found := menu.Find(id); found && it.Enabled {
		go n.onAction(it.Action) // not on the thread of the window: the channel of Run may wait
	}
}

// buildMenu makes a popup menu of the entries (0: an error).
func buildMenu(es []winEntry) uintptr {
	h, _, _ := pCreatePopupMenu.Call()
	if h == 0 {
		return 0
	}
	for _, e := range es {
		var label *uint16
		item := e.Cmd
		if e.Flags&mfSeparator == 0 {
			label, _ = windows.UTF16PtrFromString(e.Label)
		}
		if e.Flags&mfPopup != 0 {
			item = buildMenu(e.Sub)
		}
		_, _, _ = pAppendMenuW.Call(h, uintptr(e.Flags), item, uintptr(unsafe.Pointer(label)))
	}
	return h
}
