package mobile

// The web GUI in the app (plan 46, ADR-0076): internal/gui in the mode of the app, on 127.0.0.1 only, for the
// WebView of the app. The link with its single-use secret goes from Go to the WebView in the same process.

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/protobuf/proto"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/admin"
	"github.com/scm2342/magrathea/internal/gui"
	"github.com/scm2342/magrathea/internal/sign"
)

// WebGUIListener gets the events of the web GUI (Kotlin implements it).
type WebGUIListener interface {
	// Stopping: the GUI stops (the close, the idle stop, a theft, the logout); it comes before the listener closes:
	// the app closes its gate first (plan 46 section 3.4).
	Stopping()
	// Save: a download; the app asks the user for the place (the file picker) and writes the bytes (plan 46 section 3.7).
	Save(name, mime string, data []byte)
}

// webGUIIdle is the idle stop of the GUI in the app (plan 46 section 3.5).
const webGUIIdle = 15 * time.Minute

// webGUIStopHint is the next step after the stop of the GUI in the app (the idle stop; GUI-10).
const webGUIStopHint = `open it again in the app: the tab "Settings", "Open the web GUI"`

// webGUI is a running GUI of the app.
type webGUI struct {
	s       *gui.Server
	cancel  context.CancelFunc
	done    chan struct{}
	stopped atomic.Bool // Stopping came: no new link
}

// errInApp is the answer of the functions of "This device" in the web GUI of the app: the native tabs have them.
// The routes of the mode InApp do not call them (the second line of defense).
var errInApp = errors.New("in the app: use the tabs Home, Network and Settings")

// coreDevice is the admin.Device of the web GUI: admin.Direct on the agent of the core at each call (the running
// agent while the VPN runs, else a loaded copy).
type coreDevice struct{ c *Core }

func (d coreDevice) direct() (*admin.Direct, error) {
	a, err := d.c.agent()
	if err != nil {
		return nil, err
	}
	return &admin.Direct{Agent: a, OSUser: osUser}, nil
}

func (d coreDevice) Identity(ctx context.Context) (string, string, string, error) {
	x, err := d.direct()
	if err != nil {
		return "", "", "", err
	}
	return x.Identity(ctx)
}

func (d coreDevice) Call(ctx context.Context, session string, fn func(h *http.Client, base string) error) error {
	x, err := d.direct()
	if err != nil {
		return err
	}
	return x.Call(ctx, session, fn)
}

func (d coreDevice) Sign(ctx context.Context, purpose sign.Purpose, msg proto.Message, session *signv1.Signed) (*signv1.Signed, error) {
	x, err := d.direct()
	if err != nil {
		return nil, err
	}
	return x.Sign(ctx, purpose, msg, session)
}

// CheckAttachment is the check of the agent of the core (plan 60 section 3.4).
func (d coreDevice) CheckAttachment(ctx context.Context, doc *apiv1.Document, index int) (*localv1.CheckAttachmentResponse, error) {
	x, err := d.direct()
	if err != nil {
		return nil, err
	}
	return x.CheckAttachment(ctx, doc, index)
}

func (d coreDevice) CredentialKey(ctx context.Context) (*[32]byte, error) {
	x, err := d.direct()
	if err != nil {
		return nil, err
	}
	return x.CredentialKey(ctx)
}

func (d coreDevice) Status(ctx context.Context) (*localv1.GetStatusResponse, error) {
	x, err := d.direct()
	if err != nil {
		return nil, err
	}
	return x.Status(ctx)
}

func (d coreDevice) Debug(ctx context.Context) (*localv1.GetDebugResponse, error) {
	x, err := d.direct()
	if err != nil {
		return nil, err
	}
	return x.Debug(ctx)
}

func (coreDevice) SetExit(context.Context, string) (*localv1.LocalExit, error) { return nil, errInApp }
func (coreDevice) CloseTunnel(context.Context, string, bool) ([]string, error) { return nil, errInApp }
func (coreDevice) SetConnected(context.Context, bool) error                    { return errInApp }
func (coreDevice) Forget(context.Context, string, bool) (*localv1.ForgetResponse, error) {
	return nil, errInApp
}
func (coreDevice) SetDebug(context.Context, *localv1.SetDebugRequest) (*localv1.GetDebugResponse, error) {
	return nil, errInApp
}

// sessionBackend reads the session file of the core again when it changed (plan 46 section 3.6): a native login, step-up or
// logout applies in the web GUI too.
type sessionBackend struct {
	gui.Backend
	c     *Core
	cl    *admin.Client
	mu    sync.Mutex
	mtime time.Time
}

func (b *sessionBackend) reload() {
	b.mu.Lock()
	defer b.mu.Unlock()
	var mt time.Time
	if fi, err := os.Stat(b.c.sessionPath()); err == nil {
		mt = fi.ModTime()
	}
	if mt.Equal(b.mtime) {
		return
	}
	b.mtime, b.cl.Session = mt, nil
	if raw, err := os.ReadFile(b.c.sessionPath()); err == nil {
		s := &signv1.Signed{}
		if proto.Unmarshal(raw, s) == nil {
			b.cl.Session = s
		}
	}
}

// saved notes the time of the session file after a write of the GUI (no reload of its own session).
func (b *sessionBackend) saved() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.mtime = time.Time{}
	if fi, err := os.Stat(b.c.sessionPath()); err == nil {
		b.mtime = fi.ModTime()
	}
}

func (b *sessionBackend) WhoAmI(ctx context.Context) (*apiv1.WhoAmIResponse, error) {
	b.reload()
	return b.Backend.WhoAmI(ctx)
}

// OpenWebGUI starts the web GUI of the app (plan 46 section 3.3) and returns its link with a new single-use secret. A
// running GUI stops first. The GUI uses the session file of the core; it stops after 15 minutes without a request.
func (c *Core) OpenWebGUI(l WebGUIListener) (string, error) {
	c.CloseWebGUI()
	ctx, cancel := context.WithTimeout(context.Background(), authTimeout)
	defer cancel()
	cl, err := admin.New(ctx, coreDevice{c})
	if err != nil {
		return "", err
	}
	b := &sessionBackend{Backend: gui.AdminBackend(cl), c: c, cl: cl}
	b.reload()
	g := &webGUI{done: make(chan struct{})}
	var once sync.Once
	s, err := gui.New(b, gui.Options{InApp: true, Host: "127.0.0.1", IdleStop: webGUIIdle,
		StopHint: webGUIStopHint, Log: c.log,
		OnLogin: func() error {
			err := c.saveSession(cl)
			b.saved()
			return err
		},
		Save: func(name, mime string, data []byte) error {
			l.Save(name, mime, data)
			return nil
		},
		Stopping: func() { once.Do(func() { g.stopped.Store(true); l.Stopping() }) }})
	if err != nil {
		return "", err
	}
	ls, err := s.Listen()
	if err != nil {
		return "", err
	}
	sctx, scancel := context.WithCancel(context.Background())
	g.s, g.cancel = s, scancel
	go func() {
		defer close(g.done)
		if err := s.Serve(sctx, ls); err != nil {
			c.log.Warn("web GUI", "error", err)
		}
		c.guiMu.Lock()
		if c.gui == g {
			c.gui = nil
		}
		c.guiMu.Unlock()
	}()
	c.guiMu.Lock()
	c.gui = g
	c.guiMu.Unlock()
	return s.URL(), nil
}

// CloseWebGUI stops the web GUI (its listener gets Stopping first); nothing when none runs.
func (c *Core) CloseWebGUI() {
	c.guiMu.Lock()
	g := c.gui
	c.gui = nil
	c.guiMu.Unlock()
	if g != nil {
		g.cancel()
		<-g.done
	}
}

// CloseWebGUIOf stops the web GUI only when it is the GUI of the link (S-128: the late close of an old screen does
// not stop the GUI of a new screen). The link of the GUI: its port and its base; the secret does not count.
func (c *Core) CloseWebGUIOf(link string) {
	c.guiMu.Lock()
	g := c.gui
	same := g != nil && sameGUI(g.s.URL(), link)
	if same {
		c.gui = nil
	}
	c.guiMu.Unlock()
	if same {
		g.cancel()
		<-g.done
	}
}

// sameGUI reports whether two links are of the same start of a GUI (the host, the port and the base).
func sameGUI(a, b string) bool {
	ua, errA := url.Parse(a)
	ub, errB := url.Parse(b)
	return errA == nil && errB == nil && ua.Host == ub.Host && ua.Path == ub.Path
}

// WebGUILink returns a new link of the running GUI (a new single-use secret), for a new WebView after Android made
// the activity again.
func (c *Core) WebGUILink() (string, error) {
	c.guiMu.Lock()
	g := c.gui
	c.guiMu.Unlock()
	if g == nil || g.stopped.Load() {
		return "", errors.New("the web GUI does not run")
	}
	return g.s.NewLink(""), nil
}
