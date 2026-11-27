// Package core is the minimal Nebula core of the Android spike (plan 28, step 0.10a): gomobile binds it into an
// .aar. The VpnService gives the TUN file descriptor; Nebula runs with it. Throwaway code.
package core

import (
	"fmt"
	"log/slog"
	"os"
	"sync"

	"github.com/slackhq/nebula"
	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/overlay"
)

var (
	mu   sync.Mutex
	ctrl *nebula.Control
)

// Start runs Nebula with the configuration (YAML) and the TUN file descriptor of the VpnService.
func Start(fd int, configYAML string) error {
	mu.Lock()
	defer mu.Unlock()
	if ctrl != nil {
		return fmt.Errorf("core: Nebula runs already")
	}
	l := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	c := config.NewC(l)
	if err := c.LoadString(configYAML); err != nil {
		return fmt.Errorf("core: config: %w", err)
	}
	tunFd := fd
	cl, err := nebula.Main(c, false, "spike-android", l, overlay.NewFdDeviceFromConfig(&tunFd))
	if err != nil {
		return fmt.Errorf("core: nebula: %w", err)
	}
	cl.Start()
	ctrl = cl
	return nil
}

// Stop stops Nebula.
func Stop() {
	mu.Lock()
	defer mu.Unlock()
	if ctrl != nil {
		ctrl.Stop()
		ctrl = nil
	}
}
