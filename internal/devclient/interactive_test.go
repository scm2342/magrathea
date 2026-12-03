package devclient

import (
	"os"
	"testing"
)

// TestInteractiveSession (ADR-0069): a frontend without a graphical session and with /dev/null as stdin is not
// interactive (the first version took each character device as a terminal).
func TestInteractiveSession(t *testing.T) {
	t.Setenv("DISPLAY", "")
	t.Setenv("WAYLAND_DISPLAY", "")
	null, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer null.Close()
	old := os.Stdin
	os.Stdin = null
	defer func() { os.Stdin = old }()
	if interactiveSession() {
		t.Error("/dev/null is a terminal")
	}
	t.Setenv("WAYLAND_DISPLAY", "wayland-0")
	if !interactiveSession() {
		t.Error("a graphical session is not interactive")
	}
}
