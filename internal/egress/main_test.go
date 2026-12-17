package egress

import (
	"fmt"
	"os"
	"runtime"
	"testing"
)

// TestMain: no tests on Windows. Windows is not a server node (plan 52), and only the server sends to the targets of
// the backups and the webhooks.
func TestMain(m *testing.M) {
	if runtime.GOOS == "windows" {
		fmt.Println("skip: Windows is not a server node (plan 52)")
		os.Exit(0)
	}
	os.Exit(m.Run())
}
