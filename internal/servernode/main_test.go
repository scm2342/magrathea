package servernode

import (
	"fmt"
	"os"
	goruntime "runtime"
	"testing"
)

// TestMain: no tests on Windows. Windows is not a server node (plan 52), and raft-wal can not sync a directory there.
func TestMain(m *testing.M) {
	if goruntime.GOOS == "windows" {
		fmt.Println("skip: Windows is not a server node (plan 52)")
		os.Exit(0)
	}
	os.Exit(m.Run())
}
