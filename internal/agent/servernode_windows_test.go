package agent

import "testing"

// needServerNode skips a test that runs a server node in its process: Windows is not a server node (plan 52), and
// raft-wal can not sync a directory there. Level B tests Windows as a device with a server node on Linux.
func needServerNode(t *testing.T) {
	t.Helper()
	t.Skip("a server node in the test: Windows is not a server node (plan 52)")
}
