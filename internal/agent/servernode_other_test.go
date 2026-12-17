//go:build !windows

package agent

import "testing"

// needServerNode: a server node runs in the tests (refer to servernode_windows_test.go).
func needServerNode(*testing.T) {}
