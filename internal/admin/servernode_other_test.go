//go:build !windows

package admin

import "testing"

// needServerNode: a server node runs in the tests (refer to servernode_windows_test.go).
func needServerNode(*testing.T) {}
