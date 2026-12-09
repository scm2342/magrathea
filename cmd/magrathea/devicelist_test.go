//go:build !magrathea_agent

package main

import (
	"strings"
	"testing"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
)

// TestDeviceNotes: a server node with custom settings keeps its note "server node" in admin device list.
func TestDeviceNotes(t *testing.T) {
	now := time.Now()
	d := &apiv1.Device{ServerNode: true, CustomSettings: true, OperationalNotAfterMs: now.Add(48 * time.Hour).UnixMilli()}
	got := deviceNotes(d, now)
	if !strings.Contains(got, "(server node, certificate until ") || !strings.Contains(got, "(custom settings)") {
		t.Errorf("deviceNotes: %q", got)
	}
}
