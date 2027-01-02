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

// TestDeviceNotesWorkload (plan 73): admin device list names the class of an instance.
func TestDeviceNotesWorkload(t *testing.T) {
	d := &apiv1.Device{Name: "a.app", WorkloadClass: "app", WorkloadKeys: "file"}
	if got := deviceNotes(d, time.Now()); !strings.Contains(got, "(instance of the workload class app (keys: file))") {
		t.Errorf("deviceNotes: %q", got)
	}
}

// TestDeviceNotesRestrictions (plan 79 §4.10): admin device list names the causes of a restriction.
func TestDeviceNotesRestrictions(t *testing.T) {
	d := &apiv1.Device{Restrictions: []*apiv1.Restriction{{Cause: "gatekeeper", Gatekeeper: "wonko", Reason: "x"}},
		RestrictionNotShown: true}
	if got := deviceNotes(d, time.Now()); !strings.Contains(got, "(restricted: gatekeeper wonko (x); the agent can not "+
		"show the reason to its user)") {
		t.Errorf("deviceNotes: %q", got)
	}
}
