package main

import (
	"maps"
	"slices"
	"testing"
)

// TestParseServicePorts (plan 61 §8): -port of services publish is a list of ports, each with an optional local backend.
func TestParseServicePorts(t *testing.T) {
	ports, backends, err := parseServicePorts("443, 8443=[::1]:9443,80=127.0.0.1:8080")
	if err != nil || !slices.Equal(ports, []uint32{443, 8443, 80}) ||
		!maps.Equal(backends, map[uint32]string{8443: "[::1]:9443", 80: "127.0.0.1:8080"}) {
		t.Errorf("%v %v %v", ports, backends, err)
	}
	for _, bad := range []string{"", ",", "0", "65536", "http", "=127.0.0.1:80"} {
		if _, _, err := parseServicePorts(bad); err == nil {
			t.Errorf("%q: no error", bad)
		}
	}
}
