//go:build !magrathea_agent

package main

import (
	"testing"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
)

// TestWireGuardGateOp (S-423): without -peers-per-user, the gate keeps the current quota.
func TestWireGuardGateOp(t *testing.T) {
	v := &apiv1.ListWireGuardResponse{PeersPerUser: 7}
	five := 5
	for _, c := range []struct {
		arg     string
		perUser *int
		ms      int64
		quota   int32
	}{{"30d", nil, 30 * 86_400_000, 7}, {"off", nil, 0, 7}, {"2d", &five, 2 * 86_400_000, 5}} {
		op, err := wireguardGateOp(c.arg, c.perUser, v)
		if err != nil || op.GetMaxLifetimeMs() != c.ms || op.GetPeersPerUser() != c.quota {
			t.Errorf("%s %v: %v %v", c.arg, c.perUser, op, err)
		}
	}
	bad := 101
	for _, c := range []struct {
		arg     string
		perUser *int
	}{{"x", nil}, {"30d", &bad}} {
		if _, err := wireguardGateOp(c.arg, c.perUser, v); err == nil {
			t.Errorf("%s: no error", c.arg)
		}
	}
}
