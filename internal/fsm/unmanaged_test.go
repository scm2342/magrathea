package fsm

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/statemodel"
)

// TestUnmanagedDevices (plans/25, ADR-0036): the gate, the device and the authorization of a certificate: the
// checks, the risk classes, the undo, and the comparison of the issue log with the lifetime of the authorization.
func TestUnmanagedDevices(t *testing.T) {
	n := newAdminNet(t)
	ctx := context.Background()
	day := int64(24 * time.Hour / time.Millisecond)
	pub := bytes.Repeat([]byte{7}, 32)
	add := func(name string, lifetime int64) *raftv1.AddUnmanagedDevice {
		return &raftv1.AddUnmanagedDevice{DeviceId: newID(t, ids.Device, n.f.now), Name: name, OwnerUserId: n.owner.user,
			NebulaPubkey: pub, LifetimeMs: lifetime}
	}
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetUnmanagedClients{MaxLifetimeMs: 90 * day}), nil)),
		"needs a newer Magrathea")
	n.enableAll()
	// The gate is off.
	wantReject(t, n.apply(n.changeSet(n.owner, ops(add("simon", 30*day)), nil)), "off in this network")
	for _, bad := range []int64{1, 91 * day} {
		wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetUnmanagedClients{MaxLifetimeMs: bad}), nil)), "1 to 90 days")
	}
	rv, err := Preview(ctx, n.db, n.owner.user, ops(&raftv1.SetUnmanagedClients{MaxLifetimeMs: 90 * day}), n.f.now.UnixMilli())
	if err != nil || rv.Risk != RiskCritical || !strings.Contains(strings.Join(rv.Warnings, "\n"), "unmanaged clients on") {
		t.Fatalf("gate: risk %v, warnings %q, %v", rv.Risk, rv.Warnings, err)
	}
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetUnmanagedClients{MaxLifetimeMs: 90 * day}), nil)))

	for _, c := range []struct {
		op   *raftv1.AddUnmanagedDevice
		want string
	}{
		{add("simon", 91*day), "lifetime"},
		{add("Simon", 30*day), "DNS label"},
		{&raftv1.AddUnmanagedDevice{DeviceId: newID(t, ids.Device, n.f.now), Name: "x", NebulaPubkey: pub, LifetimeMs: day}, "exactly one owner"},
		{&raftv1.AddUnmanagedDevice{DeviceId: newID(t, ids.Device, n.f.now), Name: "x", OwnerUserId: n.owner.user,
			NebulaPubkey: []byte{1}, LifetimeMs: day}, "32"},
	} {
		wantReject(t, n.apply(n.changeSet(n.owner, ops(c.op), nil)), c.want)
	}
	simon := add("simon", 30*day)
	rv, err = Preview(ctx, n.db, n.owner.user, ops(simon), n.f.now.UnixMilli())
	if err != nil || rv.Risk != RiskHigh || !strings.Contains(strings.Join(rv.Warnings, "\n"), "does not get the revocations") {
		t.Fatalf("add: risk %v, warnings %q, %v", rv.Risk, rv.Warnings, err)
	}
	mustApply(t, n.apply(n.changeSet(n.owner, ops(simon), nil)))
	if u := n.lastUndo(); len(u) != 1 || u[0].GetSetDeviceState().GetState() != "revoked" {
		t.Errorf("undo: %v", u)
	}
	// The device: active, with addresses; its signing key has no private half (it can not sign).
	var state, ip4 string
	var signing []byte
	if err := n.db.QueryRow(`SELECT state, ip4, signing_pubkey FROM devices WHERE id = ?`, simon.DeviceId).
		Scan(&state, &ip4, &signing); err != nil || state != "active" || ip4 == "" ||
		!bytes.Equal(signing, unmanagedSigningKey(simon.DeviceId)) {
		t.Fatalf("device: %s %s %x %v", state, ip4, signing, err)
	}
	m, err := statemodel.Model(ctx, n.db, n.f.payload.GetNetworkId(), "home.internal", statemodel.CanonicalAPIPort)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, h := range m.Hosts {
		found = found || (h.Device == "simon" && h.Operational)
	}
	if !found {
		t.Error("the unmanaged device is not a host of the policy")
	}
	wantReject(t, n.apply(n.changeSet(n.owner, ops(add("other", 30*day)), nil)), "in use") // the same key

	// The authorization: a window of 1 hour.
	auth := &raftv1.AuthorizeUnmanagedCertificate{DeviceId: simon.DeviceId, LifetimeMs: 30 * day}
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.AuthorizeUnmanagedCertificate{DeviceId: n.owner.device,
		LifetimeMs: day}), nil)), "no unmanaged device")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(auth), nil)))
	var until int64
	if err := n.db.QueryRow(`SELECT issue_until_ms FROM unmanaged_devices WHERE device_id = ?`, simon.DeviceId).Scan(&until); err != nil ||
		until-n.f.now.UnixMilli() < UnmanagedIssueWindow.Milliseconds()-60_000 {
		t.Errorf("window: %d %v", until-n.f.now.UnixMilli(), err)
	}

	// The issue log: a certificate of 30 days is not an anomaly; one of 60 days is.
	node := n.f.manifest.GetNodes()[0].GetId()
	var login string
	if err := n.db.QueryRow(`SELECT login FROM users WHERE id = ?`, n.owner.user).Scan(&login); err != nil {
		t.Fatal(err)
	}
	groups, err := statemodel.Groups(ctx, n.db, simon.DeviceId, "", n.owner.user, login)
	if err != nil {
		t.Fatal(err)
	}
	cert := func(b byte, life int64) *raftv1.IssuedCert {
		return &raftv1.IssuedCert{Fingerprint: bytes.Repeat([]byte{b}, 32), DeviceId: simon.DeviceId, NodeId: node,
			Kind: "operational", Groups: groups, NotBeforeMs: 1000, NotAfterMs: 1000 + life}
	}
	mustApply(t, n.apply(n.issued(n.f.node, cert(1, 30*day), cert(2, 60*day))))
	for b, want := range map[byte]bool{1: false, 2: true} {
		var reason string
		_ = n.db.QueryRow(`SELECT reason FROM issue_anomalies WHERE fingerprint = ?`, bytes.Repeat([]byte{b}, 32)).Scan(&reason)
		if (reason != "") != want {
			t.Errorf("certificate %d: anomaly %q, want %v", b, reason, want)
		}
	}
}
