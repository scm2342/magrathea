package fsm

import (
	"slices"
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/devfeature"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/sign"
)

// TestS443RevokedHost (S-443, SR-2026-12-19): a revocation of a host ends the identities of its services: a service
// that the host published is removed, and the host leaves a service of an admin. The names and the addresses are free
// (the addresses after the hold), so a new device with the same name can publish the same service. A node of an older
// release (without the gate check/fixes-0.52) keeps them.
func TestS443RevokedHost(t *testing.T) {
	for _, gate := range []bool{false, true} {
		t.Run(map[bool]string{false: "older node", true: "gate"}[gate], func(t *testing.T) {
			n := newAdminNet(t)
			if gate {
				n.enableAll()
			} else { // the gates ratchet: the older features are the first report
				node := n.f.manifest.GetNodes()[0].GetId()
				older := slices.DeleteFunc(Features(), func(f string) bool { return f == featureFixes052 })
				mustApply(t, n.apply(n.report(n.f.node, node, &raftv1.ReportNodeVersion{NodeId: node,
					BinaryVersion: "0.51.0", Features: older})))
			}
			web1, prf, key := n.keyedServiceHost("web1")
			share := n.group("share-web")
			mustApply(t, n.apply(n.changeSet(n.owner, ops(share, &raftv1.SetDeviceServices{Mode: ServicesProfiles}), nil)))
			mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.PutServiceOffer{TargetKind: "profile", TargetId: prf,
				Groups: []string{share.Id}, Max: 3, Approval: "none", ZoneNames: []string{"wiki"}}), nil)))
			mustApply(t, n.apply(n.serviceRequest(key, &signv1.DeviceServiceRequest{DeviceId: web1, TimeMs: n.now + 1,
				Name: "wiki", Ports: []uint32{443}, Groups: []string{"share-web"}, ZoneNames: []string{"wiki"}})))
			var wiki string
			if err := n.db.QueryRow(`SELECT id FROM services WHERE name = 'wiki'`).Scan(&wiki); err != nil {
				t.Fatal(err)
			}
			git := newID(t, ids.DeviceService, n.f.now)
			mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.PutService{Id: git, Name: "gitlab",
				HostIds: []string{web1}, Ports: []uint32{22}, Groups: []string{share.Id}}), nil)))

			mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetDeviceState{DeviceId: web1, State: "revoked"}),
				nil)))

			var state string
			if err := n.db.QueryRow(`SELECT state FROM services WHERE id = ?`, wiki).Scan(&state); err != nil {
				t.Fatal(err)
			}
			live := len(n.identities(wiki)) + len(n.identities(git))
			if !gate {
				if state != "active" || live != 2 {
					t.Fatalf("older node: wiki %s, %d identities; want the old result (active, 2)", state, live)
				}
				return
			}
			if state != "removed" || live != 0 {
				t.Fatalf("after the revocation of the host: wiki %s, %d identities; want removed, 0", state, live)
			}
			var held int
			if err := n.db.QueryRow(`SELECT count(*) FROM ip_allocations a JOIN service_identities i
				ON i.host_number = a.host_number WHERE i.device_id = ? AND a.device_id IS NULL
				AND a.reuse_after_ms > ? AND a.reuse_after_ms < 9223372036854775807`, web1, n.now).Scan(&held); err != nil ||
				held != 2 {
				t.Errorf("the addresses of the ended identities: %d held until their last certificate, %v", held, err)
			}

			// The replacement: a new device web1 of the same profile publishes the same service with the same names.
			k, _, err := sign.GenerateEd25519()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := n.db.Exec(`INSERT INTO tokens (id, network_id, hash, kind, user_id, profile_id, approval_mode,
				max_uses, uses, expires_ms, created_by, created_ms, revoked_ms, proof_pubkey) VALUES (?, ?, ?, 'profile', NULL,
				?, 'auto', 1, 0, ?, 'test', 1, NULL, NULL)`, newID(t, ids.Token, n.f.now), n.netID(), tokenHash("tok-new"),
				prf, n.now+3600_000); err != nil {
				t.Fatal(err)
			}
			var dev string
			mustApply(t, n.apply(n.enroll("tok-new", "web1", func(p *raftv1.EnrollDevice) {
				p.SigningPubkey, dev = k.Public().Key, p.DeviceId
			})))
			if _, err := n.db.Exec(`INSERT INTO device_postures (device_id, network_id, node_id, reported_ms,
				custom_settings, posture, features) VALUES (?, ?, ?, 1, 0, x'', ?)`, dev, n.netID(), n.nodeID(),
				devfeature.ServiceProxy); err != nil {
				t.Fatal(err)
			}
			mustApply(t, n.apply(n.serviceRequest(k, &signv1.DeviceServiceRequest{DeviceId: dev, TimeMs: n.now + 2,
				Name: "wiki", Ports: []uint32{443}, Groups: []string{"share-web"}, ZoneNames: []string{"wiki"}})))
			mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.PutService{Id: git, Name: "gitlab",
				HostIds: []string{dev}, Ports: []uint32{22}, Groups: []string{share.Id}}), nil)))
			if got := n.identities(git); len(got) != 1 || got["gitlab.web1"] == 0 {
				t.Errorf("the service of the admin on the new host: %v", got)
			}
		})
	}
}

// TestS443RemovedUser (S-443): the removal of a user revokes the devices of the user and ends the identities of their
// services.
func TestS443RemovedUser(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	carol := n.addUser("carol")
	if _, err := n.db.Exec(`INSERT INTO device_postures (device_id, network_id, node_id, reported_ms, custom_settings,
		posture, features) VALUES (?, ?, ?, 1, 0, x'', ?)`, carol.device, n.netID(), n.nodeID(),
		devfeature.ServiceProxy); err != nil {
		t.Fatal(err)
	}
	devs := n.group("devs")
	share := n.group("share-dev")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(devs, share, &raftv1.SetDeviceServices{Mode: ServicesAll}), nil)))
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetGroupMembers{GroupId: devs.Id, UserIds: []string{carol.user}},
		&raftv1.PutServiceOffer{TargetKind: "group", TargetId: devs.Id, Groups: []string{share.Id}, Max: 2,
			LifetimeMs: 8 * 3600_000, Approval: "none"}), nil)))
	mustApply(t, n.apply(n.serviceRequest(carol.key, &signv1.DeviceServiceRequest{DeviceId: carol.device,
		TimeMs: n.now + 1, Name: "demo", Ports: []uint32{8080}, Groups: []string{"share-dev"}})))
	var demo string
	if err := n.db.QueryRow(`SELECT id FROM services WHERE name = 'demo'`).Scan(&demo); err != nil {
		t.Fatal(err)
	}
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.RemoveUser{UserId: carol.user}), nil)))
	var state string
	if err := n.db.QueryRow(`SELECT state FROM services WHERE id = ?`, demo).Scan(&state); err != nil {
		t.Fatal(err)
	}
	if state != "removed" || len(n.identities(demo)) != 0 {
		t.Errorf("after the removal of the user: demo %s, identities %v", state, n.identities(demo))
	}
}
