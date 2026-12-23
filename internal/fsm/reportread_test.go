package fsm

import (
	"slices"
	"testing"
)

// TestDeviceReportReads (plan 65 §4): the notification of the device has one entry for each reader in the time, the
// newest read with all classes of the reader; a read of all devices names only the devices that existed then; an
// older read and a read of another device are not in it.
func TestDeviceReportReads(t *testing.T) {
	n := newNet(t)
	mustApply(t, n.apply(n.enroll("token value", "laptop", nil)))
	var id string
	var created int64
	if err := n.db.QueryRow(`SELECT id, created_ms FROM devices WHERE name = 'laptop'`).Scan(&id, &created); err != nil {
		t.Fatal(err)
	}
	net := n.f.payload.GetNetworkId()
	for _, r := range []struct {
		id, user, classes string
		all               int
		ms                int64
		device            string
	}{
		{"rr_1", "usr_bob", "health", 0, created + 10, id},
		{"rr_2", "usr_bob", "peer-kinds", 0, created + 20, id},
		{"rr_3", "usr_vic", "peers", 1, created + 30, ""},
		{"rr_4", "usr_old", "health", 1, created - 1, ""},    // before the device existed
		{"rr_5", "usr_eve", "health", 0, created + 40, "x"},  // another device
		{"rr_6", "usr_ann", "health", 0, created - 5000, id}, // before the time
	} {
		n.exec(`INSERT INTO report_reads VALUES (?, ?, ?, '', ?, ?, 0, 1, ?)`, r.id, net, r.user, r.all, r.classes, r.ms)
		if r.device != "" {
			n.exec(`INSERT INTO report_read_devices VALUES (?, ?)`, r.id, r.device)
		}
	}
	reads, err := DeviceReportReads(ctx, n.db, id, created-1000)
	if err != nil {
		t.Fatal(err)
	}
	if len(reads) != 2 || reads[0].TimeMs != created+30 || !slices.Equal(reads[0].Classes, []string{"peers"}) ||
		reads[1].TimeMs != created+20 || !slices.Equal(reads[1].Classes, []string{"peer-kinds", "health"}) {
		t.Errorf("the reads %+v", reads)
	}
}
