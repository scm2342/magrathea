package admin

import (
	"context"
	"database/sql"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/consent"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/reports"
)

// TestReportReaders (plan 65 §4, §7, §10; R-12, R-13, R-15): the readers of the identified values of each class
// through the API: a ticket first, then each node; an MCP session only of a version with MCP; the role monitor reads
// no statistics; a ticket of another user gives nothing; each user sees the reads of the own devices.
func TestReportReaders(t *testing.T) {
	first := ownerNode(t, nil)
	alice := first.c
	ctx := context.Background()
	setupLogin(t, alice, "alice")
	doc, _ := alice.NewID(ids.Document)
	if _, err := alice.Submit(ctx, Op(&raftv1.PutDocument{DocumentId: doc, Type: consent.TypeReporting,
		Title: "Diagnosis", Target: "network", Reporting: &signv1.ReportingGrant{Classes: []*signv1.ReportingClass{
			{Name: consent.ClassHealth}, {Name: consent.ClassPeerKinds}}}})); err != nil {
		t.Fatal(err)
	}
	state, err := sql.Open("sqlite", "file:"+filepath.Join(first.dir, "state.db")+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer state.Close()
	var hash []byte
	var laptop string
	if err := state.QueryRow(`SELECT hash FROM document_versions WHERE document_id = ?`, doc).Scan(&hash); err != nil {
		t.Fatal(err)
	}
	if err := state.QueryRow(`SELECT id FROM devices WHERE name = 'laptop'`).Scan(&laptop); err != nil {
		t.Fatal(err)
	}
	// Two stored values of the laptop in the store of the node (as the node keeps them after a report).
	local, err := sql.Open("sqlite", "file:"+filepath.Join(first.dir, "local.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer local.Close()
	for _, r := range []*signv1.DeviceReport{
		{VersionHash: hash, Seq: 1, Level: consent.LevelIdentified, Health: &signv1.ReportHealth{Version: "0.53.0",
			Access: reports.AccessOK, Certificate: reports.CertValid}},
		{VersionHash: hash, Seq: 1, Level: consent.LevelIdentified, PeerKinds: reports.NewHistogram()},
	} {
		payload, _ := proto.Marshal(r)
		if _, err := local.Exec(`INSERT INTO local_reports VALUES (?, 'usr_x', ?, ?, ?, ?, 86400000, ?)`, laptop, doc, hash,
			reports.Classes(r)[0], alice.Now().UnixMilli()-1000, payload); err != nil {
			t.Fatal(err)
		}
	}
	// S-503 (SR-2026-12-23): a value after its retention is not read, also before the next deletion step.
	old, _ := proto.Marshal(&signv1.DeviceReport{VersionHash: hash, Seq: 1, Level: consent.LevelIdentified,
		Health: &signv1.ReportHealth{Version: "0.52.0", Access: reports.AccessOK, Certificate: reports.CertValid}})
	if _, err := local.Exec(`INSERT INTO local_reports VALUES (?, 'usr_x', ?, ?, ?, ?, 1000, ?)`, laptop, doc, hash,
		consent.ClassHealth, alice.Now().UnixMilli()-5000, old); err != nil {
		t.Fatal(err)
	}
	// The owner: health (not peer-kinds: only the role debugger).
	res, err := alice.DeviceReports(ctx, &apiv1.StartReportReadRequest{All: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Reports) != 1 || res.Reports[0].GetClass() != consent.ClassHealth || res.Reports[0].GetDevice() != "laptop" ||
		len(res.Missing) != 0 || slices.Contains(res.Classes, consent.ClassPeerKinds) {
		t.Fatalf("the owner: %v", res)
	}
	// R-13: an MCP session, and no version permits MCP: S-501 (SR-2026-12-23), refused before the ticket (no read, no
	// notification of the devices).
	if res, err := alice.DeviceReports(ctx, &apiv1.StartReportReadRequest{All: true, Origin: "mcp-test"}); connect.CodeOf(
		err) != connect.CodeFailedPrecondition {
		t.Errorf("an MCP session: %v %v", res, err)
	}
	// The role debugger reads peer-kinds; a viewer can not read health; the role monitor reads no statistics.
	bob, _ := invite(t, alice, "bob", "debugger")
	setupLogin(t, bob, "bob")
	res, err = bob.DeviceReports(ctx, &apiv1.StartReportReadRequest{Devices: []string{"laptop"},
		Classes: []string{consent.ClassPeerKinds}})
	if err != nil || len(res.Reports) != 1 || res.Reports[0].GetClass() != consent.ClassPeerKinds {
		t.Fatalf("the debugger: %v %v", res, err)
	}
	vic, _ := invite(t, alice, "vic", "viewer")
	setupLogin(t, vic, "vic")
	if _, err := vic.DeviceReports(ctx, &apiv1.StartReportReadRequest{All: true,
		Classes: []string{consent.ClassHealth}}); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("a viewer reads health: %v", err)
	}
	mon, _ := invite(t, alice, "mona", "monitor")
	setupLogin(t, mon, "mona")
	if _, err := mon.ReportWindows(ctx, 0, ""); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("the role monitor reads the statistics: %v", err)
	}
	if w, err := alice.ReportWindows(ctx, 0, ""); err != nil || w.GetDocumentId() != doc {
		t.Errorf("the statistics of the owner: %v %v", w, err)
	}
	// A ticket of another user gives nothing.
	if err := vic.Admin(ctx, func(s apiv1connect.AdminServiceClient) error {
		_, err := s.GetDeviceReports(ctx, connect.NewRequest(&apiv1.GetDeviceReportsRequest{Ticket: res.Ticket}))
		return err
	}); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("the ticket of another user: %v", err)
	}
	// The user of the laptop sees the reads and all values of the own device; another user sees no read.
	own, vals, err := alice.OwnReports(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var readers []string
	for _, r := range own.GetReads() {
		readers = append(readers, r.GetReader()+"/"+strings.Join(r.GetDevices(), ","))
	}
	if len(own.GetReads()) != 2 || !slices.Contains(readers, "bob/laptop") || len(vals.Reports) != 2 {
		t.Errorf("the own reads %v, the own values %d", readers, len(vals.Reports))
	}
	// The persons who can read now: the role monitor reads nothing; a viewer reads only the path reports.
	var now []string
	for _, r := range own.GetReaders() {
		now = append(now, ReaderLine(r))
	}
	if want := []string{"alice: health, services, peers", "bob: health, services, peer-kinds", "vic: peers"}; !slices.Equal(now,
		want) {
		t.Errorf("the readers now %q, want %q", now, want)
	}
	// The notification of the laptop: one entry for each reader in the last 24 hours, no names (ListGrants, the
	// status of the agent).
	ag := alice.dev.(*Direct).Agent
	if _, err := ag.ListGrants(ctx); err != nil {
		t.Fatal(err)
	}
	if rr := ag.Status().GetReportReads(); len(rr) != 2 {
		t.Errorf("the reads in the status of the laptop: %v", rr)
	}
	// S-512 (SR-2026-12-23): a node with more values than one answer marks the answer as incomplete.
	tx, err := local.Begin()
	if err != nil {
		t.Fatal(err)
	}
	payload, _ := proto.Marshal(&signv1.DeviceReport{VersionHash: hash, Seq: 1, Level: consent.LevelIdentified,
		PeerKinds: reports.NewHistogram()})
	for i := range 5000 {
		if _, err := tx.Exec(`INSERT INTO local_reports VALUES (?, 'usr_x', ?, ?, ?, ?, 86400000, ?)`, laptop, doc, hash,
			consent.ClassPeerKinds, alice.Now().UnixMilli()-2000-int64(i), payload); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if _, vals, err := alice.OwnReports(ctx); err != nil || len(vals.Truncated) != 1 || len(vals.Reports) != 5000 {
		t.Errorf("more values than one answer: %v, %d values, %v", vals.Truncated, len(vals.Reports), err)
	}
	// The reads of all devices before the devices of vic and bob existed do not name them.
	for _, c := range []*Client{vic, bob} {
		if own, _, err := c.OwnReports(ctx); err != nil || len(own.GetReads()) != 0 {
			t.Errorf("the reads of another user: %v %v", own, err)
		}
	}
}
