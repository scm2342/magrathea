package server

import (
	"context"
	"encoding/hex"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/slackhq/nebula/cert"
	"google.golang.org/protobuf/proto"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/machine"
	"github.com/scm2342/magrathea/internal/sign"
)

// TestGatekeeperRestriction (plan 79 §4.4, step b): a cause of a gatekeeper restricts the device as the consent gate:
// the blocklist has its operational certificates with other groups, the renewal gives only mg:restricted (also for an
// auto-restricted device, G-06: its certificate with mg:new-device is blocked), the configuration of the server node
// accepts mg:restricted at the API port without a document (G-01). A gatekeeper key reaches no procedure yet.
func TestGatekeeperRestriction(t *testing.T) {
	e := newEnv(t, time.Second)
	ctx := context.Background()
	if err := e.srv.ReportVersion(ctx, nil); err != nil {
		t.Fatal(err)
	}
	laptop := e.enroll(e.net.OwnerToken, "laptop")
	if _, err := e.state.Exec(`UPDATE users SET state = 'active'`); err != nil {
		t.Fatal(err)
	}
	gid := mustID(ids.Group)
	gk := mustID(ids.Gatekeeper)
	key, _, _ := sign.GenerateEd25519()
	if res := e.changeSet(laptop, &raftv1.Operation{Op: &raftv1.Operation_CreateGroup{CreateGroup: &raftv1.CreateGroup{
		Id: gid, Name: "managed"}}}, &raftv1.Operation{Op: &raftv1.Operation_SetDeviceGroups{SetDeviceGroups: &raftv1.SetDeviceGroups{
		DeviceId: laptop.id, GroupIds: []string{gid}}}}, &raftv1.Operation{Op: &raftv1.Operation_CreateGatekeeper{
		CreateGatekeeper: &raftv1.CreateGatekeeper{Id: gk, Name: "wonko", PublicKey: key.Public().Key,
			Settings: &raftv1.GatekeeperSettings{ScopeKind: "group", ScopeId: gid, Mode: "verdict",
				ExpiresMs: time.Now().Add(time.Hour).UnixMilli()}}}}); res.Rejected() {
		t.Fatal(res.Reason)
	}
	// The API port of the server node accepts mg:restricted (no document in the network).
	snap, err := e.srv.config(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if fw := string(snap.bundles[e.net.NodeID].GetNebulaConfig()); !strings.Contains(fw, "mg:restricted") {
		t.Errorf("the configuration of the server node does not accept mg:restricted:\n%s", fw)
	}
	// A gatekeeper key reaches no procedure (its service comes with the verdicts).
	if m, err := e.srv.lookupMachine(ctx, key.Public().ID()); err != nil || m.kind != machine.Gatekeeper || m.id != gk {
		t.Fatalf("the gatekeeper key: %+v %v", m, err)
	}
	for proc, msg := range map[string]proto.Message{
		apiv1connect.AgentServiceGetManifestsProcedure: &apiv1.GetManifestsRequest{},
		apiv1connect.ConfigServiceExportProcedure:      &apiv1.ExportRequest{},
	} {
		body, _ := proto.Marshal(msg)
		header, err := sign.SignRequest(key, http.MethodPost, proc, e.net.NodeID, "", body, time.Now(), nil)
		if err != nil {
			t.Fatal(err)
		}
		if code := e.post(proc, msg, header); code != http.StatusForbidden {
			t.Errorf("a gatekeeper calls %s: %d", proc, code)
		}
	}

	if _, err := laptop.client.Renew(ctx, connect.NewRequest(&apiv1.RenewRequest{Operational: true})); err != nil {
		t.Fatal(err)
	}
	if _, err := e.srv.replicate(ctx, e.srv.issueLog()); err != nil {
		t.Fatal(err)
	}
	full, err := column(ctx, e.state, `SELECT hex(fingerprint) FROM issued_certs WHERE device_id = ? AND kind = 'operational'`,
		laptop.id)
	if err != nil || len(full) == 0 {
		t.Fatalf("operational certificates: %v %v", full, err)
	}
	// The cause (the verdicts come with the command of the gatekeeper) and the auto-restriction.
	if _, err := e.state.Exec(`INSERT INTO device_restrictions VALUES (?, ?, 'verdict', 1, 0, 'no-agent', '')`, laptop.id,
		gk); err != nil {
		t.Fatal(err)
	}
	if _, err := e.state.Exec(`UPDATE devices SET restricted_until_ms = ? WHERE id = ?`, time.Now().Add(time.Hour).UnixMilli(),
		laptop.id); err != nil {
		t.Fatal(err)
	}
	blocked := func() []string {
		bl, err := e.srv.blocklist(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, fp := range bl {
			out = append(out, strings.ToUpper(hex.EncodeToString(fp)))
		}
		return out
	}
	for _, fp := range full {
		if !slices.Contains(blocked(), fp) {
			t.Errorf("the certificate %s with all groups of a restricted device is not on the blocklist", fp)
		}
	}
	// A certificate with only mg:new-device is blocked too.
	for _, q := range []string{`DELETE FROM issued_cert_groups WHERE fingerprint IN (SELECT fingerprint FROM issued_certs
		WHERE device_id = ? AND kind = 'operational')`, `INSERT INTO issued_cert_groups SELECT fingerprint, 'mg:new-device'
		FROM issued_certs WHERE device_id = ? AND kind = 'operational'`} {
		if _, err := e.state.Exec(q, laptop.id); err != nil {
			t.Fatal(err)
		}
	}
	for _, fp := range full {
		if !slices.Contains(blocked(), fp) {
			t.Errorf("the certificate %s with mg:new-device of a restricted device is not on the blocklist", fp)
		}
	}
	r, err := laptop.client.Renew(ctx, connect.NewRequest(&apiv1.RenewRequest{Operational: true}))
	if err != nil {
		t.Fatal(err)
	}
	c, _, err := cert.UnmarshalCertificateFromPEM(r.Msg.GetCerts().GetOperationalCert())
	if err != nil || !slices.Equal(c.Groups(), []string{"mg:restricted"}) {
		t.Fatalf("the certificate of a device with a gatekeeper cause: %v %v", c, err)
	}
	fp, _ := c.Fingerprint()
	if slices.Contains(blocked(), strings.ToUpper(fp)) {
		t.Error("the certificate with only mg:restricted is on the blocklist")
	}
}
