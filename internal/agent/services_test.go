package agent

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/devservice"
	"github.com/scm2342/magrathea/internal/pki"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/proto"
)

// fakeServiceAPI records the calls of the service step; Renew issues with a test CA.
type fakeServiceAPI struct {
	ca      *pki.CA
	records []*signv1.ServiceKeys
	signed  []*signv1.Signed
	renews  int
	name    string // the name in the certificate
}

func (f *fakeServiceAPI) RecordKeys(_ context.Context, s *signv1.Signed) error {
	k := &signv1.ServiceKeys{}
	if err := proto.Unmarshal(s.GetBody(), k); err != nil {
		return err
	}
	f.records, f.signed = append(f.records, k), append(f.signed, s)
	return nil
}

func (f *fakeServiceAPI) Renew(_ context.Context, _ string) ([]byte, error) {
	f.renews++
	c, err := f.ca.Issue(pki.HostCertRequest{Name: f.name, Networks: []netip.Prefix{netip.MustParsePrefix("10.87.0.41/16")},
		Groups: []string{"mg:device-service", "share-git"}, PublicKey: f.records[len(f.records)-1].GetNebulaPubkey(),
		Lifetime: 24 * time.Hour}, time.Now())
	if err != nil {
		return nil, err
	}
	return c.MarshalPEM()
}

// TestServiceStep (plan 61 §5, §8): the agent records the key of a service identity with a statement of the device
// key, gets the certificate when the bundle has the recorded key, and writes the run file (with the local backends)
// and the certificate into the generation; the key is not in the generation. A certificate with another name is
// refused. With encrypted device keys and without the credential services-key, the device can not host services.
func TestServiceStep(t *testing.T) {
	dir := t.TempDir()
	a := newAgent(dir, nil)
	a.opt.Keys = FileKeys{Dir: filepath.Join(dir, "keys")}
	_, signer, err := a.opt.Keys.Make("")
	if err != nil {
		t.Fatal(err)
	}
	a.sign = signer
	a.state = &State{DeviceID: "dev_1"}
	ca, err := pki.NewCA("test", 48*time.Hour, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	caPEM, err := ca.Cert.MarshalPEM()
	if err != nil {
		t.Fatal(err)
	}
	const id = "dsi_01MA6VZFE0X4GD7MFFQVERK5EZ"
	svc := &apiv1.ServiceConfig{IdentityId: id, ServiceId: "dsv_1", Name: "gitlab", CertName: "gitlab.web1.home.internal",
		Ports: []uint32{443, 22}, NebulaConfig: []byte(bridgeYAML), Ip4: "10.87.0.41", Ip6: "fd00::41"}
	bundle := &apiv1.ConfigBundle{ConfigVersion: 1, NebulaConfig: []byte(bridgeYAML), CaBundle: caPEM,
		Services: []*apiv1.ServiceConfig{svc}}
	if _, err := a.writeGeneration(bundle, certs{}); err != nil {
		t.Fatal(err)
	}
	api := &fakeServiceAPI{ca: ca, name: svc.CertName}
	ctx := context.Background()

	// 1. No key in the bundle: the agent makes it and records it.
	if err := a.serviceStep(ctx, api); err != nil {
		t.Fatal(err)
	}
	if len(api.records) != 1 || api.renews != 0 {
		t.Fatalf("records %d renews %d", len(api.records), api.renews)
	}
	rec := api.records[0]
	if rec.GetVersion() != 1 || rec.GetIdentityId() != id || rec.GetDeviceId() != "dev_1" ||
		len(rec.GetNebulaPubkey()) != 32 {
		t.Fatalf("statement %+v", rec)
	}
	if err := sign.VerifyAll(sign.PurposeServiceKeys, api.signed[0], signer.Public()); err != nil {
		t.Fatalf("the statement is not signed by the device key: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "current", id+devservice.RunExt)); err == nil {
		t.Fatal("service files without the recorded key")
	}

	// 2. The bundle has the recorded key: the certificate and the files, with the local backend of port 443.
	if err := os.WriteFile(filepath.Join(dir, devservice.BackendsFile),
		[]byte(`{"gitlab": {"443": "127.0.0.1:8443"}, "other": {"80": "10.0.0.1:80"}}`), 0o640); err != nil {
		t.Fatal(err)
	}
	svc.NebulaPubkey = rec.GetNebulaPubkey()
	if _, err := a.writeGeneration(bundle, certs{}); err != nil {
		t.Fatal(err)
	}
	if err := a.serviceStep(ctx, api); err != nil {
		t.Fatal(err)
	}
	if len(api.records) != 1 || api.renews != 1 {
		t.Fatalf("records %d renews %d", len(api.records), api.renews)
	}
	r, err := devservice.ReadRunFile(filepath.Join(dir, "current", id+devservice.RunExt))
	if err != nil {
		t.Fatal(err)
	}
	if r.IdentityID != id || r.Name != "gitlab" || r.CertName != svc.CertName || len(r.Ports) != 2 ||
		r.Ports[0] != (devservice.Port{Port: 443, Backend: "127.0.0.1:8443"}) ||
		r.Ports[1] != (devservice.Port{Port: 22, Backend: "127.0.0.1:22"}) || !strings.Contains(string(r.NebulaConfig), "firewall") {
		t.Errorf("run file %+v", r)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "current", id+devservice.RunExt))
	key, err := os.ReadFile(filepath.Join(dir, devservice.KeysDir, id+devservice.KeyExt))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, key) || bytes.Contains(raw, []byte("PRIVATE KEY")) {
		t.Error("the run file has the key")
	}
	if _, err := os.Stat(filepath.Join(dir, "current", id+devservice.CertExt)); err != nil {
		t.Errorf("no certificate in the generation: %v", err)
	}

	// 3. A valid certificate: no call.
	if err := a.serviceStep(ctx, api); err != nil || api.renews != 1 || len(api.records) != 1 {
		t.Fatalf("a second step: %v, renews %d", err, api.renews)
	}

	// 4. The state has no key (until the new bundle, this run recorded it): no new key.
	svc.NebulaPubkey = nil
	if _, err := a.writeGeneration(bundle, certs{}); err != nil {
		t.Fatal(err)
	}
	if err := a.serviceStep(ctx, api); err != nil || len(api.records) != 2 ||
		!bytes.Equal(api.records[1].GetNebulaPubkey(), rec.GetNebulaPubkey()) {
		t.Fatalf("a record of the recorded key: %v, %d records", err, len(api.records))
	}
	// R-07: the state ended the key (a new device key of the host; a new run of the agent): a new key, and the old
	// certificate is not used again.
	a.serviceKeysSent.Clear()
	if err := a.serviceStep(ctx, api); err != nil || len(api.records) != 3 ||
		bytes.Equal(api.records[2].GetNebulaPubkey(), rec.GetNebulaPubkey()) {
		t.Fatalf("a new key after the end of the key: %v, %d records", err, len(api.records))
	}
	if c := a.serviceCert(id); len(c) != 0 {
		t.Error("the certificate of the old key is still used")
	}
	rec = api.records[2]

	// 5. A certificate with another name is refused.
	svc.NebulaPubkey = rec.GetNebulaPubkey()
	if _, err := a.writeGeneration(bundle, certs{}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "current", id+devservice.CertExt)); err == nil {
		t.Fatal("a certificate in the generation after the end of the key")
	}
	api.name = "gitlab.other.home.internal"
	if err := a.serviceStep(ctx, api); err == nil || !strings.Contains(err.Error(), "name") {
		t.Errorf("a certificate with another name: %v", err)
	}

	// 6. Encrypted device keys without services-key: no service keys.
	a.opt.Keys = SealedKeys{Dir: filepath.Join(dir, "keys")}
	if _, err := a.serviceKeys(); err != errNoServiceKeys {
		t.Errorf("sealed keys without services-key: %v", err)
	}
	a.opt.ServicesKey = bytes.Repeat([]byte{1}, 32)
	if k, err := a.serviceKeys(); err != nil || k.Store == nil {
		t.Errorf("sealed keys with services-key: %v", err)
	}
}

// TestServiceBackendCall (plan 61 §8): the list of the services of the device with the state and the backends; a
// local backend only in 127.0.0.0/8 or ::1, only for a port of the service; only the user who joined the host (or root,
// or the user of the agent) sets it, another user needs service-other. The backend goes into the run file.
func TestServiceBackendCall(t *testing.T) {
	dir := t.TempDir()
	a := newAgent(dir, nil)
	a.opt.Keys = FileKeys{Dir: filepath.Join(dir, "keys")}
	a.own = unixUser(uint32(os.Getuid() + 1))
	a.state = &State{DeviceID: "dev_1"}
	const id = "dsi_01MA6VZFE0X4GD7MFFQVERK5EZ"
	svc := &apiv1.ServiceConfig{IdentityId: id, Name: "gitlab", CertName: "gitlab.web1.home.internal",
		Ports: []uint32{443}, NebulaConfig: []byte(bridgeYAML), Ip4: "10.87.0.41"}
	bundle := &apiv1.ConfigBundle{ConfigVersion: 1, NebulaConfig: []byte(bridgeYAML),
		Services: []*apiv1.ServiceConfig{svc}}
	if _, err := a.writeGeneration(bundle, certs{}); err != nil {
		t.Fatal(err)
	}
	l := &localService{a}
	ctx := stranger(4242, 100, 77)
	list := func() *localv1.LocalService {
		t.Helper()
		r, err := l.ListServices(ctx, connect.NewRequest(&localv1.ListServicesRequest{}))
		if err != nil || len(r.Msg.GetServices()) != 1 {
			t.Fatalf("list: %v %v", r, err)
		}
		return r.Msg.GetServices()[0]
	}
	if s := list(); s.GetState() != devservice.StateKey || s.GetPorts()[0].GetBackend() != "127.0.0.1:443" ||
		!s.GetPorts()[0].GetDefaultBackend() {
		t.Errorf("before the key: %v", s)
	}
	set := func(name string, port uint32, backend string) error {
		_, err := l.SetServiceBackend(ctx, connect.NewRequest(&localv1.SetServiceBackendRequest{Name: name, Port: port,
			Backend: backend}))
		return err
	}
	if err := set("gitlab", 443, "127.0.0.1:8443"); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("another user: %v", err)
	}
	a.state.JoinedBy = strconv.Itoa(4242)
	for _, c := range []struct {
		name    string
		port    uint32
		backend string
		code    connect.Code
	}{
		{"gitlab", 443, "10.0.0.1:443", connect.CodeInvalidArgument},
		{"gitlab", 22, "127.0.0.1:22", connect.CodeInvalidArgument},
		{"wiki", 443, "127.0.0.1:8443", connect.CodeNotFound},
	} {
		if err := set(c.name, c.port, c.backend); connect.CodeOf(err) != c.code {
			t.Errorf("%s %d %s: %v", c.name, c.port, c.backend, err)
		}
	}
	if err := set("gitlab", 443, "127.0.0.1:8443"); err != nil {
		t.Fatal(err)
	}
	if s := list(); s.GetPorts()[0].GetBackend() != "127.0.0.1:8443" || s.GetPorts()[0].GetDefaultBackend() {
		t.Errorf("after the backend: %v", s)
	}
	if err := set("gitlab", 443, ""); err != nil {
		t.Fatal(err)
	}
	if s := list(); !s.GetPorts()[0].GetDefaultBackend() {
		t.Errorf("after the reset: %v", s)
	}
}

// TestServicePublishCall (plan 61 §4.3, §8): publish and remove through the agent socket. The agent signs the request
// with the device key (purpose service-request), with a later time for each request; only the user who joined the
// host (or root, or the user of the agent) publishes, another user needs service-other. A backend only for a port of
// the service, only in 127.0.0.0/8 or ::1. A change keeps the backends of the ports that stay; a refused request
// changes no backend; a removal removes the backends.
func TestServicePublishCall(t *testing.T) {
	dir := t.TempDir()
	a := newAgent(dir, nil)
	a.opt.Keys = FileKeys{Dir: filepath.Join(dir, "keys")}
	_, signer, err := a.opt.Keys.Make("")
	if err != nil {
		t.Fatal(err)
	}
	a.sign = signer
	a.own = unixUser(uint32(os.Getuid() + 1))
	a.state = &State{DeviceID: "dev_1"}
	a.opt.Now = func() time.Time { return time.UnixMilli(1_000_000) } // the same time for each request
	var got []*signv1.DeviceServiceRequest
	var refuse error
	a.requestService = func(_ context.Context, s *signv1.Signed) (*apiv1.RequestServiceResponse, error) {
		if err := sign.VerifyAll(sign.PurposeServiceRequest, s, signer.Public()); err != nil {
			t.Errorf("the request is not signed by the device key: %v", err)
		}
		r := &signv1.DeviceServiceRequest{}
		if err := proto.Unmarshal(s.GetBody(), r); err != nil {
			t.Fatal(err)
		}
		if refuse != nil {
			return nil, refuse
		}
		got = append(got, r)
		return &apiv1.RequestServiceResponse{ServiceId: "dsv_1", State: "pending"}, nil
	}
	l := &localService{a}
	ctx := stranger(4242, 100, 77)
	publish := func(r *localv1.PublishServiceRequest) (*localv1.PublishServiceResponse, error) {
		resp, err := l.PublishService(ctx, connect.NewRequest(r))
		if err != nil {
			return nil, err
		}
		return resp.Msg, nil
	}
	backends := func() devservice.Backends {
		t.Helper()
		b, err := devservice.ReadBackends(filepath.Join(dir, devservice.BackendsFile))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	wiki := &localv1.PublishServiceRequest{Name: "wiki", Ports: []uint32{8443, 443, 443}, Groups: []string{"web", "a"},
		ZoneNames: []string{"wiki"}, Backends: map[uint32]string{443: "127.0.0.1:8080", 8443: "[::1]:9443"}}
	if _, err := publish(wiki); connect.CodeOf(err) != connect.CodePermissionDenied || len(got) != 0 {
		t.Errorf("another user: %v", err)
	}
	a.state.JoinedBy = strconv.Itoa(4242)
	for _, c := range []map[uint32]string{{22: "127.0.0.1:22"}, {443: "10.0.0.1:443"}} {
		bad := proto.Clone(wiki).(*localv1.PublishServiceRequest)
		bad.Backends = c
		if _, err := publish(bad); connect.CodeOf(err) != connect.CodeInvalidArgument || len(got) != 0 {
			t.Errorf("the backends %v: %v", c, err)
		}
	}
	resp, err := publish(wiki)
	if err != nil || resp.GetServiceId() != "dsv_1" || resp.GetState() != "pending" {
		t.Fatalf("publish: %v %v", resp, err)
	}
	if r := got[0]; r.GetVersion() != 1 || r.GetDeviceId() != "dev_1" || r.GetName() != "wiki" || r.GetRemove() ||
		!slices.Equal(r.GetPorts(), []uint32{443, 8443}) || !slices.Equal(r.GetGroups(), []string{"a", "web"}) ||
		!slices.Equal(r.GetZoneNames(), []string{"wiki"}) || r.GetTimeMs() != 1_000_000 {
		t.Errorf("the request %v", r)
	}
	if b := backends()["wiki"]; len(b) != 2 || b[443] != "127.0.0.1:8080" || b[8443] != "[::1]:9443" {
		t.Errorf("the backends after publish: %v", b)
	}
	refuse = connect.NewError(connect.CodeFailedPrecondition, errors.New("not a group of the offer"))
	if _, err := publish(&localv1.PublishServiceRequest{Name: "wiki", Ports: []uint32{443}}); err == nil {
		t.Error("a refused request")
	}
	if b := backends()["wiki"]; len(b) != 2 {
		t.Errorf("a refused request changed the backends: %v", b)
	}
	refuse = nil
	if _, err := publish(&localv1.PublishServiceRequest{Name: "wiki", Ports: []uint32{443, 80}, Groups: []string{"a"}}); err != nil {
		t.Fatal(err)
	}
	if b := backends()["wiki"]; len(b) != 1 || b[443] != "127.0.0.1:8080" {
		t.Errorf("the backends after a change: %v", b)
	}
	if _, err := l.RemoveService(ctx, connect.NewRequest(&localv1.RemoveServiceRequest{Name: "wiki"})); err != nil {
		t.Fatal(err)
	}
	if r := got[len(got)-1]; !r.GetRemove() || r.GetName() != "wiki" || len(r.GetPorts()) != 0 {
		t.Errorf("the removal %v", r)
	}
	if _, ok := backends()["wiki"]; ok {
		t.Error("the backends after the removal")
	}
	for i := 1; i < len(got); i++ {
		if got[i].GetTimeMs() <= got[i-1].GetTimeMs() {
			t.Errorf("request %d has the time %d, not later than %d", i, got[i].GetTimeMs(), got[i-1].GetTimeMs())
		}
	}
}
