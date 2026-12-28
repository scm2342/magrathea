package agent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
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
	"github.com/scm2342/magrathea/internal/devfeature"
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
	early   int    // the renewals only for the statement
	host    []byte // the certificate of the host (services_signed_test.go)
	err     error  // the error of the renewals only for the statement
	// statement gives the statement of the signing key (nil: none).
	statement func(id string, k *signv1.ServiceKeys) *signv1.Signed
}

func (f *fakeServiceAPI) RecordKeys(_ context.Context, s *signv1.Signed) error {
	k := &signv1.ServiceKeys{}
	if err := proto.Unmarshal(s.GetBody(), k); err != nil {
		return err
	}
	f.records, f.signed = append(f.records, k), append(f.signed, s)
	return nil
}

func (f *fakeServiceAPI) Renew(_ context.Context, id string, early bool) ([]byte, *signv1.Signed, error) {
	f.renews++
	if early {
		f.early++
		if f.err != nil {
			return nil, nil, f.err
		}
	}
	c, err := f.ca.Issue(pki.HostCertRequest{Name: f.name, Networks: []netip.Prefix{netip.MustParsePrefix("10.87.0.41/16")},
		Groups: []string{"mg:device-service", "share-git"}, PublicKey: f.records[len(f.records)-1].GetNebulaPubkey(),
		Lifetime: 24 * time.Hour}, time.Now())
	if err != nil {
		return nil, nil, err
	}
	pem, err := c.MarshalPEM()
	if f.statement == nil {
		return pem, nil, err
	}
	return pem, f.statement(id, f.records[len(f.records)-1]), err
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
	// S-432 (SR-2026-12-19): port 22 has no local backend, so the proxy does not open it.
	if r.IdentityID != id || r.Name != "gitlab" || r.CertName != svc.CertName || len(r.Ports) != 1 ||
		r.Ports[0] != (devservice.Port{Port: 443, Backend: "127.0.0.1:8443"}) ||
		!strings.Contains(string(r.NebulaConfig), "firewall") {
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
	if s := list(); s.GetState() != devservice.StateKey || s.GetPorts()[0].GetBackend() != "" ||
		!s.GetPorts()[0].GetNoBackend() {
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
	if s := list(); s.GetPorts()[0].GetBackend() != "127.0.0.1:8443" || s.GetPorts()[0].GetNoBackend() {
		t.Errorf("after the backend: %v", s)
	}
	if err := set("gitlab", 443, ""); err != nil {
		t.Fatal(err)
	}
	if s := list(); !s.GetPorts()[0].GetNoBackend() {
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
	ctx := context.WithValue(stranger(4242, 100, 77), grantedKey{}, actionService) // the check of the call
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
	// S-445 (SR-2026-12-19): a publish writes a new generation after the backends, so that a generation that came
	// between the request and the backends does not keep a port without its backend.
	if _, err := a.writeGeneration(&apiv1.ConfigBundle{ConfigVersion: 1, NebulaConfig: []byte(bridgeYAML)},
		certs{}); err != nil {
		t.Fatal(err)
	}
	before, _ := a.gens.Current()
	if _, err := publish(&localv1.PublishServiceRequest{Name: "wiki", Ports: []uint32{443, 8443}}); err != nil {
		t.Fatal(err)
	}
	if after, _ := a.gens.Current(); after <= before {
		t.Errorf("no new generation after a publish: %d, then %d", before, after)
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
	// S-432: the new port 80 without a given backend gets the same port on 127.0.0.1, written into the file.
	if b := backends()["wiki"]; len(b) != 2 || b[443] != "127.0.0.1:8080" || b[80] != "127.0.0.1:80" {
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

// TestServiceUserCalls (plan 61 §8, §9, use 3): the pre-approval needs the action service and a valid content; inside
// it, publish and start need only the action use (the lifetime ends with it); outside, the action service. Stop needs
// only the action use. The agent keeps the last request of each service; start sends it again; list shows the records
// and the pre-approval; StopAllServices (the tray, a disconnect) stops the active services that are not at their end.
func TestServiceUserCalls(t *testing.T) {
	dir := t.TempDir()
	a := newAgent(dir, nil)
	a.opt.Keys = FileKeys{Dir: filepath.Join(dir, "keys")}
	_, signer, err := a.opt.Keys.Make("")
	if err != nil {
		t.Fatal(err)
	}
	a.sign = signer
	a.own = unixUser(uint32(os.Getuid() + 1))
	a.state = &State{DeviceID: "dev_1", JoinedBy: "4242"}
	now := time.UnixMilli(1_000_000_000)
	a.opt.Now = func() time.Time { return now }
	var got []*signv1.DeviceServiceRequest
	a.requestService = func(_ context.Context, s *signv1.Signed) (*apiv1.RequestServiceResponse, error) {
		r := &signv1.DeviceServiceRequest{}
		if err := proto.Unmarshal(s.GetBody(), r); err != nil {
			t.Fatal(err)
		}
		got = append(got, r)
		if r.GetStop() {
			return &apiv1.RequestServiceResponse{ServiceId: "dsv_1", State: "stopped"}, nil
		}
		return &apiv1.RequestServiceResponse{ServiceId: "dsv_1", State: "active",
			EndMs: now.UnixMilli() + r.GetLifetimeMs()}, nil
	}
	l := &localService{a}
	base := stranger(4242, 100, 77)
	use := context.WithValue(base, grantedKey{}, actionUse)
	svc := context.WithValue(base, grantedKey{}, actionService)
	hour := time.Hour.Milliseconds()
	setAllow := func(ctx context.Context, al *localv1.ServiceAllow) error {
		_, err := l.SetServiceAllow(ctx, connect.NewRequest(&localv1.SetServiceAllowRequest{Allow: al}))
		return err
	}
	ports := func(r ...uint32) []*localv1.PortRange {
		var out []*localv1.PortRange
		for i := 0; i < len(r); i += 2 {
			out = append(out, &localv1.PortRange{From: r[i], To: r[i+1]})
		}
		return out
	}
	until := now.UnixMilli() + 2*hour
	for name, al := range map[string]*localv1.ServiceAllow{
		"no ports":    {Own: true, UntilMs: until},
		"all ports":   {Ports: ports(1, 30000, 30001, 65535), Own: true, UntilMs: until},
		"port 0":      {Ports: ports(0, 10), Own: true, UntilMs: until},
		"from > to":   {Ports: ports(20, 10), Own: true, UntilMs: until},
		"no audience": {Ports: ports(3000, 3999), UntilMs: until},
		"bad group":   {Ports: ports(3000, 3999), Groups: []string{"a b"}, UntilMs: until},
		"past":        {Ports: ports(3000, 3999), Own: true, UntilMs: now.UnixMilli() - 1},
		"31 days":     {Ports: ports(3000, 3999), Own: true, UntilMs: now.Add(31 * 24 * time.Hour).UnixMilli()},
		"17 ranges":   {Ports: ports(slices.Repeat([]uint32{80, 80}, 17)...), Own: true, UntilMs: until},
	} {
		if err := setAllow(svc, al); connect.CodeOf(err) != connect.CodeInvalidArgument {
			t.Errorf("%s: %v", name, err)
		}
	}
	publish := func(ctx context.Context, r *localv1.PublishServiceRequest) (*localv1.PublishServiceResponse, error) {
		resp, err := l.PublishService(ctx, connect.NewRequest(r))
		if err != nil {
			return nil, err
		}
		return resp.Msg, nil
	}
	dev := &localv1.PublishServiceRequest{Name: "dev", Ports: []uint32{3000}, Own: true}
	if _, err := publish(use, dev); connect.CodeOf(err) != connect.CodePermissionDenied || len(got) != 0 {
		t.Errorf("without a pre-approval, only the action use: %v", err)
	}
	if err := setAllow(svc, &localv1.ServiceAllow{Ports: ports(3000, 3999), Own: true, Groups: []string{"team"},
		UntilMs: until}); err != nil {
		t.Fatal(err)
	}
	resp, err := publish(use, dev)
	if err != nil || resp.GetState() != "active" || resp.GetEndMs() != until {
		t.Fatalf("inside the pre-approval: %v %v", resp, err)
	}
	if r := got[0]; !r.GetOwn() || r.GetLifetimeMs() != 2*hour || !slices.Equal(r.GetPorts(), []uint32{3000}) {
		t.Errorf("the request %v", r)
	}
	for name, r := range map[string]*localv1.PublishServiceRequest{
		"a port outside":  {Name: "x", Ports: []uint32{4000}, Own: true},
		"a group outside": {Name: "x", Ports: []uint32{3000}, Groups: []string{"other"}},
		"a longer life":   {Name: "x", Ports: []uint32{3000}, Own: true, LifetimeMs: 3 * hour},
	} {
		if _, err := publish(use, r); connect.CodeOf(err) != connect.CodePermissionDenied {
			t.Errorf("%s: %v", name, err)
		}
	}
	// S-433 (SR-2026-12-19): the ranges are local ports: a backend outside them, or a change of an existing backend,
	// needs the action service.
	for name, r := range map[string]*localv1.PublishServiceRequest{
		"a backend outside": {Name: "x", Ports: []uint32{3001}, Own: true,
			Backends: map[uint32]string{3001: "127.0.0.1:5432"}},
		"another backend of dev": {Name: "dev", Ports: []uint32{3000}, Own: true,
			Backends: map[uint32]string{3000: "127.0.0.1:3500"}},
	} {
		if _, err := publish(use, r); connect.CodeOf(err) != connect.CodePermissionDenied {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := publish(use, &localv1.PublishServiceRequest{Name: "web", Ports: []uint32{3001}, Own: true,
		Backends: map[uint32]string{3001: "[::1]:3999"}}); err != nil {
		t.Errorf("a backend inside the ranges: %v", err)
	}
	if _, err := l.RemoveService(svc, connect.NewRequest(&localv1.RemoveServiceRequest{Name: "web"})); err != nil {
		t.Fatal(err)
	}
	if _, err := publish(svc, &localv1.PublishServiceRequest{Name: "api", Ports: []uint32{8080},
		Groups: []string{"team"}, LifetimeMs: hour}); err != nil {
		t.Fatalf("outside, with the action service: %v", err)
	}
	if _, err := l.StopService(use, connect.NewRequest(&localv1.StopServiceRequest{Name: "dev"})); err != nil {
		t.Fatal(err)
	}
	if r := got[len(got)-1]; !r.GetStop() || r.GetName() != "dev" {
		t.Errorf("the stop %v", r)
	}
	lr, err := l.ListServices(use, connect.NewRequest(&localv1.ListServicesRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	if p := lr.Msg.GetPublished(); len(p) != 2 || p[0].GetName() != "api" || p[0].GetState() != "active" ||
		p[1].GetName() != "dev" || p[1].GetState() != "stopped" || lr.Msg.GetAllow().GetUntilMs() != until {
		t.Errorf("the list %v", lr.Msg)
	}
	if _, err := l.StartService(use, connect.NewRequest(&localv1.StartServiceRequest{Name: "nope"})); connect.CodeOf(err) != connect.CodeNotFound {
		t.Errorf("start of an unknown service: %v", err)
	}
	now = now.Add(time.Hour) // the rest of the pre-approval: 1 h; the record has 2 h
	if _, err := l.StartService(use, connect.NewRequest(&localv1.StartServiceRequest{Name: "dev"})); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("a start with a life longer than the rest of the pre-approval: %v", err)
	}
	sr, err := l.StartService(use, connect.NewRequest(&localv1.StartServiceRequest{Name: "dev", LifetimeMs: hour / 2}))
	if err != nil || sr.Msg.GetState() != "active" {
		t.Fatalf("start: %v %v", sr, err)
	}
	if r := got[len(got)-1]; r.GetStop() || !r.GetOwn() || r.GetLifetimeMs() != hour/2 || r.GetPorts()[0] != 3000 {
		t.Errorf("the start %v", r)
	}
	if _, err := l.SetServiceAllow(svc, connect.NewRequest(&localv1.SetServiceAllowRequest{Clear: true})); err != nil {
		t.Fatal(err)
	}
	if _, err := l.StartService(use, connect.NewRequest(&localv1.StartServiceRequest{Name: "dev"})); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("a start after the clear of the pre-approval: %v", err)
	}
	if off, pub := a.serviceCounts(now); off != 0 || pub != 1 { // api is at its end
		t.Errorf("the counts of the status: %d %d", off, pub)
	}
	n := len(got)
	all, err := l.StopAllServices(use, connect.NewRequest(&localv1.StopAllServicesRequest{}))
	if err != nil || !slices.Equal(all.Msg.GetStopped(), []string{"dev"}) || len(all.Msg.GetFailed()) != 0 {
		t.Errorf("StopAllServices: %v %v", all, err)
	}
	if _, pub := a.serviceCounts(now); pub != 0 {
		t.Errorf("the published count after the stops: %d", pub)
	}
	var stopped []string
	for _, r := range got[n:] {
		if r.GetStop() {
			stopped = append(stopped, r.GetName())
		}
	}
	if !slices.Equal(stopped, []string{"dev"}) {
		t.Errorf("the stop requests: %v", stopped)
	}
	pub, _ := a.publishedServices()
	if pub["api"].GetState() != "active" || pub["dev"].GetState() != "stopped" {
		t.Errorf("the records after the stops: %v", pub)
	}
	if _, err := l.RemoveService(svc, connect.NewRequest(&localv1.RemoveServiceRequest{Name: "api"})); err != nil {
		t.Fatal(err)
	}
	if pub, _ := a.publishedServices(); len(pub) != 1 {
		t.Errorf("the records after the removal: %v", pub)
	}
	other := context.WithValue(stranger(5000, 101, 77), grantedKey{}, actionService)
	if err := setAllow(other, &localv1.ServiceAllow{Ports: ports(3000, 3999), Own: true, UntilMs: until}); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("a pre-approval of another user: %v", err)
	}
}

// TestServiceUnixBackend (plan 64 §4): a backend on a unix socket is unix:<absolute path>; the agent checks the
// directories of the path and records the owner of the socket (the user who joined the host, else the caller). The
// list shows it with the owner. A publish with a unix socket backend needs the action service also inside the
// pre-approval.
func TestServiceUnixBackend(t *testing.T) {
	if !devfeature.UnixBackends() {
		t.Skip("a backend on a unix socket is only on Linux (plan 64 §4)")
	}
	dir := t.TempDir()
	a := newAgent(dir, nil)
	a.opt.Keys = FileKeys{Dir: filepath.Join(dir, "keys")}
	a.own = unixUser(uint32(os.Getuid() + 1))
	a.state = &State{DeviceID: "dev_1", JoinedBy: "4242"}
	var checked []string
	var refuse error
	a.unixCheck = func(path string, owner uint32) error {
		checked = append(checked, fmt.Sprintf("%s %d", path, owner))
		return refuse
	}
	const id = "dsi_01MA6VZFE0X4GD7MFFQVERK5EZ"
	svc := &apiv1.ServiceConfig{IdentityId: id, Name: "gitlab", CertName: "gitlab.web1.home.internal",
		Ports: []uint32{443}, NebulaConfig: []byte(bridgeYAML), Ip4: "10.87.0.41"}
	bundle := &apiv1.ConfigBundle{ConfigVersion: 1, NebulaConfig: []byte(bridgeYAML),
		Services: []*apiv1.ServiceConfig{svc}}
	if _, err := a.writeGeneration(bundle, certs{}); err != nil {
		t.Fatal(err)
	}
	l := &localService{a}
	set := func(ctx context.Context, backend string) error {
		_, err := l.SetServiceBackend(ctx, connect.NewRequest(&localv1.SetServiceBackendRequest{Name: "gitlab",
			Port: 443, Backend: backend}))
		return err
	}
	user := stranger(4242, 100, 77)
	for _, bad := range []string{"unix:run/app.sock", "unix:4242:/run/app.sock", "unix:/tmp/app.sock",
		"unix:/run/../etc/app.sock"} {
		if err := set(user, bad); connect.CodeOf(err) != connect.CodeInvalidArgument {
			t.Errorf("%s: %v", bad, err)
		}
	}
	refuse = errors.New("the directory /run/app is not owned by root or by the owner 4242")
	if err := set(user, "unix:/run/app/magrathea.sock"); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Errorf("a refused directory: %v", err)
	}
	refuse = nil
	if err := set(user, "unix:/run/app/magrathea.sock"); err != nil {
		t.Fatal(err)
	}
	b, err := devservice.ReadBackends(filepath.Join(dir, devservice.BackendsFile))
	if be, _ := b.Backend("gitlab", 443); err != nil || be != "unix:4242:/run/app/magrathea.sock" {
		t.Errorf("the stored backend: %q, %v", be, err)
	}
	r, err := l.ListServices(user, connect.NewRequest(&localv1.ListServicesRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	if p := r.Msg.GetServices()[0].GetPorts()[0]; p.GetBackend() != "unix:/run/app/magrathea.sock" || !p.GetUnix() ||
		p.GetOwnerUid() != 4242 {
		t.Errorf("the list: %v", p)
	}
	// S-478 (SR-2026-12-22): the rule is the user who joined the host, not the kind of the device: root sets the
	// backend on a host that the user 4242 joined, and the owner is 4242.
	if err := set(stranger(0, 101, 78), "unix:/run/app/magrathea.sock"); err != nil {
		t.Fatal(err)
	}
	if got := checked[len(checked)-1]; got != "/run/app/magrathea.sock 4242" {
		t.Errorf("the owner of root on a host that a user joined: %s", got)
	}
	// Root on a device of a profile (no user joined it): the owner is root.
	a.state.JoinedBy = ""
	root := stranger(0, 101, 78)
	if err := set(root, "unix:/run/app/magrathea.sock"); err != nil {
		t.Fatal(err)
	}
	if got := checked[len(checked)-1]; got != "/run/app/magrathea.sock 0" {
		t.Errorf("the owner of root: %s", got)
	}
	// S-479 (SR-2026-12-22): a publish with a unix socket backend asks for the action service before the agent
	// looks at the path. A caller with only the action use learns nothing about the path.
	n := len(checked)
	_, err = l.PublishService(stranger(4242, 100, 77), connect.NewRequest(&localv1.PublishServiceRequest{Name: "x",
		Ports: []uint32{3000}, Own: true, Backends: map[uint32]string{3000: "unix:/var/lib/magrathea/x/s.sock"}}))
	if connect.CodeOf(err) != connect.CodePermissionDenied || len(checked) != n {
		t.Errorf("a publish with a unix socket backend and only the action use: %v, the checks %q", err, checked[n:])
	}
	// The pre-approval does not cover a unix socket backend.
	al := &localv1.ServiceAllow{Ports: []*localv1.PortRange{{From: 1, To: 65000}}, Own: true,
		UntilMs: time.Now().Add(time.Hour).UnixMilli()}
	if !backendsInside(al, map[uint32]string{3000: "127.0.0.1:3000"}, nil) {
		t.Error("a loopback backend inside the pre-approval")
	}
	if backendsInside(al, map[uint32]string{3000: "unix:4242:/run/app/magrathea.sock"},
		map[uint32]string{3000: "unix:4242:/run/app/magrathea.sock"}) {
		t.Error("a unix socket backend inside the pre-approval")
	}
}
