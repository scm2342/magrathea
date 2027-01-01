package agent

import (
	"context"
	"net/netip"
	"testing"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/internal/callertable"
	"github.com/scm2342/magrathea/internal/pki"
	"google.golang.org/protobuf/proto"
)

// TestEpochRenewalDelay (plan 77 §4.1, review F8): a change of cert_groups that adds or changes only an mg:epoch-
// group renews after a random delay of up to 10 minutes (a mass change of the identity epoch renews each device of
// the group); each other change of the groups renews at once, also during the delay.
func TestEpochRenewalDelay(t *testing.T) {
	if pki.GroupEpochPrefix != callertable.EpochPrefix {
		t.Fatalf("the epoch prefix: pki %q, callertable %q", pki.GroupEpochPrefix, callertable.EpochPrefix)
	}
	for _, c := range []struct {
		name   string
		cert   []string
		bundle []string
		wait   time.Duration // 0: at once
	}{
		{"an added epoch", []string{pki.GroupMember, "dev", "u:alice"},
			[]string{"dev", pki.GroupMember, "mg:epoch-3", "u:alice"}, 7 * time.Minute},
		{"a changed epoch", []string{pki.GroupMember, "dev", "mg:epoch-3", "u:alice"},
			[]string{"dev", pki.GroupMember, "mg:epoch-4", "u:alice"}, 7 * time.Minute},
		{"an added group", []string{pki.GroupMember, "dev", "u:alice"},
			[]string{"dev", pki.GroupMember, "ops", "u:alice"}, 0},
		{"a removed group", []string{pki.GroupMember, "dev", "u:alice"},
			[]string{pki.GroupMember, "u:alice"}, 0},
		{"an epoch and a removed group", []string{pki.GroupMember, "dev", "u:alice"},
			[]string{pki.GroupMember, "mg:epoch-3", "u:alice"}, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			x := newAccessAgent(t)
			x.a.epochJitter = func() time.Duration { return 7 * time.Minute }
			crt, err := x.ca.Issue(pki.HostCertRequest{Name: "laptop.alice.home.internal", PublicKey: x.pub,
				Networks: []netip.Prefix{netip.MustParsePrefix("10.87.0.5/16")}, Groups: c.cert,
				Lifetime: 8 * time.Hour}, x.now.Add(-time.Minute))
			if err != nil {
				t.Fatal(err)
			}
			op, _ := crt.MarshalPEM()
			raw, _ := proto.Marshal(&apiv1.ConfigBundle{NebulaConfig: []byte("lighthouse:\n  interval: 60\n"),
				CertGroups: c.bundle})
			if _, err := x.a.gens.Write(map[string][]byte{"bundle.pb": raw, "operational.crt": op,
				"bootstrap.crt": x.issue(t, x.now.Add(-time.Hour), 90*24*time.Hour)}); err != nil {
				t.Fatal(err)
			}
			ctx := context.Background()
			_ = x.a.renew(ctx, nil)
			if c.wait == 0 {
				if len(x.calls) != 1 || !x.calls[0].GetOperational() {
					t.Fatalf("not at once: %d calls", len(x.calls))
				}
				return
			}
			if len(x.calls) != 0 {
				t.Fatalf("an epoch change renewed at once: %d calls", len(x.calls))
			}
			x.now = x.now.Add(c.wait - time.Second)
			if _ = x.a.renew(ctx, nil); len(x.calls) != 0 {
				t.Fatalf("a renewal before the end of the delay: %d calls", len(x.calls))
			}
			x.now = x.now.Add(time.Second)
			if _ = x.a.renew(ctx, nil); len(x.calls) != 1 || !x.calls[0].GetOperational() {
				t.Fatalf("no renewal at the end of the delay: %d calls", len(x.calls))
			}
		})
	}
	// During the delay, a change of another group renews at once.
	x := newAccessAgent(t)
	x.a.epochJitter = func() time.Duration { return 9 * time.Minute }
	write := func(cert, bundle []string) {
		crt, err := x.ca.Issue(pki.HostCertRequest{Name: "laptop.alice.home.internal", PublicKey: x.pub,
			Networks: []netip.Prefix{netip.MustParsePrefix("10.87.0.5/16")}, Groups: cert, Lifetime: 8 * time.Hour},
			x.now.Add(-time.Minute))
		if err != nil {
			t.Fatal(err)
		}
		op, _ := crt.MarshalPEM()
		raw, _ := proto.Marshal(&apiv1.ConfigBundle{NebulaConfig: []byte("lighthouse:\n  interval: 60\n"),
			CertGroups: bundle})
		if _, err := x.a.gens.Write(map[string][]byte{"bundle.pb": raw, "operational.crt": op,
			"bootstrap.crt": x.issue(t, x.now.Add(-time.Hour), 90*24*time.Hour)}); err != nil {
			t.Fatal(err)
		}
	}
	write([]string{pki.GroupMember, "dev"}, []string{"dev", pki.GroupMember, "mg:epoch-3"})
	if _ = x.a.renew(context.Background(), nil); len(x.calls) != 0 {
		t.Fatalf("an epoch change renewed at once: %d calls", len(x.calls))
	}
	x.now = x.now.Add(2 * time.Minute)
	write([]string{pki.GroupMember, "dev"}, []string{pki.GroupMember, "mg:epoch-3"})
	if _ = x.a.renew(context.Background(), nil); len(x.calls) != 1 {
		t.Fatalf("a removed group during the delay: %d calls", len(x.calls))
	}
}
