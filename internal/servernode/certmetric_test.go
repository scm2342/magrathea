package servernode

import (
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/scm2342/magrathea/internal/pki"
)

// TestNodeCertMetric (S-596): the time to the end of the Nebula certificate of the node; no value without one.
func TestNodeCertMetric(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	ca, err := pki.NewCA("n1", 365*24*time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	c, err := ca.Issue(pki.HostCertRequest{Name: "nod_1", Networks: []netip.Prefix{netip.MustParsePrefix("10.87.0.1/16")},
		PublicKey: make([]byte, 32), Lifetime: 30 * 24 * time.Hour}, now)
	if err != nil {
		t.Fatal(err)
	}
	pem, err := c.MarshalPEM()
	if err != nil {
		t.Fatal(err)
	}
	value := func(b []byte, rerr error) (v float64, n int) {
		t.Helper()
		reg := prometheus.NewRegistry()
		reg.MustRegister(&certCollector{read: func() ([]byte, error) { return b, rerr },
			now: func() time.Time { return now.Add(10 * 24 * time.Hour) }})
		all, err := reg.Gather()
		if err != nil {
			t.Fatal(err)
		}
		if len(all) == 0 {
			return 0, 0
		}
		return all[0].GetMetric()[0].GetGauge().GetValue(), len(all)
	}
	if v, n := value(pem, nil); n != 1 || v != (20*24*time.Hour).Seconds() {
		t.Errorf("%v seconds (%d metrics), want 20 days", v, n)
	}
	if _, n := value(nil, os.ErrNotExist); n != 0 {
		t.Error("a value without a certificate")
	}
}
