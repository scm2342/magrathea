package agent

import (
	"bytes"
	"context"
	"errors"
	"maps"
	"slices"
	"sync/atomic"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/slackhq/nebula/cert"

	"github.com/scm2342/magrathea/internal/connstat"
)

// metrics are the agent metrics of plans/12 (Phase 1 basics). The agent serves them on 127.0.0.1 only.
type metrics struct {
	renewals    *prometheus.CounterVec // result
	steps       *prometheus.CounterVec // result
	fallbacks   prometheus.Counter
	rotations   *prometheus.CounterVec // result
	rollbacks   prometheus.Counter
	refused     prometheus.Counter
	disagreed   prometheus.Counter
	lastSuccess atomic.Int64 // Unix seconds of the last successful step
}

func newMetrics(a *Agent, reg prometheus.Registerer) *metrics {
	m := &metrics{
		renewals: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "magrathea_agent_renewals_total",
			Help: "Certificate renewals by result."}, []string{"result"}),
		steps: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "magrathea_agent_steps_total",
			Help: "Passes of the control loop by result."}, []string{"result"}),
		fallbacks: prometheus.NewCounter(prometheus.CounterOpts{Name: "magrathea_agent_bootstrap_fallbacks_total",
			Help: "Installations of the bootstrap certificate because the operational certificate expires."}),
		rotations: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "magrathea_agent_key_rotations_total",
			Help: "Key rotations by result."}, []string{"result"}),
		rollbacks: prometheus.NewCounter(prometheus.CounterOpts{Name: "magrathea_agent_rollbacks_total",
			Help: "Dead-man rollbacks of a new configuration."}),
		refused: prometheus.NewCounter(prometheus.CounterOpts{Name: "magrathea_agent_bundles_refused_total",
			Help: "Configuration bundles of a node that the checks of the agent refused (ADR-0043)."}),
		disagreed: prometheus.NewCounter(prometheus.CounterOpts{Name: "magrathea_agent_config_disagreements_total",
			Help: "New configurations that no second node confirmed (yet; ADR-0043)."}),
	}
	if reg != nil {
		reg.MustRegister(m.renewals, m.steps, m.fallbacks, m.rotations, m.rollbacks, m.refused, m.disagreed, &agentCollector{a: a, m: m})
	}
	return m
}

var (
	certExpiryDesc = prometheus.NewDesc("magrathea_agent_cert_expiry_seconds",
		"Seconds until the certificate expires (negative: expired).", []string{"kind"}, nil)
	hostOpDesc = prometheus.NewDesc("magrathea_agent_host_cert_operational",
		"1 if Nebula uses the operational certificate, 0 if it uses the bootstrap certificate.", nil, nil)
	configVersionDesc = prometheus.NewDesc("magrathea_agent_config_version", "Version of the current configuration.", nil, nil)
	lastSuccessDesc   = prometheus.NewDesc("magrathea_agent_last_success_timestamp_seconds",
		"Time of the last successful pass of the control loop.", nil, nil)
)

// connectSecondsName is the histogram of the times until new tunnels carried traffic (plan 65 step b), by the path
// (direct, relay, timeout), from the newest connects of the recorder; without the peers.
const connectSecondsName = "magrathea_connect_seconds"

var (
	connectSecondsDesc = prometheus.NewDesc(connectSecondsName,
		"Times until new tunnels of this device carried traffic (the newest connects), by path.", []string{"path"}, nil)
	connectBuckets = []float64{0.05, 0.1, 0.25, 0.5, 1, 2, 5, 10, 30}
)

// connectHistograms are the histograms of the connects for each path.
func connectHistograms(cs []connstat.Connect) []prometheus.Metric {
	type hist struct {
		count   uint64
		sum     float64
		buckets map[float64]uint64
	}
	by := map[string]*hist{}
	for _, c := range cs {
		h := by[c.Path]
		if h == nil {
			h = &hist{buckets: map[float64]uint64{}}
			by[c.Path] = h
		}
		v := float64(c.DurationMs) / 1000
		h.count++
		h.sum += v
		for _, b := range connectBuckets {
			if v <= b {
				h.buckets[b]++
			}
		}
	}
	out := make([]prometheus.Metric, 0, len(by))
	for _, path := range slices.Sorted(maps.Keys(by)) {
		h := by[path]
		out = append(out, prometheus.MustNewConstHistogram(connectSecondsDesc, h.count, h.sum, h.buckets, path))
	}
	return out
}

// agentCollector reads the current generation at each scrape.
type agentCollector struct {
	a *Agent
	m *metrics
}

func (c *agentCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- certExpiryDesc
	ch <- hostOpDesc
	ch <- configVersionDesc
	ch <- lastSuccessDesc
	ch <- connectSecondsDesc
}

func (c *agentCollector) Collect(ch chan<- prometheus.Metric) {
	now := c.a.opt.Now()
	cur := c.a.currentCerts()
	for kind, p := range map[string][]byte{"bootstrap": cur.bootstrap, "operational": cur.operational} {
		if crt, _, err := cert.UnmarshalCertificateFromPEM(p); err == nil {
			ch <- prometheus.MustNewConstMetric(certExpiryDesc, prometheus.GaugeValue, crt.NotAfter().Sub(now).Seconds(), kind)
		}
	}
	if host, err := c.a.gens.Read("host.crt"); err == nil {
		v := 0.0
		if len(cur.operational) > 0 && bytes.Equal(host, cur.operational) {
			v = 1
		}
		ch <- prometheus.MustNewConstMetric(hostOpDesc, prometheus.GaugeValue, v)
	}
	if b := c.a.currentBundle(); b != nil {
		ch <- prometheus.MustNewConstMetric(configVersionDesc, prometheus.GaugeValue, float64(b.GetConfigVersion()))
	}
	if t := c.m.lastSuccess.Load(); t > 0 {
		ch <- prometheus.MustNewConstMetric(lastSuccessDesc, prometheus.GaugeValue, float64(t))
	}
	for _, m := range connectHistograms(c.a.rawConnects()) {
		ch <- m
	}
}

func result(err error) string {
	if err == nil {
		return "ok"
	}
	return "error"
}

// Ready reports whether Nebula has a usable host certificate (for /readyz of the agent).
func (a *Agent) Ready(context.Context) error {
	host, err := a.gens.Read("host.crt")
	if err != nil {
		return errors.New("no configuration generation")
	}
	if !usable(host, a.opt.Now(), 0) {
		return errors.New("the host certificate is not valid now")
	}
	return nil
}
