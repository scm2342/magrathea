package agent

import (
	"bytes"
	"context"
	"errors"
	"sync/atomic"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/slackhq/nebula/cert"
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
