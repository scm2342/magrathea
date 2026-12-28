package servernode

import (
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/slackhq/nebula/cert"
)

var nodeCertDesc = prometheus.NewDesc("magrathea_node_cert_expiry_seconds",
	"Seconds until the Nebula certificate of this server node ends. The node renews it after a quarter of its 30 days.", nil, nil)

// certCollector gives the remaining validity of the Nebula certificate of the node (S-596): it goes down when the signer
// does not run. read returns host.crt of the current generation.
type certCollector struct {
	read func() ([]byte, error)
	now  func() time.Time
}

func (c *certCollector) Describe(ch chan<- *prometheus.Desc) { ch <- nodeCertDesc }

func (c *certCollector) Collect(ch chan<- prometheus.Metric) {
	b, err := c.read()
	if err != nil {
		return // no certificate yet
	}
	crt, _, err := cert.UnmarshalCertificateFromPEM(b)
	if err != nil {
		return
	}
	ch <- prometheus.MustNewConstMetric(nodeCertDesc, prometheus.GaugeValue, crt.NotAfter().Sub(c.now()).Seconds())
}
