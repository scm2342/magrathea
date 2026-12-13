package admin

// The summary of the metrics of a server node: magrathea monitor top and the page Monitor of the web GUI
// (plan 55 §6).

import (
	"bytes"
	"fmt"
	"time"

	dto "github.com/prometheus/client_model/go"
	"github.com/prometheus/common/expfmt"
	"github.com/prometheus/common/model"
)

// ParseMetrics parses the Prometheus text format of a server node.
func ParseMetrics(text []byte) (map[string]*dto.MetricFamily, error) {
	p := expfmt.NewTextParser(model.UTF8Validation)
	return p.TextToMetricFamilies(bytes.NewReader(text))
}

// MetricValue returns the value of the metric family name: the sum of its series (only the series with the label
// value if label is set).
func MetricValue(fams map[string]*dto.MetricFamily, name string, label, value string) (float64, bool) {
	f, ok := fams[name]
	if !ok {
		return 0, false
	}
	sum := 0.0
	for _, m := range f.GetMetric() {
		if label != "" {
			match := false
			for _, l := range m.GetLabel() {
				match = match || (l.GetName() == label && l.GetValue() == value)
			}
			if !match {
				continue
			}
		}
		switch {
		case m.GetGauge() != nil:
			sum += m.GetGauge().GetValue()
		case m.GetCounter() != nil:
			sum += m.GetCounter().GetValue()
		case m.GetUntyped() != nil:
			sum += m.GetUntyped().GetValue()
		}
	}
	return sum, true
}

// NodeTop is the summary of one server node, as text ("-": the node has no such metric).
type NodeTop struct {
	Leader, Quorum, Applied, Staleness, Renewals, Anomalies, LocalRevoked string
}

// TopOf summarizes the metrics of a server node (Prometheus text format).
func TopOf(text []byte) (NodeTop, error) {
	fams, err := ParseMetrics(text)
	if err != nil {
		return NodeTop{}, err
	}
	val := func(name string) string {
		v, ok := MetricValue(fams, name, "", "")
		if !ok {
			return "-"
		}
		return fmt.Sprintf("%.0f", v)
	}
	yes := func(name string) string {
		v, ok := MetricValue(fams, name, "", "")
		if !ok {
			return "-"
		}
		return map[bool]string{true: "yes", false: "no"}[v == 1]
	}
	okRenew, _ := MetricValue(fams, "magrathea_renewals_total", "result", "ok")
	allRenew, _ := MetricValue(fams, "magrathea_renewals_total", "", "")
	stale, _ := MetricValue(fams, "magrathea_replica_staleness_seconds", "", "")
	return NodeTop{Leader: yes("magrathea_raft_leader"), Quorum: yes("magrathea_raft_quorum"),
		Applied: val("magrathea_raft_applied_index"), Staleness: (time.Duration(stale) * time.Second).String(),
		Renewals: fmt.Sprintf("%.0f/%.0f", okRenew, allRenew-okRenew), Anomalies: val("magrathea_issue_anomalies"),
		LocalRevoked: val("magrathea_local_revocations_open")}, nil
}
