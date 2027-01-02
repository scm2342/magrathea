package server

import (
	"context"
	"database/sql"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"connectrpc.com/connect"
	"github.com/prometheus/client_golang/prometheus"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/internal/fsm"
	"github.com/scm2342/magrathea/internal/statemodel"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
)

// metrics are the server metrics of plans/12 (Phase 1 basics). Labels have no names of users or devices, and no
// secrets (plans/12).
type metrics struct {
	requests *prometheus.CounterVec   // procedure, code (HTTP status)
	duration *prometheus.HistogramVec // procedure
	certs    *prometheus.CounterVec   // kind (bootstrap, operational, node), result
	enrolls  *prometheus.CounterVec   // result
	renewals *prometheus.CounterVec   // result
	queued   prometheus.Counter       // enrollments without quorum (question 100)
	logins   *prometheus.CounterVec   // result
	// confirmations are the confirmations of devices by a login (plan 68 §4.3, SEC-07): result, reason of a failure.
	confirmations *prometheus.CounterVec
	// limitLonger counts the limits of devices that a membership of an IdP made longer (plan 68 §4.1, SEC-06): by.
	limitLonger *prometheus.CounterVec
	limited     *prometheus.CounterVec // limit
	apiRefused  *prometheus.CounterVec // reason (S-590)
	alerts      *prometheus.CounterVec // kind
	k8sRefused  *prometheus.CounterVec // cluster: the refused ServiceAccount tokens (S-341)
	webhooks    *prometheus.CounterVec // result: ok, error (a post), failed (events), secret
	issueLog    *prometheus.CounterVec // result
	reports     *prometheus.CounterVec // result: taken, refused, store-full (plan 65 §3.6; no device label)
	verdicts    *prometheus.CounterVec // gatekeeper (the name), result: the entries of the batches (plan 79 §4.10)
	epochs      *prometheus.CounterVec // group (the name): the identity epochs that this node started (S-686)
	// refusedBatches are the batches of verdicts that were refused (S-689): gatekeeper (the name), reason.
	refusedBatches *prometheus.CounterVec
	auditLog       *prometheus.CounterVec // result
	postureLog     *prometheus.CounterVec // result
	audit          *prometheus.CounterVec // result of the local write (ok, error)
	exported       *prometheus.CounterVec // sink, result: audit events exported (ok), failed sends (error)
	// The automatic backups of the leader (plan 44 §3.8): uploads by target and result, the size of the last file.
	backupUploads *prometheus.CounterVec
	backupSize    *prometheus.GaugeVec
}

func newMetrics(reg prometheus.Registerer, s *Server) *metrics {
	m := &metrics{
		requests: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "magrathea_api_requests_total",
			Help: "API requests by procedure and HTTP status."}, []string{"procedure", "code"}),
		duration: prometheus.NewHistogramVec(prometheus.HistogramOpts{Name: "magrathea_api_request_duration_seconds",
			Help: "Duration of API requests (long-polls included).", Buckets: prometheus.ExponentialBuckets(0.001, 4, 10)},
			[]string{"procedure"}),
		certs: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "magrathea_certs_issued_total",
			Help: "Nebula certificates issued by this node, by kind and result."}, []string{"kind", "result"}),
		enrolls: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "magrathea_enrollments_total",
			Help: "Enrollment requests by result."}, []string{"result"}),
		renewals: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "magrathea_renewals_total",
			Help: "Renewal requests by result."}, []string{"result"}),
		queued: prometheus.NewCounter(prometheus.CounterOpts{Name: "magrathea_enrollments_queued_total",
			Help: "Enrollments without quorum, queued for the cluster (plans/07)."}),
		k8sRefused: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "magrathea_k8s_tokens_refused_total",
			Help: "Refused ServiceAccount tokens of a Kubernetes cluster (a bad signature, claim, ServiceAccount or a replay)."},
			[]string{"cluster"}),
		logins: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "magrathea_logins_total",
			Help: "Login and step-up attempts by result."}, []string{"result"}),
		apiRefused: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "magrathea_api_refused_total",
			Help: "Requests refused before or at the authentication: signature, slow-body, too-large, overload, body."},
			[]string{"reason"}),
		limited: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "magrathea_rate_limited_total",
			Help: "Requests refused by a rate limit."}, []string{"limit"}),
		webhooks: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "magrathea_webhook_deliveries_total",
			Help: "Posts of the webhook (ok, error), events without a delivery in 1 hour (failed), a secret that does not open."},
			[]string{"result"}),
		alerts: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "magrathea_security_alerts_total",
			Help: "Security alerts (for example, many failed logins of one user or source)."}, []string{"kind"}),
		issueLog: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "magrathea_issue_log_replicated_total",
			Help: "Entries of the local issue log sent to the cluster, by result."}, []string{"result"}),
		auditLog: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "magrathea_audit_log_replicated_total",
			Help: "Entries of the local audit log sent to the cluster, by result."}, []string{"result"}),
		postureLog: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "magrathea_posture_reports_replicated_total",
			Help: "Posture reports of devices sent to the cluster, by result (plans/24)."}, []string{"result"}),
		exported: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "magrathea_audit_exported_total",
			Help: "Audit events of this node exported to a sink (result ok), and failed sends (result error)."},
			[]string{"result", "sink"}),
		audit: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "magrathea_audit_events_total",
			Help: "Audit events written to the local audit log, by result (error: the event is only in the log)."},
			[]string{"result"}),
		backupUploads: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "magrathea_backup_uploads_total",
			Help: "Uploads of the automatic backups of this node (the leader), by target and result (ok, failed)."},
			[]string{"target", "result"}),
		backupSize: prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "magrathea_backup_size_bytes",
			Help: "The size of the last good backup file of this node, by target."}, []string{"target"}),
	}
	m.confirmations = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "magrathea_device_confirmations_total",
		Help: "Confirmations of devices by a login of the owner: confirmed, not-necessary, failed (by reason)."},
		[]string{"result", "reason"})
	m.limitLonger = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "magrathea_device_limit_longer_total",
		Help: "Limits of devices that a membership of an IdP made longer (the identity rules: idp; SCIM: scim)."},
		[]string{"by"})
	m.reports = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "magrathea_device_reports_total",
		Help: "Reports of the devices under the reporting grant, by result (taken, refused, store-full)."},
		[]string{"result"})
	m.verdicts = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "magrathea_gatekeeper_verdicts_total",
		Help: "The entries of the batches of verdicts that this node took from a gatekeeper, by gatekeeper and result."},
		[]string{"gatekeeper", "result"})
	m.refusedBatches = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "magrathea_gatekeeper_batches_refused_total",
		Help: "The batches of verdicts that this node or the state machine refused, by gatekeeper and reason (form, " +
			"gatekeeper, signature, time, state)."}, []string{"gatekeeper", "reason"})
	m.epochs = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "magrathea_identity_epochs_total",
		Help: "The identity epochs that this node started as the leader, by group."}, []string{"group"})
	reg.MustRegister(m.backupUploads, m.backupSize, m.reports, m.confirmations, m.limitLonger, m.verdicts, m.refusedBatches, m.epochs)
	reg.MustRegister(m.requests, m.duration, m.certs, m.enrolls, m.renewals, m.queued, m.logins, m.limited, m.apiRefused, m.alerts, m.k8sRefused, m.webhooks, m.issueLog,
		m.auditLog, m.postureLog, m.audit, m.exported, &stateCollector{s})
	return m
}

// verdict counts an entry of a batch of verdicts of a gatekeeper (plan 79 §4.10).
func (m *metrics) verdict(gatekeeper, result string) {
	if m != nil && m.verdicts != nil {
		m.verdicts.WithLabelValues(gatekeeper, result).Inc()
	}
}

// epoch counts an identity epoch that this node started (S-686).
func (m *metrics) epoch(group string) {
	if m != nil && m.epochs != nil {
		m.epochs.WithLabelValues(group).Inc()
	}
}

// report counts a report of a device (plan 65 §3.6).
func (m *metrics) report(result string) {
	if m != nil && m.reports != nil {
		m.reports.WithLabelValues(result).Inc()
	}
}

// result is the label of an error: ok, limit (a refusal by the limits of the device, S-552), or the Connect code.
func result(err error) string {
	switch {
	case err == nil:
		return "ok"
	case isIdleRefusal(err):
		return "limit"
	}
	return connect.CodeOf(err).String()
}

// procedureLabel is the label of a request path: a known procedure, else "other" (the number of labels has a
// limit).
func procedureLabel(path string) string {
	name := strings.ReplaceAll(strings.TrimPrefix(path, "/"), "/", ".")
	if !strings.HasPrefix(name, "magrathea.") {
		return "other"
	}
	if d, err := protoregistry.GlobalFiles.FindDescriptorByName(protoreflect.FullName(name)); err == nil {
		if _, ok := d.(protoreflect.MethodDescriptor); ok {
			return path
		}
	}
	return "other"
}

type statusRecorder struct {
	http.ResponseWriter
	code int
}

func (r *statusRecorder) WriteHeader(code int) {
	if r.code == 0 {
		r.code = code
	}
	r.ResponseWriter.WriteHeader(code)
}

func (r *statusRecorder) Write(b []byte) (int, error) {
	if r.code == 0 {
		r.code = http.StatusOK
	}
	return r.ResponseWriter.Write(b)
}

func (r *statusRecorder) Flush() {
	if f, ok := r.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (r *statusRecorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

// instrument counts the requests and their duration.
func (m *metrics) instrument(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w}
		next.ServeHTTP(rec, r)
		if rec.code == 0 {
			rec.code = http.StatusOK
		}
		p := procedureLabel(r.URL.Path)
		m.requests.WithLabelValues(p, strconv.Itoa(rec.code)).Inc()
		m.duration.WithLabelValues(p).Observe(time.Since(start).Seconds())
	})
}

// stateCollector reads gauges from the replicated state at each scrape.
type stateCollector struct{ s *Server }

var (
	devicesDesc = prometheus.NewDesc("magrathea_devices", "Devices by state.", []string{"state"}, nil)
	idleDesc    = prometheus.NewDesc("magrathea_device_idle", "Active devices that get no certificate until a "+
		"confirmation (release 0.28: idle, or the confirmation is due), by kind (user or service; access-ended: the end "+
		"of the network access of a user device with a confirmation limit of 24 hours or shorter).", []string{"kind"}, nil)
	revisionDesc  = prometheus.NewDesc("magrathea_revision", "Number of the newest revision.", nil, nil)
	caExpiryDesc  = prometheus.NewDesc("magrathea_ca_expiry_seconds", "Seconds until the newest CA of this node expires (ADR-0047: the next CA during a rotation).", nil, nil)
	caWaitingDesc = prometheus.NewDesc("magrathea_ca_rotations_waiting",
		"Proposed rotations of node CAs that wait for signatures (ADR-0047; with an offline root: admin node rotate-ca).", nil, nil)
	issueLogDesc = prometheus.NewDesc("magrathea_issue_log_unreplicated", "Entries of the local issue log that are not replicated yet.", nil, nil)
	// S-116 (release 0.35, plan 47 §4.6): the devices that the gate of the documents restricted; plan 79 §4.10: by the
	// cause (consent, gatekeeper). A device with both causes counts in both.
	consentRestrictedDesc = prometheus.NewDesc("magrathea_consent_restricted_devices",
		"Active restricted devices (only mg:restricted), by cause: consent (the gate of the documents) or gatekeeper.",
		[]string{"cause"}, nil)
	gatekeeperBrakedDesc = prometheus.NewDesc("magrathea_gatekeeper_braked",
		"1 while the brake of a gatekeeper holds its new restrictions (a decision of an admin ends it), else 0.",
		[]string{"gatekeeper"}, nil)
	// S-689 (SR-2027-01-02): the expiry ends all restrictions; a pause and a stop of the mode required stop new ones.
	gatekeeperExpiresDesc = prometheus.NewDesc("magrathea_gatekeeper_expires_timestamp_seconds",
		"The expiry of a gatekeeper that is not revoked: the end of all its restrictions.", []string{"gatekeeper"}, nil)
	gatekeeperPausedDesc = prometheus.NewDesc("magrathea_gatekeeper_paused",
		"1 while a gatekeeper is paused (no new restrictions), else 0.", []string{"gatekeeper"}, nil)
	gatekeeperStoppedDesc = prometheus.NewDesc("magrathea_gatekeeper_required_stopped",
		"1 while the brake holds the mode required of a gatekeeper stopped (the resume starts it again), else 0.",
		[]string{"gatekeeper"}, nil)
	auditLogDesc = prometheus.NewDesc("magrathea_audit_log_unreplicated", "Entries of the local audit log that are not replicated yet.", nil, nil)
	localRevDesc = prometheus.NewDesc("magrathea_local_revocations_open",
		"Devices that this node revoked locally and the state has not revoked yet (plans/07).", nil, nil)
	fleetValidityDesc = prometheus.NewDesc("magrathea_fleet_min_validity_budget_ratio",
		"The shortest remaining validity of an active device (its newest operational certificate) in relation to its outage budget B (plans/12).", nil, nil)
	leaseFreeDesc      = prometheus.NewDesc("magrathea_ip_lease_free", "Addresses in the IP pool lease of this node (plans/07).", nil, nil)
	oldestProposalDesc = prometheus.NewDesc("magrathea_change_set_oldest_proposal_seconds",
		"Age of the oldest change set that waits for an approval or for signatures (0: none).", nil, nil)
	anomalyDesc = prometheus.NewDesc("magrathea_issue_anomalies",
		"Unresolved differences between the issue logs and the state (plans/02, question 99).", nil, nil)
	issueLineAgeDesc = prometheus.NewDesc("magrathea_issue_log_last_line_seconds",
		"Seconds since the newest numbered line of the issue log of each node (S-01a, by the clock of its signer). A node "+
			"that issues certificates and does not send its log has a high value.", []string{"issuer"}, nil)
	issueLineWaitingDesc = prometheus.NewDesc("magrathea_issue_log_waiting_lines",
		"Numbered lines of each node after a missing number, in the grace time of the missing number (S-01a).", []string{"issuer"}, nil)
	stalenessDesc = prometheus.NewDesc("magrathea_replica_staleness_seconds",
		"Seconds since the state of this node was confirmed current (plans/08 G3).", nil, nil)
	auditAgeDesc = prometheus.NewDesc("magrathea_audit_log_oldest_unreplicated_seconds",
		"Age of the oldest entry of the local audit log that is not replicated yet (0: none).", nil, nil)
	// The automatic backups (plan 44 §3.8), from the state of each node: a leader that stops the backups does not stop
	// the alert.
	backupLastDesc = prometheus.NewDesc("magrathea_backup_last_success_timestamp_seconds",
		"The time of the newest good backup of each target (0: none).", []string{"target"}, nil)
	backupMaxAgeDesc = prometheus.NewDesc("magrathea_backup_max_age_seconds",
		"The maximum age of the policy of the automatic backups (0: the automatic backups are off).", nil, nil)
	backupCheckDesc = prometheus.NewDesc("magrathea_backup_check_ok",
		"The newest check of a second node of each remote target: 1 the object is there, 0 not (S-152); none: not checked.",
		[]string{"target"}, nil)
	backupTargetsDesc = prometheus.NewDesc("magrathea_backup_targets",
		"The backup targets by state (active, credentials-missing, pending).", []string{"state"}, nil)
	workloadInstancesDesc = prometheus.NewDesc("magrathea_workload_instances",
		"The instances of a workload class (plan 73).", []string{"class"}, nil)
	workloadMaxDesc = prometheus.NewDesc("magrathea_workload_instances_max",
		"The maximum of instances of a workload class.", []string{"class"}, nil)
	workloadUsesLeftDesc = prometheus.NewDesc("magrathea_workload_token_uses_left",
		"The uses left of the open tokens of a workload class (not revoked, not expired).", []string{"class"}, nil)
	workloadUsedUpDesc = prometheus.NewDesc("magrathea_workload_tokens_used_up",
		"The valid tokens of a workload class with more than one use that are used up.", []string{"class"}, nil)
	// The identity of the caller (ADR-0104 item 9): the callers of each service identity, Kubernetes publication and
	// workload class whose option permits the identity, against the limit of the table, and the identities that wait.
	identityCallersDesc = prometheus.NewDesc("magrathea_identity_callers",
		"The callers of the identity of the caller of a service (kind service, k8s or workload; of a workload class the "+
			"most of one instance); only when the server nodes count them (active, or waits limit).",
		[]string{"kind", "id", "name"}, nil)
	identityMaxDesc = prometheus.NewDesc("magrathea_identity_callers_max",
		"The most callers in one table of the identity of the caller; with more callers the host gets no table.", nil, nil)
	identityWaitingDesc = prometheus.NewDesc("magrathea_identity_waiting",
		"1 for each identity of the caller that waits, by the reason (gate, capability, annotation or limit).",
		[]string{"kind", "id", "name", "reason"}, nil)
	approvalsLoweringDesc = prometheus.NewDesc("magrathea_approvals_lowering_until_timestamp_seconds",
		"The end of the waiting time of a lowering of the approval requirements (0: none waits; plan 50).", nil, nil)
)

// restrictedDevices gives the restricted active devices by cause, and the brake, the pause and the expiry of each
// gatekeeper that is not revoked (plan 79 §4.10). Before the gate gatekeeper/verdicts: only the consent cause,
// and the cause gatekeeper 0.
func (c *stateCollector) restrictedDevices(ctx context.Context, ch chan<- prometheus.Metric) {
	s := c.s
	var consent float64
	if s.cfg.State.QueryRowContext(ctx, `SELECT count(*) FROM devices WHERE consent_restricted_ms IS NOT NULL
		AND state = 'active'`).Scan(&consent) != nil {
		return
	}
	n, err := s.network(ctx)
	if err != nil {
		return
	}
	causes, err := statemodel.Restrictions(ctx, s.cfg.State, n.id)
	if err != nil {
		return
	}
	active, err := column(ctx, s.cfg.State, `SELECT id FROM devices WHERE state = 'active'`)
	if err != nil {
		return
	}
	var gatekeeper float64
	for _, id := range active {
		if statemodel.Restricted(slices.DeleteFunc(slices.Clone(causes[id]), func(r *apiv1.Restriction) bool {
			return r.GetCause() == statemodel.CauseConsent
		})) {
			gatekeeper++
		}
	}
	ch <- prometheus.MustNewConstMetric(consentRestrictedDesc, prometheus.GaugeValue, consent, statemodel.CauseConsent)
	ch <- prometheus.MustNewConstMetric(consentRestrictedDesc, prometheus.GaugeValue, gatekeeper, statemodel.CauseGatekeeper)
	if causes == nil { // before the gate: no gatekeeper
		return
	}
	rows, err := s.cfg.State.QueryContext(ctx, `SELECT name, braked_ms IS NOT NULL, paused_ms IS NOT NULL,
		required_stopped_ms IS NOT NULL, expires_ms / 1000.0 FROM gatekeepers
		WHERE network_id = ? AND revoked_ms IS NULL ORDER BY name`, n.id)
	if err != nil {
		return
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		var braked, paused, stopped, expires float64 // 0 or 1; the expiry in seconds
		if rows.Scan(&name, &braked, &paused, &stopped, &expires) != nil {
			return
		}
		ch <- prometheus.MustNewConstMetric(gatekeeperExpiresDesc, prometheus.GaugeValue, expires, name)
		ch <- prometheus.MustNewConstMetric(gatekeeperPausedDesc, prometheus.GaugeValue, paused, name)
		ch <- prometheus.MustNewConstMetric(gatekeeperStoppedDesc, prometheus.GaugeValue, stopped, name)
		ch <- prometheus.MustNewConstMetric(gatekeeperBrakedDesc, prometheus.GaugeValue, braked, name)
	}
}

func (c *stateCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- devicesDesc
	ch <- idleDesc
	ch <- revisionDesc
	ch <- caExpiryDesc
	ch <- caWaitingDesc
	ch <- issueLogDesc
	ch <- consentRestrictedDesc
	ch <- gatekeeperBrakedDesc
	ch <- gatekeeperExpiresDesc
	ch <- gatekeeperPausedDesc
	ch <- gatekeeperStoppedDesc
	ch <- auditLogDesc
	ch <- auditAgeDesc
	ch <- stalenessDesc
	ch <- anomalyDesc
	ch <- issueLineAgeDesc
	ch <- issueLineWaitingDesc
	ch <- fleetValidityDesc
	ch <- leaseFreeDesc
	ch <- oldestProposalDesc
	ch <- localRevDesc
	ch <- featureLackingDesc
	ch <- featureDeadlineDesc
	ch <- backupLastDesc
	ch <- backupMaxAgeDesc
	ch <- backupTargetsDesc
	ch <- approvalsLoweringDesc
	ch <- backupCheckDesc
	ch <- bridgeUpDesc
	ch <- proxyUpDesc
	ch <- workloadInstancesDesc
	ch <- workloadMaxDesc
	ch <- workloadUsesLeftDesc
	ch <- workloadUsedUpDesc
	ch <- identityCallersDesc
	ch <- identityMaxDesc
	ch <- identityWaitingDesc
}

func (c *stateCollector) Collect(ch chan<- prometheus.Metric) {
	s := c.s
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	// The newest CA (ADR-0047): its end is near only when the rotation did not happen.
	ch <- prometheus.MustNewConstMetric(caExpiryDesc, prometheus.GaugeValue, s.NewestCA().Certificate().NotAfter().Sub(s.cfg.Now()).Seconds())
	var waiting int
	if err := s.cfg.State.QueryRowContext(ctx, `SELECT count(*) FROM ca_rotations`).Scan(&waiting); err == nil {
		ch <- prometheus.MustNewConstMetric(caWaitingDesc, prometheus.GaugeValue, float64(waiting))
	}
	ch <- prometheus.MustNewConstMetric(stalenessDesc, prometheus.GaugeValue, s.staleness().Seconds())
	s.collectBackups(ctx, ch)
	if open, err := s.locallyRevoked(ctx); err == nil {
		ch <- prometheus.MustNewConstMetric(localRevDesc, prometheus.GaugeValue, float64(len(open)))
	}
	s.collectFleet(ctx, ch)
	s.collectIdle(ctx, ch)
	s.collectRuns(ctx, ch) // S-430
	s.collectDeviceFeatures(ctx, ch)
	s.collectWorkloads(ctx, ch)
	s.collectIdentities(ctx, ch)
	var anomalies float64
	if err := s.cfg.State.QueryRowContext(ctx, `SELECT count(*) FROM issue_anomalies WHERE resolved_index IS NULL`).Scan(&anomalies); err == nil {
		ch <- prometheus.MustNewConstMetric(anomalyDesc, prometheus.GaugeValue, anomalies)
	}
	if rows, err := s.cfg.State.QueryContext(ctx, `SELECT l.node_id, l.last_time_ms, (SELECT count(*) FROM issue_log_ahead a
			WHERE a.node_id = l.node_id) FROM issue_log_nodes l`); err == nil {
		for rows.Next() {
			var node string
			var last int64
			var waiting float64
			if rows.Scan(&node, &last, &waiting) == nil {
				ch <- prometheus.MustNewConstMetric(issueLineAgeDesc, prometheus.GaugeValue,
					s.cfg.Now().Sub(time.UnixMilli(last)).Seconds(), node)
				ch <- prometheus.MustNewConstMetric(issueLineWaitingDesc, prometheus.GaugeValue, waiting, node)
			}
		}
		_ = rows.Close()
	}
	counts := map[string]float64{}
	for st := range stateOf {
		counts[st] = 0
	}
	if rows, err := s.cfg.State.QueryContext(ctx, `SELECT state, count(*) FROM devices GROUP BY state`); err == nil {
		for rows.Next() {
			var st string
			var n float64
			if rows.Scan(&st, &n) == nil {
				counts[st] = n
			}
		}
		rows.Close()
	}
	for st, n := range counts {
		ch <- prometheus.MustNewConstMetric(devicesDesc, prometheus.GaugeValue, n, st)
	}
	var rev float64
	if s.cfg.State.QueryRowContext(ctx, `SELECT coalesce(max(number), 0) FROM revisions`).Scan(&rev) == nil {
		ch <- prometheus.MustNewConstMetric(revisionDesc, prometheus.GaugeValue, rev)
	}
	c.restrictedDevices(ctx, ch)
	var unrep float64
	if s.cfg.Local.QueryRowContext(ctx, `SELECT count(*) FROM local_issued_certs WHERE replicated_ms IS NULL`).Scan(&unrep) == nil {
		ch <- prometheus.MustNewConstMetric(issueLogDesc, prometheus.GaugeValue, unrep)
	}
	var oldest int64
	if s.cfg.Local.QueryRowContext(ctx, `SELECT count(*), coalesce(min(time_ms), 0) FROM local_audit_events
		WHERE replicated_ms IS NULL`).Scan(&unrep, &oldest) == nil {
		ch <- prometheus.MustNewConstMetric(auditLogDesc, prometheus.GaugeValue, unrep)
		age := 0.0
		if oldest > 0 {
			age = max(0, s.cfg.Now().Sub(time.UnixMilli(oldest)).Seconds())
		}
		ch <- prometheus.MustNewConstMetric(auditAgeDesc, prometheus.GaugeValue, age)
	}
}

// collectFleet adds the metrics of the alert rules of plans/12: the shortest validity of the fleet in relation to
// the outage budget, the free addresses of the IP pool lease, and the age of the oldest proposal.
func (s *Server) collectFleet(ctx context.Context, ch chan<- prometheus.Metric) {
	now := s.cfg.Now().UnixMilli()
	rows, err := s.cfg.State.QueryContext(ctx, `SELECT d.id, max(c.not_after_ms), coalesce(p.outage_budget_ms, ?)
		FROM devices d JOIN issued_certs c ON c.device_id = d.id AND c.kind = 'operational'
		LEFT JOIN profiles p ON p.id = d.owner_profile_id
		WHERE d.state = 'active' GROUP BY d.id`, defaultOutageBudget.Milliseconds())
	if err == nil {
		type fleetRow struct {
			id               string
			notAfter, budget int64
		}
		var all []fleetRow
		for rows.Next() {
			var r fleetRow
			if rows.Scan(&r.id, &r.notAfter, &r.budget) == nil && r.budget > 0 {
				all = append(all, r)
			}
		}
		rows.Close()
		minRatio, found := 0.0, false
		for _, f := range all {
			// S-552 (SR-2026-12-26): a device whose renewal the limits refuse, or whose certificate ends at the end of
			// its network access (plan 68 §4.2), is not a failure of the renewals (magrathea_device_idle counts it).
			if d, err := statemodel.DeviceIdle(ctx, s.cfg.State, f.id); err == nil && d != nil {
				if d.Refusal(s.cfg.Now()) != "" {
					continue
				}
				if end := d.AccessEndMs(); end > 0 && f.notAfter >= end-time.Minute.Milliseconds() {
					continue
				}
			}
			r := float64(f.notAfter-now) / float64(f.budget)
			if !found || r < minRatio {
				minRatio, found = r, true
			}
		}
		if found {
			ch <- prometheus.MustNewConstMetric(fleetValidityDesc, prometheus.GaugeValue, minRatio)
		}
	}
	var free float64
	if s.cfg.State.QueryRowContext(ctx, `SELECT count(*) FROM ip_leases WHERE node_id = ?`, s.cfg.NodeID).Scan(&free) == nil {
		ch <- prometheus.MustNewConstMetric(leaseFreeDesc, prometheus.GaugeValue, free)
	}
	var oldest sql.NullInt64
	if s.cfg.State.QueryRowContext(ctx, `SELECT min(created_ms) FROM change_sets WHERE state IN ('proposed', 'approved')
		AND expires_ms > ?`, now).Scan(&oldest) == nil {
		age := 0.0
		if oldest.Valid {
			age = float64(now-oldest.Int64) / 1000
		}
		ch <- prometheus.MustNewConstMetric(oldestProposalDesc, prometheus.GaugeValue, age)
	}
}

// collectWorkloads are the gauges of the workload classes (plan 73 §13 d5): the alerts "a class is full" and "a token
// is used up". A token with one use is not "used up": it is the usual token of one instance.
func (s *Server) collectWorkloads(ctx context.Context, ch chan<- prometheus.Metric) {
	now := s.cfg.Now().UnixMilli()
	rows, err := s.cfg.State.QueryContext(ctx, `SELECT c.name, c.max_instances,
		(SELECT count(*) FROM workload_instances i WHERE i.class_id = c.id),
		(SELECT coalesce(sum(t.max_uses - t.uses), 0) FROM workload_tokens t WHERE t.class_id = c.id
			AND t.revoked_ms IS NULL AND t.expires_ms > ?1),
		(SELECT count(*) FROM workload_tokens t WHERE t.class_id = c.id AND t.revoked_ms IS NULL AND t.expires_ms > ?1
			AND t.max_uses > 1 AND t.uses >= t.max_uses)
		FROM workload_classes c`, now)
	if err != nil {
		return // a state before the migration of the workload classes
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		var limit, n, left, usedUp float64
		if rows.Scan(&name, &limit, &n, &left, &usedUp) != nil {
			continue
		}
		ch <- prometheus.MustNewConstMetric(workloadInstancesDesc, prometheus.GaugeValue, n, name)
		ch <- prometheus.MustNewConstMetric(workloadMaxDesc, prometheus.GaugeValue, limit, name)
		ch <- prometheus.MustNewConstMetric(workloadUsesLeftDesc, prometheus.GaugeValue, left, name)
		ch <- prometheus.MustNewConstMetric(workloadUsedUpDesc, prometheus.GaugeValue, usedUp, name)
	}
}

// collectIdentities are the gauges of the identity of the caller (ADR-0104 item 9) from the snapshot of the
// configuration (it compiles only when the applied index changed): the alerts "an identity waits for the limit" and
// "an identity is near the limit".
func (s *Server) collectIdentities(ctx context.Context, ch chan<- prometheus.Metric) {
	ch <- prometheus.MustNewConstMetric(identityMaxDesc, prometheus.GaugeValue, float64(fsm.MaxIdentityCallers))
	snap, err := s.config(ctx)
	if err != nil {
		return
	}
	for _, id := range snap.identities() {
		if id.callers >= 0 {
			ch <- prometheus.MustNewConstMetric(identityCallersDesc, prometheus.GaugeValue, float64(id.callers), id.kind,
				id.id, id.name)
		}
		if id.state == identityWaits {
			ch <- prometheus.MustNewConstMetric(identityWaitingDesc, prometheus.GaugeValue, 1, id.kind, id.id, id.name,
				id.waits)
		}
	}
}

// collectBackups are the gauges of the automatic backups (plan 44 §3.8).
func (s *Server) collectBackups(ctx context.Context, ch chan<- prometheus.Metric) {
	n, err := s.network(ctx)
	if err != nil {
		return
	}
	pol, err := fsm.LoadBackupPolicy(ctx, s.cfg.State, n.id)
	if err != nil {
		return // a state before the migration of the backups
	}
	maxAge := 0.0
	if pol.Enabled {
		maxAge = float64(pol.MaxAgeMs) / 1000
	}
	ch <- prometheus.MustNewConstMetric(backupMaxAgeDesc, prometheus.GaugeValue, maxAge)
	targets, err := fsm.BackupTargets(ctx, s.cfg.State, n.id)
	if err != nil {
		return
	}
	states := map[string]int{"active": 0, "credentials-missing": 0, "pending": 0}
	for _, t := range targets {
		states[t.State]++
		last := 0.0
		if good, ok, err := fsm.LastGoodBackup(ctx, s.cfg.State, n.id, t.Target.GetId()); err == nil && ok {
			last = float64(good.TimeMs) / 1000
		}
		ch <- prometheus.MustNewConstMetric(backupLastDesc, prometheus.GaugeValue, last, t.Target.GetName())
		if recs, err := fsm.BackupRecords(ctx, s.cfg.State, n.id, t.Target.GetId()); err == nil {
			for _, r := range recs {
				if r.Kind == fsm.RecordCheck {
					v := 0.0
					if r.Result == "ok" {
						v = 1
					}
					ch <- prometheus.MustNewConstMetric(backupCheckDesc, prometheus.GaugeValue, v, t.Target.GetName())
					break
				}
			}
		}
	}
	if pend, err := fsm.PendingActivations(ctx, s.cfg.State, n.id); err == nil {
		for _, p := range pend {
			if p.ObjectType == "backup_target" {
				states["pending"]++
			}
		}
	}
	for st, c := range states {
		ch <- prometheus.MustNewConstMetric(backupTargetsDesc, prometheus.GaugeValue, float64(c), st)
	}
	if _, until, _, err := fsm.PendingLowering(ctx, s.cfg.State, n.id); err == nil {
		ch <- prometheus.MustNewConstMetric(approvalsLoweringDesc, prometheus.GaugeValue, float64(until)/1000)
	}
}
