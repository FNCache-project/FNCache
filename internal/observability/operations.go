package observability

import (
	"sync"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

// MapStatus is the bounded state of an expected datapath Map at the last
// completed observation.
type MapStatus string

const (
	MapStatusPresent MapStatus = "present"
	MapStatusMissing MapStatus = "missing"
	MapStatusUnknown MapStatus = "unknown"
)

const (
	datapathDriftNone             = "NONE"
	datapathDriftStateMismatch    = "STATE_MISMATCH"
	datapathDriftMarker           = "MARKER_DRIFT"
	datapathDriftOwnership        = "OWNERSHIP_CONFLICT"
	datapathDriftScanUnavailable  = "SCAN_UNAVAILABLE"
	datapathDriftOther            = "OTHER"
	metricReconcileTotal          = "oncache_reconcile_total"
	metricReconcileDuration       = "oncache_reconcile_duration_seconds"
	metricAgentIntentionalDisable = "oncache_agent_intentionally_disabled"
	metricDatapathCountersEnabled = "oncache_datapath_counters_enabled"
	metricDatapathStateAvailable  = "oncache_datapath_state_available"
	metricDatapathDrift           = "oncache_datapath_drift"
	metricDatapathDriftReason     = "oncache_datapath_drift_reason"
	metricDatapathMapStatus       = "oncache_datapath_map_status"
	metricAgentFailureTimestamp   = "oncache_agent_failure_timestamp_seconds"
)

var (
	knownDatapathMaps = []string{
		"control_map",
		"devmap",
		"egress_cache",
		"egressip_cache",
		"ingress_cache",
		"policy_cache",
		"policy_lock_map",
		"stats_map",
	}
	driftReasons = []string{
		datapathDriftNone,
		datapathDriftStateMismatch,
		datapathDriftMarker,
		datapathDriftOwnership,
		datapathDriftScanUnavailable,
		datapathDriftOther,
	}
	mapStatuses           = []MapStatus{MapStatusPresent, MapStatusMissing, MapStatusUnknown}
	reconcileKinds        = []string{"Global", "LocalEndpoint", "RemoteEndpoint", "Health", "Other"}
	reconcileErrorClasses = []string{
		"Retryable", "Stale", "Unsupported", "OwnershipConflict", "InvalidConfig", "SafetyViolation", "Internal", "Other",
	}
	failureReasons = []string{
		"AGENT_FAILURE", "DATAPATH_DRIFT", "HEARTBEAT_STALE", "MARKER_DRIFT", "STATE_MISMATCH", "OWNERSHIP_CONFLICT", "OTHER",
	}
)

// DatapathObservation contains bounded results from an existing runtime scan.
// It never triggers a scan or performs a BPF read during a Prometheus scrape.
type DatapathObservation struct {
	Observed bool
	Drift    bool
	Reason   string
	Maps     map[string]MapStatus
}

type operationalState struct {
	intentionallyDisabled bool
	countersEnabled       bool
	datapath              DatapathObservation
	failureTimestamps     map[string]time.Time
}

// OperationalMetrics records reconciliation timings and the most recent
// datapath observation. Labels are restricted to fixed enums and known Map
// names so resource identities and error text never become metric labels.
type OperationalMetrics struct {
	reconcileTotal         *prometheus.CounterVec
	reconcileDuration      *prometheus.HistogramVec
	intentionallyDisabled  *prometheus.Desc
	countersEnabled        *prometheus.Desc
	datapathStateAvailable *prometheus.Desc
	datapathDrift          *prometheus.Desc
	datapathDriftReason    *prometheus.Desc
	datapathMapStatus      *prometheus.Desc
	agentFailureTimestamp  *prometheus.Desc

	mu      sync.Mutex
	current atomic.Pointer[operationalState]
}

// NewOperationalMetrics creates a collector for operational signals that do
// not belong to the backwards-compatible readiness JSON representation.
func NewOperationalMetrics() *OperationalMetrics {
	metrics := &OperationalMetrics{
		reconcileTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: metricReconcileTotal,
			Help: "Completed reconciliation attempts by bounded kind, result, and class.",
		}, []string{"kind", "result", "class"}),
		reconcileDuration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    metricReconcileDuration,
			Help:    "Duration of completed reconciliation attempts in seconds.",
			Buckets: prometheus.DefBuckets,
		}, []string{"kind"}),
		intentionallyDisabled: prometheus.NewDesc(
			metricAgentIntentionalDisable,
			"Whether Agent acceleration is disabled by the explicit features.enabled configuration.",
			nil, nil,
		),
		countersEnabled: prometheus.NewDesc(
			metricDatapathCountersEnabled,
			"Whether optional datapath debug counter collection is configured.", nil, nil,
		),
		datapathStateAvailable: prometheus.NewDesc(
			metricDatapathStateAvailable,
			"Whether a complete datapath state observation is available.", nil, nil,
		),
		datapathDrift: prometheus.NewDesc(
			metricDatapathDrift,
			"Whether the latest complete datapath observation found drift.", nil, nil,
		),
		datapathDriftReason: prometheus.NewDesc(
			metricDatapathDriftReason,
			"Current datapath drift classification as a one-hot gauge.", []string{"reason"}, nil,
		),
		datapathMapStatus: prometheus.NewDesc(
			metricDatapathMapStatus,
			"Latest observed status of a known datapath Map as a one-hot gauge.", []string{"map", "status"}, nil,
		),
		agentFailureTimestamp: prometheus.NewDesc(
			metricAgentFailureTimestamp,
			"Unix timestamp of a recent bounded Agent failure, retained across Agent restarts.", []string{"reason"}, nil,
		),
	}
	metrics.current.Store(&operationalState{datapath: unknownDatapathObservation()})
	for _, kind := range reconcileKinds {
		metrics.reconcileTotal.WithLabelValues(kind, "success", "Success")
		for _, class := range reconcileErrorClasses {
			metrics.reconcileTotal.WithLabelValues(kind, "error", class)
		}
	}
	return metrics
}

// KnownDatapathMaps returns a copy of the fixed Map names exposed by this
// collector.
func KnownDatapathMaps() []string {
	return append([]string(nil), knownDatapathMaps...)
}

// SetIntentionallyDisabled records the explicit operator configuration. A
// false value means the Agent is expected to operate and may be alerted on.
func (m *OperationalMetrics) SetIntentionallyDisabled(disabled bool) {
	m.update(func(state *operationalState) { state.intentionallyDisabled = disabled })
}

// SetCountersEnabled records whether the optional stats_map collector is
// configured. Availability remains represented by the existing stats metric.
func (m *OperationalMetrics) SetCountersEnabled(enabled bool) {
	m.update(func(state *operationalState) { state.countersEnabled = enabled })
}

// RecordOperationalFailure records a bounded failure timestamp. The timestamp
// is intended for durable persistence by the Agent so an alert can observe a
// failure after a safety-driven process restart.
func (m *OperationalMetrics) RecordOperationalFailure(reason string, occurredAt time.Time) {
	if m == nil || occurredAt.IsZero() {
		return
	}
	reason = normalizeFailureReason(reason)
	m.update(func(state *operationalState) {
		if state.failureTimestamps == nil {
			state.failureTimestamps = make(map[string]time.Time)
		}
		if previous := state.failureTimestamps[reason]; occurredAt.After(previous) {
			state.failureTimestamps[reason] = occurredAt
		}
	})
}

// SetDatapathObservation publishes the latest scan result. Unknown names and
// states are discarded rather than creating unbounded series.
func (m *OperationalMetrics) SetDatapathObservation(observation DatapathObservation) {
	if m == nil {
		return
	}
	observation = normalizeDatapathObservation(observation)
	m.update(func(state *operationalState) { state.datapath = observation })
}

// RecordReconcile records one completed reconciliation. result must be
// "success" or "error"; unrecognized labels are mapped to bounded values.
func (m *OperationalMetrics) RecordReconcile(kind, result, class string, duration time.Duration) {
	if m == nil {
		return
	}
	kind = normalizeReconcileKind(kind)
	result = normalizeReconcileResult(result)
	class = normalizeReconcileClass(class, result)
	m.reconcileTotal.WithLabelValues(kind, result, class).Inc()
	if duration < 0 {
		duration = 0
	}
	m.reconcileDuration.WithLabelValues(kind).Observe(duration.Seconds())
}

func (m *OperationalMetrics) update(apply func(*operationalState)) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	previous := m.current.Load()
	next := cloneOperationalState(previous)
	apply(&next)
	m.current.Store(&next)
}

func (m *OperationalMetrics) Describe(ch chan<- *prometheus.Desc) {
	m.reconcileTotal.Describe(ch)
	m.reconcileDuration.Describe(ch)
	ch <- m.intentionallyDisabled
	ch <- m.countersEnabled
	ch <- m.datapathStateAvailable
	ch <- m.datapathDrift
	ch <- m.datapathDriftReason
	ch <- m.datapathMapStatus
	ch <- m.agentFailureTimestamp
}

func (m *OperationalMetrics) Collect(ch chan<- prometheus.Metric) {
	m.reconcileTotal.Collect(ch)
	m.reconcileDuration.Collect(ch)
	state := cloneOperationalState(m.current.Load())
	ch <- prometheus.MustNewConstMetric(m.intentionallyDisabled, prometheus.GaugeValue, boolFloat(state.intentionallyDisabled))
	ch <- prometheus.MustNewConstMetric(m.countersEnabled, prometheus.GaugeValue, boolFloat(state.countersEnabled))
	ch <- prometheus.MustNewConstMetric(m.datapathStateAvailable, prometheus.GaugeValue, boolFloat(state.datapath.Observed))
	ch <- prometheus.MustNewConstMetric(m.datapathDrift, prometheus.GaugeValue, boolFloat(state.datapath.Drift))
	for _, reason := range driftReasons {
		value := 0.0
		if state.datapath.Reason == reason {
			value = 1
		}
		ch <- prometheus.MustNewConstMetric(m.datapathDriftReason, prometheus.GaugeValue, value, reason)
	}
	for _, name := range knownDatapathMaps {
		for _, status := range mapStatuses {
			value := 0.0
			if state.datapath.Maps[name] == status {
				value = 1
			}
			ch <- prometheus.MustNewConstMetric(m.datapathMapStatus, prometheus.GaugeValue, value, name, string(status))
		}
	}
	for _, reason := range failureReasons {
		if at := state.failureTimestamps[reason]; !at.IsZero() {
			ch <- prometheus.MustNewConstMetric(m.agentFailureTimestamp, prometheus.GaugeValue, float64(at.Unix()), reason)
		}
	}
}

func normalizeDatapathObservation(observation DatapathObservation) DatapathObservation {
	result := unknownDatapathObservation()
	if !observation.Observed {
		return result
	}
	result.Observed = true
	result.Drift = observation.Drift
	result.Reason = normalizeDriftReason(observation.Reason, observation.Drift)
	for _, name := range knownDatapathMaps {
		status := observation.Maps[name]
		if status == MapStatusPresent || status == MapStatusMissing {
			result.Maps[name] = status
		}
	}
	return result
}

func unknownDatapathObservation() DatapathObservation {
	maps := make(map[string]MapStatus, len(knownDatapathMaps))
	for _, name := range knownDatapathMaps {
		maps[name] = MapStatusUnknown
	}
	return DatapathObservation{Reason: datapathDriftScanUnavailable, Maps: maps}
}

func normalizeDriftReason(reason string, drift bool) string {
	if !drift {
		return datapathDriftNone
	}
	switch reason {
	case datapathDriftStateMismatch, datapathDriftMarker, datapathDriftOwnership:
		return reason
	default:
		return datapathDriftOther
	}
}

func normalizeReconcileKind(kind string) string {
	switch kind {
	case "Global", "LocalEndpoint", "RemoteEndpoint", "Health":
		return kind
	default:
		return "Other"
	}
}

func normalizeReconcileResult(result string) string {
	if result == "success" {
		return result
	}
	return "error"
}

func normalizeReconcileClass(class, result string) string {
	if result == "success" {
		return "Success"
	}
	switch class {
	case "Retryable", "Stale", "Unsupported", "OwnershipConflict", "InvalidConfig", "SafetyViolation", "Internal":
		return class
	default:
		return "Other"
	}
}

func normalizeFailureReason(reason string) string {
	for _, known := range failureReasons {
		if reason == known {
			return known
		}
	}
	return "OTHER"
}

func cloneOperationalState(state *operationalState) operationalState {
	if state == nil {
		return operationalState{datapath: unknownDatapathObservation()}
	}
	copy := *state
	copy.datapath.Maps = make(map[string]MapStatus, len(state.datapath.Maps))
	for name, status := range state.datapath.Maps {
		copy.datapath.Maps[name] = status
	}
	copy.failureTimestamps = make(map[string]time.Time, len(state.failureTimestamps))
	for reason, at := range state.failureTimestamps {
		copy.failureTimestamps[reason] = at
	}
	return copy
}

func boolFloat(value bool) float64 {
	if value {
		return 1
	}
	return 0
}
