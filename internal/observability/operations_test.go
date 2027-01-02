package observability

import (
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
)

func TestOperationalMetricsExposeBoundedReconcileAndDatapathState(t *testing.T) {
	metrics := NewOperationalMetrics()
	metrics.SetIntentionallyDisabled(true)
	metrics.SetCountersEnabled(true)
	metrics.SetDatapathObservation(DatapathObservation{
		Observed: true,
		Drift:    true,
		Reason:   datapathDriftMarker,
		Maps: map[string]MapStatus{
			"control_map":        MapStatusPresent,
			"stats_map":          MapStatusMissing,
			"unbounded-user-map": MapStatusPresent,
		},
	})
	metrics.RecordReconcile("LocalEndpoint", "error", "OwnershipConflict", 250*time.Millisecond)
	metrics.RecordReconcile("resource-name-from-error", "unexpected", "arbitrary error text", 500*time.Millisecond)

	registry := prometheus.NewRegistry()
	if err := registry.Register(metrics); err != nil {
		t.Fatal(err)
	}
	families, err := registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	byName := make(map[string]*dto.MetricFamily, len(families))
	for _, family := range families {
		byName[family.GetName()] = family
	}

	assertOperationGauge(t, byName[metricAgentIntentionalDisable], nil, 1)
	assertOperationGauge(t, byName[metricDatapathCountersEnabled], nil, 1)
	assertOperationGauge(t, byName[metricDatapathStateAvailable], nil, 1)
	assertOperationGauge(t, byName[metricDatapathDrift], nil, 1)
	assertOperationGauge(t, byName[metricDatapathDriftReason], map[string]string{"reason": datapathDriftMarker}, 1)
	assertOperationGauge(t, byName[metricDatapathMapStatus], map[string]string{"map": "control_map", "status": "present"}, 1)
	assertOperationGauge(t, byName[metricDatapathMapStatus], map[string]string{"map": "stats_map", "status": "missing"}, 1)
	assertOperationGauge(t, byName[metricDatapathMapStatus], map[string]string{"map": "egress_cache", "status": "unknown"}, 1)
	assertOperationCounter(t, byName[metricReconcileTotal], map[string]string{
		"kind": "LocalEndpoint", "result": "error", "class": "OwnershipConflict",
	}, 1)
	assertOperationCounter(t, byName[metricReconcileTotal], map[string]string{
		"kind": "Other", "result": "error", "class": "Other",
	}, 1)
	assertOperationHistogram(t, byName[metricReconcileDuration], map[string]string{"kind": "LocalEndpoint"}, 1, .25)
}

func TestOperationalMetricsUnavailableObservationIsExplicit(t *testing.T) {
	metrics := NewOperationalMetrics()
	registry := prometheus.NewRegistry()
	if err := registry.Register(metrics); err != nil {
		t.Fatal(err)
	}
	families, err := registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	byName := make(map[string]*dto.MetricFamily, len(families))
	for _, family := range families {
		byName[family.GetName()] = family
	}
	assertOperationGauge(t, byName[metricDatapathStateAvailable], nil, 0)
	assertOperationGauge(t, byName[metricDatapathDriftReason], map[string]string{"reason": datapathDriftScanUnavailable}, 1)
	for _, name := range KnownDatapathMaps() {
		assertOperationGauge(t, byName[metricDatapathMapStatus], map[string]string{"map": name, "status": "unknown"}, 1)
	}
}

func TestOperationalMetricsPreinitializesReconcileErrorSeries(t *testing.T) {
	metrics := NewOperationalMetrics()
	registry := prometheus.NewRegistry()
	if err := registry.Register(metrics); err != nil {
		t.Fatal(err)
	}
	assertInitialErrorSeries := func(want float64) {
		t.Helper()
		families, err := registry.Gather()
		if err != nil {
			t.Fatal(err)
		}
		for _, family := range families {
			if family.GetName() == metricReconcileTotal {
				count := 0
				for _, metric := range family.GetMetric() {
					if labelValue(metric, "result") != "error" {
						continue
					}
					count++
					if labelValue(metric, "kind") == "Global" && labelValue(metric, "class") == "Internal" && metric.GetCounter().GetValue() != want {
						t.Fatalf("initial Global/Internal error counter = %v, want %v", metric.GetCounter().GetValue(), want)
					}
				}
				if count != len(reconcileKinds)*len(reconcileErrorClasses) {
					t.Fatalf("preinitialized error series = %d, want %d", count, len(reconcileKinds)*len(reconcileErrorClasses))
				}
				return
			}
		}
		t.Fatalf("metric family %s is missing", metricReconcileTotal)
	}
	assertInitialErrorSeries(0)
	metrics.RecordReconcile("Global", "error", "Internal", time.Second)
	assertInitialErrorSeries(1)
}

func TestOperationalMetricsExposeRecentFailureTimestamp(t *testing.T) {
	metrics := NewOperationalMetrics()
	failedAt := time.Unix(1234, 0)
	metrics.RecordOperationalFailure("HEARTBEAT_STALE", failedAt)
	metrics.RecordOperationalFailure("unbounded-error-text", failedAt.Add(time.Second))
	registry := prometheus.NewRegistry()
	if err := registry.Register(metrics); err != nil {
		t.Fatal(err)
	}
	families, err := registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, family := range families {
		if family.GetName() != metricAgentFailureTimestamp {
			continue
		}
		assertOperationGauge(t, family, map[string]string{"reason": "HEARTBEAT_STALE"}, 1234)
		assertOperationGauge(t, family, map[string]string{"reason": "OTHER"}, 1235)
		return
	}
	t.Fatalf("metric family %s is missing", metricAgentFailureTimestamp)
}

func assertOperationGauge(t *testing.T, family *dto.MetricFamily, labels map[string]string, want float64) {
	t.Helper()
	if family == nil {
		t.Fatal("expected gauge family is missing")
	}
	for _, metric := range family.GetMetric() {
		if operationLabelsMatch(metric, labels) && metric.GetGauge().GetValue() == want {
			return
		}
	}
	t.Fatalf("metric %s with labels %v did not have gauge value %v", family.GetName(), labels, want)
}

func assertOperationCounter(t *testing.T, family *dto.MetricFamily, labels map[string]string, want float64) {
	t.Helper()
	if family == nil {
		t.Fatal("expected counter family is missing")
	}
	for _, metric := range family.GetMetric() {
		if operationLabelsMatch(metric, labels) && metric.GetCounter().GetValue() == want {
			return
		}
	}
	t.Fatalf("metric %s with labels %v did not have counter value %v", family.GetName(), labels, want)
}

func assertOperationHistogram(t *testing.T, family *dto.MetricFamily, labels map[string]string, count uint64, sum float64) {
	t.Helper()
	if family == nil {
		t.Fatal("expected histogram family is missing")
	}
	for _, metric := range family.GetMetric() {
		if operationLabelsMatch(metric, labels) && metric.GetHistogram().GetSampleCount() == count && metric.GetHistogram().GetSampleSum() >= sum {
			return
		}
	}
	t.Fatalf("metric %s with labels %v did not have histogram count=%d sum>=%v", family.GetName(), labels, count, sum)
}

func operationLabelsMatch(metric *dto.Metric, want map[string]string) bool {
	if len(metric.GetLabel()) != len(want) {
		return false
	}
	for _, label := range metric.GetLabel() {
		if want[label.GetName()] != label.GetValue() {
			return false
		}
	}
	return true
}

func labelValue(metric *dto.Metric, name string) string {
	for _, label := range metric.GetLabel() {
		if label.GetName() == name {
			return label.GetValue()
		}
	}
	return ""
}
