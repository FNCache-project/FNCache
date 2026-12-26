package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/cat-cc-Lcos/FNCache/internal/endpoint"
	"github.com/cat-cc-Lcos/FNCache/internal/kubernetes"
	"github.com/cat-cc-Lcos/FNCache/internal/observability"
	"github.com/cat-cc-Lcos/FNCache/internal/reconcile"
)

func TestStatusPublishesAndClearsRemotePodReport(t *testing.T) {
	store := kubernetes.NewSnapshotStore()
	if err := store.UpsertNode(kubernetes.NodeSnapshot{Identity: endpoint.NodeIdentity{Name: "node-a", UID: "node-a"}}); err != nil {
		t.Fatal(err)
	}
	if err := store.UpsertPod(endpoint.PodSnapshot{
		Identity: endpoint.PodIdentity{Namespace: "default", Name: "remote", UID: "pod-remote"},
		NodeName: "node-late", PodIPv4: netip.MustParseAddr("10.42.1.2"), Phase: "Running",
	}); err != nil {
		t.Fatal(err)
	}
	runtime := &DynamicRuntime{config: dynamicTestConfig(), snapshots: observability.NewSnapshotStore(), store: store}
	first := runtime.Status(context.Background())
	if first.RemotePods.Pending != 1 || first.RemotePods.Reasons[reconcile.RemoteReasonNodeMissing] != 1 {
		t.Fatalf("initial remote report = %+v", first.RemotePods)
	}
	if err := store.UpsertNode(kubernetes.NodeSnapshot{Identity: endpoint.NodeIdentity{Name: "node-late", UID: "node-late"}, InternalIPv4: netip.MustParseAddr("192.0.2.12")}); err != nil {
		t.Fatal(err)
	}
	second := runtime.Status(context.Background())
	if second.RemotePods.Pending != 0 || second.RemotePods.Ready != 1 || len(second.RemotePods.Reasons) != 0 {
		t.Fatalf("recovered remote report = %+v", second.RemotePods)
	}
}

func TestStatusPublishesCachedHealthAndDatapathState(t *testing.T) {
	runtime := &DynamicRuntime{
		config:      dynamicTestConfig(),
		snapshots:   observability.NewSnapshotStore(),
		lifecycle:   reconcile.NewAgentStateMachine(),
		healthEpoch: NewHealthEpoch(),
	}
	if err := runtime.lifecycle.Transition(reconcile.AgentReconciling); err != nil {
		t.Fatal(err)
	}
	if err := runtime.lifecycle.Transition(reconcile.AgentReady); err != nil {
		t.Fatal(err)
	}
	runtime.recordScanStatus(ScanResult{
		Level:              ScanFull,
		DatapathObserved:   true,
		DatapathReady:      true,
		DatapathGeneration: 42,
	})

	got := runtime.Status(context.Background())
	if got.Generation != 42 || !got.DatapathEnabled || !got.Condition(observability.DatapathReady) {
		t.Fatalf("status = %+v", got)
	}
	if got.Ready {
		t.Fatal("status became ready without a synchronized Kubernetes health observation")
	}
	stored := runtime.snapshots.Snapshot()
	if !reflect.DeepEqual(got, stored) {
		t.Fatalf("published snapshot differs from Status result: got=%+v stored=%+v", got, stored)
	}
}

func TestStatusClearsStaleDatapathMetadataAfterObservedDisabled(t *testing.T) {
	runtime := &DynamicRuntime{
		config:      dynamicTestConfig(),
		snapshots:   observability.NewSnapshotStore(),
		lifecycle:   reconcile.NewAgentStateMachine(),
		healthEpoch: NewHealthEpoch(),
	}
	if err := runtime.lifecycle.Transition(reconcile.AgentReconciling); err != nil {
		t.Fatal(err)
	}
	if err := runtime.lifecycle.Transition(reconcile.AgentReady); err != nil {
		t.Fatal(err)
	}
	runtime.setDatapathStatus(true, 42)
	runtime.setDatapathUnavailable("DATAPATH_STATE_UNAVAILABLE")
	runtime.recordScanStatus(ScanResult{Level: ScanFull, DatapathObserved: true})

	got := runtime.Status(context.Background())
	if got.DatapathEnabled || got.Generation != 0 || got.Reason != "DATAPATH_DISABLED" {
		t.Fatalf("status retained stale datapath metadata: %+v", got)
	}
}

func TestRecordScanStatusPublishesOperationalDatapathObservation(t *testing.T) {
	metrics := observability.NewOperationalMetrics()
	runtime := &DynamicRuntime{operationalMetrics: metrics}
	runtime.recordScanStatus(ScanResult{
		Level:            ScanFull,
		DatapathObserved: true,
		DatapathDrift:    true,
		DriftReason:      "MARKER_DRIFT",
		MapStatuses: map[string]observability.MapStatus{
			"control_map": observability.MapStatusPresent,
			"stats_map":   observability.MapStatusMissing,
		},
	})

	registry := prometheus.NewRegistry()
	if err := registry.Register(metrics); err != nil {
		t.Fatal(err)
	}
	families, err := registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	familiesByName := make(map[string]*dto.MetricFamily, len(families))
	for _, family := range families {
		familiesByName[family.GetName()] = family
	}
	assertAgentMetricGauge(t, familiesByName["oncache_datapath_state_available"], nil, 1)
	assertAgentMetricGauge(t, familiesByName["oncache_datapath_drift"], nil, 1)
	assertAgentMetricGauge(t, familiesByName["oncache_datapath_drift_reason"], map[string]string{"reason": "MARKER_DRIFT"}, 1)
	assertAgentMetricGauge(t, familiesByName["oncache_datapath_map_status"], map[string]string{"map": "control_map", "status": "present"}, 1)
	assertAgentMetricGauge(t, familiesByName["oncache_datapath_map_status"], map[string]string{"map": "stats_map", "status": "missing"}, 1)
	if familiesByName["oncache_datapath_state_available"] == nil {
		t.Fatal("datapath availability metric is missing")
	}
}

func assertAgentMetricGauge(t *testing.T, family *dto.MetricFamily, labels map[string]string, want float64) {
	t.Helper()
	if family == nil {
		t.Fatal("expected metric family is missing")
	}
	for _, metric := range family.GetMetric() {
		if len(metric.GetLabel()) != len(labels) {
			continue
		}
		matches := true
		for _, label := range metric.GetLabel() {
			if labels[label.GetName()] != label.GetValue() {
				matches = false
				break
			}
		}
		if matches && metric.GetGauge().GetValue() == want {
			return
		}
	}
	t.Fatalf("metric %s with labels %v did not have gauge value %v", family.GetName(), labels, want)
}

func TestStatusPreservesDatapathFailureReasonWhenDegraded(t *testing.T) {
	runtime := &DynamicRuntime{
		config:      dynamicTestConfig(),
		snapshots:   observability.NewSnapshotStore(),
		lifecycle:   reconcile.NewAgentStateMachine(),
		healthEpoch: NewHealthEpoch(),
	}
	if err := runtime.lifecycle.Transition(reconcile.AgentReconciling); err != nil {
		t.Fatal(err)
	}
	if err := runtime.lifecycle.Transition(reconcile.AgentReady); err != nil {
		t.Fatal(err)
	}
	runtime.setDatapathUnavailable(reconcile.ReasonLocalNodeMissing)
	if err := runtime.lifecycle.Transition(reconcile.AgentDegraded); err != nil {
		t.Fatal(err)
	}
	got := runtime.Status(context.Background())
	if got.Ready || got.DatapathEnabled || got.Reason != reconcile.ReasonLocalNodeMissing {
		t.Fatalf("degraded status lost datapath failure reason: %+v", got)
	}
}

func TestStatusLogsHealthFailureAndRecovery(t *testing.T) {
	var output bytes.Buffer
	logger, err := observability.New(observability.LoggingConfig{
		Level: "debug", Component: "agent", Node: "node-a", Writer: &output, RateInterval: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	runtime := &DynamicRuntime{
		config:      dynamicTestConfig(),
		snapshots:   observability.NewSnapshotStore(),
		lifecycle:   reconcile.NewAgentStateMachine(),
		healthEpoch: NewHealthEpoch(),
		logger:      logger,
	}
	if err := runtime.lifecycle.Transition(reconcile.AgentReconciling); err != nil {
		t.Fatal(err)
	}
	if err := runtime.lifecycle.Transition(reconcile.AgentReady); err != nil {
		t.Fatal(err)
	}
	runtime.setDatapathUnavailable("DATAPATH_STATE_UNAVAILABLE")
	runtime.Status(context.Background())
	runtime.setDatapathStatus(true, 42)
	runtime.Status(context.Background())
	runtime.setDatapathUnavailable("DATAPATH_STATE_UNAVAILABLE")
	runtime.Status(context.Background())

	lines := bytes.Split(bytes.TrimSpace(output.Bytes()), []byte{'\n'})
	if len(lines) != 2 {
		t.Fatalf("health transition log count = %d, output=%s", len(lines), output.String())
	}
	seen := map[string]map[string]any{}
	for _, line := range lines {
		var record map[string]any
		if err := json.Unmarshal(line, &record); err != nil {
			t.Fatal(err)
		}
		seen[record["msg"].(string)] = record
	}
	if seen["health recovered"]["reason"] != "DATAPATH_RECOVERED" || seen["health recovered"]["generation"] != float64(42) {
		t.Fatalf("recovery event = %#v", seen["health recovered"])
	}
	if seen["health failure"]["reason"] != "DATAPATH_DISABLED" || seen["health failure"]["generation"] != float64(42) {
		t.Fatalf("failure event = %#v", seen["health failure"])
	}
}

func TestHealthFailureUsesLastKnownGeneration(t *testing.T) {
	conditions := func(apiHealthy bool) map[observability.ConditionType]bool {
		return map[observability.ConditionType]bool{
			observability.DatapathReady:  false,
			observability.KubeAPIHealthy: apiHealthy,
			observability.HeartbeatFresh: false,
		}
	}
	previous := observability.Snapshot{State: reconcile.AgentReady, Conditions: conditions(true)}
	current := observability.Snapshot{State: reconcile.AgentReady, Conditions: conditions(false)}
	events := healthTransitionEvents(previous, current, 42)
	if len(events) != 1 {
		t.Fatalf("health events = %#v", events)
	}
	if !containsAttr(events[0].Attrs, "generation", uint64(42)) {
		t.Fatalf("health event omitted last known generation: %#v", events[0])
	}
}

func containsAttr(attrs []any, key string, want any) bool {
	for index := 0; index+1 < len(attrs); index += 2 {
		if attrs[index] == key && attrs[index+1] == want {
			return true
		}
	}
	return false
}

func TestObservabilityRequestsDoNotRefreshRuntimeState(t *testing.T) {
	client := fake.NewSimpleClientset()
	runtime, err := newDynamicRuntimeWithFactory(dynamicTestConfig(), client, func(context.Context, datapathComponentConfig) (*datapathComponents, error) {
		return nil, errors.New("unused datapath factory")
	})
	if err != nil {
		t.Fatal(err)
	}
	handler, err := observability.NewHandler(observability.HandlerConfig{DebugState: true}, runtime.SnapshotStore())
	if err != nil {
		t.Fatal(err)
	}
	before := len(client.Actions())
	for _, path := range []string{"/readyz", "/metrics", "/debug/state"} {
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, path, nil))
	}
	if after := len(client.Actions()); after != before {
		t.Fatalf("HTTP observability requests issued %d Kubernetes actions", after-before)
	}
}

func TestRuntimeRegistersOperationalMetricsAndConfigurationFlags(t *testing.T) {
	cfg := dynamicTestConfig()
	cfg.Features.Enabled = false
	runtime, err := newDynamicRuntimeWithFactory(cfg, fake.NewSimpleClientset(), func(context.Context, datapathComponentConfig) (*datapathComponents, error) {
		return nil, errors.New("unused datapath factory")
	})
	if err != nil {
		t.Fatal(err)
	}
	collectors := runtime.ObservabilityCollectors()
	if len(collectors) != 1 {
		t.Fatalf("observability collectors = %d, want only operational metrics when stats are disabled", len(collectors))
	}
	registry := prometheus.NewRegistry()
	for _, collector := range collectors {
		if err := registry.Register(collector); err != nil {
			t.Fatal(err)
		}
	}
	families, err := registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	familiesByName := make(map[string]*dto.MetricFamily, len(families))
	for _, family := range families {
		familiesByName[family.GetName()] = family
	}
	assertAgentMetricGauge(t, familiesByName["oncache_agent_intentionally_disabled"], nil, 1)
	assertAgentMetricGauge(t, familiesByName["oncache_datapath_counters_enabled"], nil, 0)

	metricHandler := reconcileEventLogger(nil, runtime.operationalMetrics)
	metricHandler(context.Background(), reconcile.ReconcileEvent{
		Message: "reconcile completed", Kind: reconcile.ReconcileGlobal, Duration: 250 * time.Millisecond,
	})
	families, err = registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, family := range families {
		if family.GetName() != "oncache_reconcile_total" {
			continue
		}
		for _, metric := range family.GetMetric() {
			labels := make(map[string]string, len(metric.GetLabel()))
			for _, label := range metric.GetLabel() {
				labels[label.GetName()] = label.GetValue()
			}
			if labels["kind"] == "Global" && labels["result"] == "success" && metric.GetCounter().GetValue() == 1 {
				return
			}
		}
	}
	t.Fatal("global reconcile completion was not recorded")
}
