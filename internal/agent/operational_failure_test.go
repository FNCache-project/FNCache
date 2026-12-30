package agent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"k8s.io/client-go/kubernetes/fake"
)

func TestOperationalFailureMarkerRoundTripExpiresAndSeparatesInstallations(t *testing.T) {
	stateDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(stateDir, "state.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	now := time.Now().Truncate(time.Second)
	want := map[string]time.Time{
		"HEARTBEAT_STALE": now.Add(-time.Minute),
		"MARKER_DRIFT":    now.Add(-2 * time.Minute),
		"AGENT_FAILURE":   now.Add(-20 * time.Minute),
	}
	if err := persistOperationalFailures(stateDir, "install-a", want, now); err != nil {
		t.Fatal(err)
	}
	got, err := loadOperationalFailures(stateDir, "install-a", now)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || !got["HEARTBEAT_STALE"].Equal(want["HEARTBEAT_STALE"]) || !got["MARKER_DRIFT"].Equal(want["MARKER_DRIFT"]) {
		t.Fatalf("loaded operational failures = %#v, want the two recent failures", got)
	}
	otherInstall, err := loadOperationalFailures(stateDir, "install-b", now)
	if err != nil {
		t.Fatal(err)
	}
	if len(otherInstall) != 0 {
		t.Fatalf("other installation loaded stale failure markers: %#v", otherInstall)
	}
}

func TestOperationalFailureMarkerRequiresInstallationIdentity(t *testing.T) {
	stateDir := t.TempDir()
	if err := persistOperationalFailures(stateDir, "", map[string]time.Time{"HEARTBEAT_STALE": time.Now()}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(stateDir, operationalFailureMarkerName)); !os.IsNotExist(err) {
		t.Fatalf("failure marker was written without an installation identity: err=%v", err)
	}
}

func TestRuntimeRecordsAndPersistsOperationalFailure(t *testing.T) {
	stateDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(stateDir, "state.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	runtime := &DynamicRuntime{config: dynamicTestConfig(), operationalMetrics: nil}
	runtime.config.StateDir = stateDir
	runtime.config.InstallationID = "install-test"
	runtime.recordOperationalFailure("HEARTBEAT_STALE")
	loaded, err := loadOperationalFailures(stateDir, "install-test", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := loaded["HEARTBEAT_STALE"]; !ok {
		t.Fatalf("runtime did not persist heartbeat failure: %#v", loaded)
	}
}

func TestRuntimeRestoresPersistedFailureForPrometheus(t *testing.T) {
	stateDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(stateDir, "state.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	failedAt := time.Now().Truncate(time.Second)
	if err := persistOperationalFailures(stateDir, "install-test", map[string]time.Time{"HEARTBEAT_STALE": failedAt}, failedAt); err != nil {
		t.Fatal(err)
	}
	cfg := dynamicTestConfig()
	cfg.StateDir = stateDir
	cfg.InstallationID = "install-test"
	runtime, err := newDynamicRuntimeWithFactory(cfg, fake.NewSimpleClientset(), func(context.Context, datapathComponentConfig) (*datapathComponents, error) {
		return nil, errors.New("unused datapath factory")
	})
	if err != nil {
		t.Fatal(err)
	}
	registry := prometheus.NewRegistry()
	for _, collector := range runtime.ObservabilityCollectors() {
		if err := registry.Register(collector); err != nil {
			t.Fatal(err)
		}
	}
	families, err := registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, family := range families {
		if family.GetName() == "oncache_agent_failure_timestamp_seconds" {
			assertAgentMetricGauge(t, family, map[string]string{"reason": "HEARTBEAT_STALE"}, float64(failedAt.Unix()))
			return
		}
	}
	t.Fatal("persisted failure timestamp metric was not restored")
}
