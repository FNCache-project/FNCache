package observability

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/cat-cc-Lcos/FNCache/internal/reconcile"
)

func TestNewHandlerRequiresSnapshotStore(t *testing.T) {
	if _, err := NewHandler(HandlerConfig{}, nil); err == nil {
		t.Fatal("handler accepted a nil snapshot store")
	}
}

func TestHTTPEndpoints(t *testing.T) {
	store := NewSnapshotStore(Snapshot{State: reconcile.AgentReady, Ready: true, Generation: 7, DatapathEnabled: true, APIHealthy: true, HeartbeatFresh: true, QueueDepth: 2})
	handler, err := NewHandler(HandlerConfig{}, store)
	if err != nil {
		t.Fatal(err)
	}
	request := func(path string) *httptest.ResponseRecorder {
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, path, nil))
		return recorder
	}
	if response := request("/livez"); response.Code != http.StatusOK || response.Body.String() != "ok\n" {
		t.Fatalf("livez response = %d %q", response.Code, response.Body.String())
	}
	if response := request("/readyz"); response.Code != http.StatusOK || response.Header().Get("Content-Type") != "application/json" || !strings.Contains(response.Body.String(), `"ready":true`) {
		t.Fatalf("readyz response = %d %s", response.Code, response.Body.String())
	}
	metrics := request("/metrics")
	if metrics.Code != http.StatusOK || !strings.HasPrefix(metrics.Header().Get("Content-Type"), "text/plain; version=0.0.4") {
		t.Fatalf("unexpected metrics response = %d %s", metrics.Code, metrics.Body.String())
	}
	if _, err := parseMetricFamilies(metrics.Body.String()); err != nil {
		t.Fatalf("metrics response was not parseable: %v", err)
	}
	if response := request("/debug/state"); response.Code != http.StatusNotFound {
		t.Fatalf("debug state was not disabled: %d", response.Code)
	}

	debugHandler, err := NewHandler(HandlerConfig{DebugState: true}, store)
	if err != nil {
		t.Fatal(err)
	}
	debugResponse := httptest.NewRecorder()
	debugHandler.ServeHTTP(debugResponse, httptest.NewRequest(http.MethodGet, "/debug/state", nil))
	if debugResponse.Code != http.StatusOK || !strings.Contains(debugResponse.Body.String(), `"generation":7`) {
		t.Fatalf("debug state response = %d %s", debugResponse.Code, debugResponse.Body.String())
	}
}

func TestReadyzReturnsUnavailableForDisabledState(t *testing.T) {
	store := NewSnapshotStore(Snapshot{State: reconcile.AgentDisabled, Reason: "CAPABILITY_UNSUPPORTED"})
	handler, err := NewHandler(HandlerConfig{}, store)
	if err != nil {
		t.Fatal(err)
	}
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if recorder.Code != http.StatusServiceUnavailable || !strings.Contains(recorder.Body.String(), "CAPABILITY_UNSUPPORTED") {
		t.Fatalf("unexpected disabled readiness response = %d %s", recorder.Code, recorder.Body.String())
	}
}

func TestHTTPEndpointsReadPublishedSnapshot(t *testing.T) {
	store := NewSnapshotStore(Snapshot{State: reconcile.AgentReady, DatapathEnabled: true, APIHealthy: true, HeartbeatFresh: true})
	handler, err := NewHandler(HandlerConfig{DebugState: true}, store)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/readyz", "/metrics", "/debug/state"} {
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, path, nil))
		if recorder.Code == http.StatusInternalServerError {
			t.Fatalf("%s returned an internal error", path)
		}
	}
	store.Update(Snapshot{State: reconcile.AgentDisabled, Reason: "AGENT_DISABLED"})
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if recorder.Code != http.StatusServiceUnavailable || !strings.Contains(recorder.Body.String(), "AGENT_DISABLED") {
		t.Fatalf("handler did not read the latest snapshot: %d %s", recorder.Code, recorder.Body.String())
	}
}

func TestDebugStateIncludesBoundedRemotePodReportOnly(t *testing.T) {
	store := NewSnapshotStore(Snapshot{
		State: reconcile.AgentReady,
		RemotePods: reconcile.RemotePodReport{
			Pending: 1,
			Reasons: map[string]int{reconcile.RemoteReasonNodeMissing: 1},
			Summary: []reconcile.RemotePodSummary{{UID: "pod-uid", Status: reconcile.RemotePodPending, Reason: reconcile.RemoteReasonNodeMissing}},
		},
	})
	handler, err := NewHandler(HandlerConfig{DebugState: true}, store)
	if err != nil {
		t.Fatal(err)
	}
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/debug/state", nil))
	body := recorder.Body.String()
	if !strings.Contains(body, `"remotePods"`) || !strings.Contains(body, `"uid":"pod-uid"`) || !strings.Contains(body, reconcile.RemoteReasonNodeMissing) {
		t.Fatalf("debug report missing remote summary: %s", body)
	}
	for _, field := range []string{"podSpec", "spec", "phase", "podIP", "namespace"} {
		if strings.Contains(body, `"`+field+`"`) {
			t.Fatalf("debug report exposed Pod field %q: %s", field, body)
		}
	}
}
