package kubernetes

import (
	"fmt"
	"net/netip"
	"reflect"
	"testing"
	"time"

	"github.com/cat-cc-Lcos/FNCache/internal/endpoint"
	"github.com/cat-cc-Lcos/FNCache/internal/reconcile"
)

func desiredPod(uid, node string, ip netip.Addr) endpoint.PodSnapshot {
	return endpoint.PodSnapshot{Identity: endpoint.PodIdentity{Namespace: "default", Name: uid, UID: uid}, NodeName: node, PodIPv4: ip, Phase: "Running"}
}

func desiredEndpoint(uid string) endpoint.Endpoint {
	return endpoint.Endpoint{Pod: endpoint.PodIdentity{Namespace: "default", Name: uid, UID: uid}, Node: endpoint.NodeIdentity{Name: "node-a"}, PodIPv4: netip.MustParseAddr("10.42.0.2"), NetNSInode: 42, PeerLink: endpoint.LinkIdentity{NetNSInode: 42, IfIndex: 2, IfName: "eth0", MAC: []byte{1, 2, 3, 4, 5, 6}}, HostLink: endpoint.LinkIdentity{IfIndex: 3, IfName: "vethweb", MAC: []byte{4, 5, 6, 7, 8, 9}}}
}

func TestBuildDesiredStateSeparatesPodsAndResolvedEndpoints(t *testing.T) {
	deleting := desiredPod("pod-deleting", "node-a", netip.MustParseAddr("10.42.0.5"))
	deleting.Deleting = true
	pending := desiredPod("pod-pending", "node-a", netip.Addr{})
	pending.Phase = "Pending"
	snapshot := Snapshot{Nodes: map[string]NodeSnapshot{"node-a": {Identity: endpoint.NodeIdentity{Name: "node-a", UID: "node-1"}}}, Pods: map[string]endpoint.PodSnapshot{
		"pod-local":   desiredPod("pod-local", "node-a", netip.MustParseAddr("10.42.0.2")),
		"pod-pending": pending, "pod-host": func() endpoint.PodSnapshot {
			p := desiredPod("pod-host", "node-a", netip.MustParseAddr("10.42.0.3"))
			p.HostNetwork = true
			return p
		}(),
		"pod-deleting": deleting, "pod-remote": desiredPod("pod-remote", "node-b", netip.MustParseAddr("10.42.1.2")),
	}}
	base := reconcile.DesiredState{Generation: 7, Enabled: true, RemoteEndpoints: map[netip.Addr]reconcile.RemoteEndpoint{netip.MustParseAddr("10.42.9.9"): {}}}
	resolved := map[string]endpoint.Endpoint{"pod-local": desiredEndpoint("pod-local"), "pod-remote": desiredEndpoint("pod-remote")}
	desired, err := BuildDesiredState(snapshot, base, "node-a", resolved)
	if err != nil {
		t.Fatal(err)
	}
	if len(desired.LocalPods) != 2 || desired.LocalPods["pod-local"].Identity.UID == "" || desired.LocalPods["pod-pending"].Identity.UID == "" {
		t.Fatalf("unexpected local Pods: %#v", desired.LocalPods)
	}
	if len(desired.LocalEndpoints) != 1 || desired.LocalEndpoints["pod-local"].Pod.UID != "pod-local" {
		t.Fatalf("unexpected local endpoints: %#v", desired.LocalEndpoints)
	}
	if len(desired.RemoteEndpoints) != 0 {
		t.Fatalf("remote endpoints were guessed: %#v", desired.RemoteEndpoints)
	}
	resolved["pod-local"].PeerLink.MAC[0] = 99
	if desired.LocalEndpoints["pod-local"].PeerLink.MAC[0] == 99 {
		t.Fatal("desired endpoint shares mutable MAC storage with input")
	}
}

func TestBuildDesiredStatePreservesEndpointScanSkipped(t *testing.T) {
	snapshot := Snapshot{
		Nodes: map[string]NodeSnapshot{"node-a": {Identity: endpoint.NodeIdentity{Name: "node-a", UID: "node-1"}}},
		Pods:  map[string]endpoint.PodSnapshot{"pod-a": desiredPod("pod-a", "node-a", netip.MustParseAddr("10.42.0.2"))},
	}
	base := reconcile.DesiredState{Enabled: true, EndpointScanSkipped: map[string]string{"pod-a": "endpoint not ready"}}
	desired, err := BuildDesiredState(snapshot, base, "node-a", nil)
	if err != nil {
		t.Fatal(err)
	}
	if desired.EndpointScanSkipped["pod-a"] != "endpoint not ready" {
		t.Fatalf("endpoint scan skip was lost: %#v", desired.EndpointScanSkipped)
	}
}

func TestBuildDesiredStateRejectsMissingNodeAndInvalidEndpoint(t *testing.T) {
	snapshot := Snapshot{Nodes: map[string]NodeSnapshot{}, Pods: map[string]endpoint.PodSnapshot{}}
	if _, err := BuildDesiredState(snapshot, reconcile.DesiredState{}, "node-a", nil); err == nil {
		t.Fatal("missing local Node was accepted")
	}
	snapshot.Nodes["node-a"] = NodeSnapshot{Identity: endpoint.NodeIdentity{Name: "node-a", UID: "node-1"}}
	snapshot.Pods["pod-a"] = desiredPod("pod-a", "node-a", netip.MustParseAddr("10.42.0.2"))
	invalid := desiredEndpoint("pod-a")
	invalid.ObservedAt = time.Time{}
	invalid.HostLink.IfIndex = 0
	if _, err := BuildDesiredState(snapshot, reconcile.DesiredState{}, "node-a", map[string]endpoint.Endpoint{"pod-a": invalid}); err == nil {
		t.Fatal("invalid resolved endpoint was accepted")
	}
}

func TestBuildDesiredStateRejectsEndpointUIDMismatch(t *testing.T) {
	snapshot := Snapshot{Nodes: map[string]NodeSnapshot{"node-a": {Identity: endpoint.NodeIdentity{Name: "node-a", UID: "node-1"}}}, Pods: map[string]endpoint.PodSnapshot{"pod-a": desiredPod("pod-a", "node-a", netip.MustParseAddr("10.42.0.2"))}}
	if _, err := BuildDesiredState(snapshot, reconcile.DesiredState{}, "node-a", map[string]endpoint.Endpoint{"pod-a": desiredEndpoint("pod-b")}); err == nil {
		t.Fatal("endpoint UID mismatch was accepted")
	}
}

func TestBuildDesiredStateBuildsRemoteEndpoints(t *testing.T) {
	remoteIP := netip.MustParseAddr("10.42.1.2")
	nodeIP := netip.MustParseAddr("192.0.2.11")
	snapshot := Snapshot{
		Nodes: map[string]NodeSnapshot{
			"node-a": {Identity: endpoint.NodeIdentity{Name: "node-a", UID: "node-1"}},
			"node-b": {Identity: endpoint.NodeIdentity{Name: "node-b", UID: "node-2"}, InternalIPv4: nodeIP},
		},
		Pods: map[string]endpoint.PodSnapshot{"pod-remote": desiredPod("pod-remote", "node-b", remoteIP)},
	}
	desired, err := BuildDesiredState(snapshot, reconcile.DesiredState{}, "node-a", nil)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := desired.RemoteEndpoints[remoteIP]
	if !ok || got.PodIPv4 != remoteIP || got.NodeIPv4 != nodeIP {
		t.Fatalf("unexpected remote mapping: %#v", desired.RemoteEndpoints)
	}
}

func TestBuildDesiredStateSkipsUnreadyRemotePods(t *testing.T) {
	for _, test := range []struct {
		name     string
		phase    string
		deleting bool
	}{
		{name: "pending", phase: "Pending"},
		{name: "unknown", phase: "Unknown"},
		{name: "succeeded", phase: "Succeeded"},
		{name: "failed", phase: "Failed"},
		{name: "deleting", phase: "Running", deleting: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			remoteIP := netip.MustParseAddr("10.42.1.2")
			pod := desiredPod("pod-remote", "node-b", remoteIP)
			pod.Phase = test.phase
			pod.Deleting = test.deleting
			snapshot := Snapshot{
				Nodes: map[string]NodeSnapshot{
					"node-a": {Identity: endpoint.NodeIdentity{Name: "node-a", UID: "node-1"}},
					"node-b": {Identity: endpoint.NodeIdentity{Name: "node-b", UID: "node-2"}, InternalIPv4: netip.MustParseAddr("192.0.2.11")},
				},
				Pods: map[string]endpoint.PodSnapshot{"pod-remote": pod},
			}
			desired, err := BuildDesiredState(snapshot, reconcile.DesiredState{}, "node-a", nil)
			if err != nil {
				t.Fatal(err)
			}
			if len(desired.RemoteEndpoints) != 0 {
				t.Fatalf("unready remote mapping was generated: %#v", desired.RemoteEndpoints)
			}
		})
	}
}

func TestBuildDesiredStateSkipsRemotePodWithoutNodeIP(t *testing.T) {
	remoteIP := netip.MustParseAddr("10.42.1.2")
	snapshot := Snapshot{
		Nodes: map[string]NodeSnapshot{"node-a": {Identity: endpoint.NodeIdentity{Name: "node-a", UID: "node-1"}}, "node-b": {Identity: endpoint.NodeIdentity{Name: "node-b", UID: "node-2"}}},
		Pods:  map[string]endpoint.PodSnapshot{"pod-remote": desiredPod("pod-remote", "node-b", remoteIP)},
	}
	desired, err := BuildDesiredState(snapshot, reconcile.DesiredState{}, "node-a", nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(desired.RemoteEndpoints) != 0 {
		t.Fatalf("unready remote mapping was generated: %#v", desired.RemoteEndpoints)
	}
}

func TestBuildDesiredStateReportsRemoteEligibilityByUID(t *testing.T) {
	ip := netip.MustParseAddr("10.42.1.2")
	snapshot := Snapshot{
		Nodes: map[string]NodeSnapshot{
			"node-a":          {Identity: endpoint.NodeIdentity{Name: "node-a", UID: "node-a"}},
			"node-ip-missing": {Identity: endpoint.NodeIdentity{Name: "node-ip-missing", UID: "node-ip-missing"}},
		},
		Pods: map[string]endpoint.PodSnapshot{},
	}
	add := func(uid, node string, phase string, podIP netip.Addr) {
		pod := desiredPod(uid, node, podIP)
		pod.Phase = phase
		snapshot.Pods[uid] = pod
	}
	add("uid-ready", "node-ready", "Running", ip)
	add("uid-node-missing", "node-missing", "Running", ip)
	add("uid-node-ip-missing", "node-ip-missing", "Running", ip)
	add("uid-ip-missing", "node-ready", "Running", netip.Addr{})
	add("uid-phase", "node-ready", "Pending", ip)
	add("uid-unassigned", "", "Pending", netip.Addr{})
	deleting := desiredPod("uid-deleting", "node-ready", ip)
	deleting.Deleting = true
	snapshot.Pods[deleting.Identity.UID] = deleting
	hostNetwork := desiredPod("uid-host-network", "node-ready", ip)
	hostNetwork.HostNetwork = true
	snapshot.Pods[hostNetwork.Identity.UID] = hostNetwork
	terminal := desiredPod("uid-terminal", "node-ready", ip)
	terminal.Phase = "Succeeded"
	snapshot.Pods[terminal.Identity.UID] = terminal
	snapshot.Nodes["node-ready"] = NodeSnapshot{Identity: endpoint.NodeIdentity{Name: "node-ready", UID: "node-ready"}, InternalIPv4: netip.MustParseAddr("192.0.2.11")}

	desired, err := BuildDesiredState(snapshot, reconcile.DesiredState{}, "node-a", nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(desired.RemoteEndpoints) != 1 || desired.RemotePods.Ready != 1 || desired.RemotePods.Pending != 5 || desired.RemotePods.Skipped != 3 {
		t.Fatalf("unexpected remote report/map: report=%+v map=%#v", desired.RemotePods, desired.RemoteEndpoints)
	}
	wantReasons := map[string]int{
		reconcile.RemoteReasonNodeMissing:           1,
		reconcile.RemoteReasonNodeInternalIPMissing: 1,
		reconcile.RemoteReasonPodIPMissing:          1,
		reconcile.RemoteReasonPhaseNotReady:         1,
		reconcile.RemoteReasonNodeUnassigned:        1,
		reconcile.RemoteReasonPodDeleting:           1,
		reconcile.RemoteReasonHostNetwork:           1,
		reconcile.RemoteReasonPhaseTerminal:         1,
	}
	if !reflect.DeepEqual(desired.RemotePods.Reasons, wantReasons) {
		t.Fatalf("remote reason counts = %#v, want %#v", desired.RemotePods.Reasons, wantReasons)
	}
	for index, summary := range desired.RemotePods.Summary {
		if index > 0 && desired.RemotePods.Summary[index-1].UID >= summary.UID {
			t.Fatalf("remote summary is not UID sorted: %+v", desired.RemotePods.Summary)
		}
	}
	if desired.RemotePods.Summary[0].UID != "uid-deleting" || desired.RemotePods.Summary[len(desired.RemotePods.Summary)-1].UID != "uid-unassigned" {
		t.Fatalf("unexpected UID summary order: %+v", desired.RemotePods.Summary)
	}
}

func TestBuildDesiredStateRemotePodRecoveryClearsPendingAndAddsMap(t *testing.T) {
	remoteIP := netip.MustParseAddr("10.42.1.2")
	snapshot := Snapshot{
		Nodes: map[string]NodeSnapshot{
			"node-a": {Identity: endpoint.NodeIdentity{Name: "node-a", UID: "node-a"}},
		},
		Pods: map[string]endpoint.PodSnapshot{"pod-remote": desiredPod("pod-remote", "node-late", remoteIP)},
	}
	first, err := BuildDesiredState(snapshot, reconcile.DesiredState{}, "node-a", nil)
	if err != nil {
		t.Fatal(err)
	}
	if first.RemotePods.Pending != 1 || len(first.RemoteEndpoints) != 0 || first.RemotePods.Reasons[reconcile.RemoteReasonNodeMissing] != 1 {
		t.Fatalf("missing-node state = report=%+v map=%#v", first.RemotePods, first.RemoteEndpoints)
	}
	snapshot.Nodes["node-late"] = NodeSnapshot{Identity: endpoint.NodeIdentity{Name: "node-late", UID: "node-late"}, InternalIPv4: netip.MustParseAddr("192.0.2.12")}
	second, err := BuildDesiredState(snapshot, first, "node-a", nil)
	if err != nil {
		t.Fatal(err)
	}
	if second.RemotePods.Pending != 0 || second.RemotePods.Ready != 1 || len(second.RemotePods.Reasons) != 0 {
		t.Fatalf("recovered state retained pending report: report=%+v", second.RemotePods)
	}
	if got := second.RemoteEndpoints[remoteIP]; got.NodeIPv4 != netip.MustParseAddr("192.0.2.12") {
		t.Fatalf("recovered map = %#v", second.RemoteEndpoints)
	}
}

func TestBuildDesiredStateRejectsConflictingRemotePodIP(t *testing.T) {
	ip := netip.MustParseAddr("10.42.1.2")
	snapshot := Snapshot{
		Nodes: map[string]NodeSnapshot{
			"node-a": {Identity: endpoint.NodeIdentity{Name: "node-a", UID: "node-a"}},
			"node-b": {Identity: endpoint.NodeIdentity{Name: "node-b", UID: "node-b"}, InternalIPv4: netip.MustParseAddr("192.0.2.11")},
			"node-c": {Identity: endpoint.NodeIdentity{Name: "node-c", UID: "node-c"}, InternalIPv4: netip.MustParseAddr("192.0.2.12")},
		},
		Pods: map[string]endpoint.PodSnapshot{
			"uid-a": desiredPod("uid-a", "node-b", ip),
			"uid-b": desiredPod("uid-b", "node-c", ip),
		},
	}
	if _, err := BuildDesiredState(snapshot, reconcile.DesiredState{}, "node-a", nil); err == nil {
		t.Fatal("conflicting remote PodIP was accepted")
	}
}

func TestReportRemotePodsBoundsUIDSummary(t *testing.T) {
	snapshot := Snapshot{Pods: make(map[string]endpoint.PodSnapshot)}
	for index := 0; index < maxRemotePodSummary+3; index++ {
		uid := fmt.Sprintf("uid-%02d", index)
		pod := desiredPod(uid, "node-missing", netip.MustParseAddr("10.42.1.2"))
		snapshot.Pods[uid] = pod
	}
	report := ReportRemotePods(snapshot, "node-a")
	if report.Pending != maxRemotePodSummary+3 || len(report.Summary) != maxRemotePodSummary || report.Omitted != 3 {
		t.Fatalf("bounded report = %+v", report)
	}
	for index, summary := range report.Summary {
		want := fmt.Sprintf("uid-%02d", index)
		if summary.UID != want {
			t.Fatalf("summary[%d] = %+v, want UID %q", index, summary, want)
		}
	}
}
