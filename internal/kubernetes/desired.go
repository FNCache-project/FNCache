package kubernetes

import (
	"fmt"
	"net/netip"

	"github.com/cat-cc-Lcos/FNCache/internal/endpoint"
	"github.com/cat-cc-Lcos/FNCache/internal/reconcile"
)

// BuildDesiredState separates Kubernetes Pod intent from resolved endpoint identity.
func BuildDesiredState(snapshot Snapshot, base reconcile.DesiredState, localNode string, resolved map[string]endpoint.Endpoint) (reconcile.DesiredState, error) {
	if localNode == "" {
		return reconcile.DesiredState{}, fmt.Errorf("local node name is required")
	}
	if _, ok := snapshot.Nodes[localNode]; !ok {
		return reconcile.DesiredState{}, fmt.Errorf("local Node %q is missing from Snapshot", localNode)
	}

	desired := base
	desired.LocalPods = make(map[string]endpoint.PodSnapshot)
	desired.LocalEndpoints = make(map[string]endpoint.Endpoint)
	desired.RemoteEndpoints = make(map[netip.Addr]reconcile.RemoteEndpoint)
	for uid, pod := range snapshot.Pods {
		if pod.NodeName == localNode && !pod.HostNetwork && !pod.Deleting {
			desired.LocalPods[uid] = pod
		}
	}
	for uid, endpoint := range resolved {
		if _, ok := desired.LocalPods[uid]; !ok {
			continue
		}
		if endpoint.Pod.UID != uid {
			return reconcile.DesiredState{}, fmt.Errorf("resolved endpoint UID mismatch for %q", uid)
		}
		if err := endpoint.Validate(); err != nil {
			return reconcile.DesiredState{}, fmt.Errorf("validate resolved endpoint %q: %w", uid, err)
		}
		desired.LocalEndpoints[uid] = cloneEndpoint(endpoint)
	}
	var err error
	desired.RemotePods, err = collectRemotePods(snapshot, localNode, func(podIP, nodeIP netip.Addr) error {
		if existing, ok := desired.RemoteEndpoints[podIP]; ok && existing.NodeIPv4 != nodeIP {
			return fmt.Errorf("remote PodIP %s maps to multiple NodeIP addresses", podIP)
		}
		desired.RemoteEndpoints[podIP] = reconcile.RemoteEndpoint{PodIPv4: podIP, NodeIPv4: nodeIP}
		return nil
	})
	if err != nil {
		return reconcile.DesiredState{}, err
	}
	return desired, nil
}

func cloneEndpoint(endpoint endpoint.Endpoint) endpoint.Endpoint {
	endpoint.PeerLink.MAC = append([]byte(nil), endpoint.PeerLink.MAC...)
	endpoint.HostLink.MAC = append([]byte(nil), endpoint.HostLink.MAC...)
	return endpoint
}
