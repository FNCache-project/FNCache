package kubernetes

import (
	"net/netip"
	"sort"

	"github.com/cat-cc-Lcos/FNCache/internal/endpoint"
	"github.com/cat-cc-Lcos/FNCache/internal/reconcile"
)

const maxRemotePodSummary = 20

type remoteEligibility struct {
	status reconcile.RemotePodStatus
	reason string
	nodeIP netip.Addr
}

// remotePodEligibility follows the same precedence as remote map filtering.
// An empty status marks a local Pod, which belongs to the local endpoint scan.
func remotePodEligibility(pod endpoint.PodSnapshot, nodes map[string]NodeSnapshot, localNode string) remoteEligibility {
	switch {
	case pod.NodeName == "":
		return remoteEligibility{status: reconcile.RemotePodPending, reason: reconcile.RemoteReasonNodeUnassigned}
	case pod.NodeName == localNode:
		return remoteEligibility{}
	case pod.HostNetwork:
		return remoteEligibility{status: reconcile.RemotePodSkipped, reason: reconcile.RemoteReasonHostNetwork}
	case pod.Deleting:
		return remoteEligibility{status: reconcile.RemotePodSkipped, reason: reconcile.RemoteReasonPodDeleting}
	case pod.Phase == "Succeeded" || pod.Phase == "Failed":
		return remoteEligibility{status: reconcile.RemotePodSkipped, reason: reconcile.RemoteReasonPhaseTerminal}
	case !endpoint.IsEndpointPhaseReady(pod.Phase):
		return remoteEligibility{status: reconcile.RemotePodPending, reason: reconcile.RemoteReasonPhaseNotReady}
	case !pod.PodIPv4.IsValid() || !pod.PodIPv4.Is4():
		return remoteEligibility{status: reconcile.RemotePodPending, reason: reconcile.RemoteReasonPodIPMissing}
	}
	node, ok := nodes[pod.NodeName]
	if !ok {
		return remoteEligibility{status: reconcile.RemotePodPending, reason: reconcile.RemoteReasonNodeMissing}
	}
	if !node.InternalIPv4.IsValid() || !node.InternalIPv4.Is4() {
		return remoteEligibility{status: reconcile.RemotePodPending, reason: reconcile.RemoteReasonNodeInternalIPMissing}
	}
	return remoteEligibility{status: reconcile.RemotePodReady, nodeIP: node.InternalIPv4}
}

// ReportRemotePods summarizes one Kubernetes snapshot without retaining Pod specs or status.
func ReportRemotePods(snapshot Snapshot, localNode string) reconcile.RemotePodReport {
	report, _ := collectRemotePods(snapshot, localNode, nil)
	return report
}

func collectRemotePods(snapshot Snapshot, localNode string, onReady func(netip.Addr, netip.Addr) error) (reconcile.RemotePodReport, error) {
	report := reconcile.RemotePodReport{Reasons: make(map[string]int)}
	type podEntry struct {
		uid string
		key string
		pod endpoint.PodSnapshot
	}
	entries := make([]podEntry, 0, len(snapshot.Pods))
	for key, pod := range snapshot.Pods {
		uid := pod.Identity.UID
		if uid == "" {
			uid = key
		}
		entries = append(entries, podEntry{uid: uid, key: key, pod: pod})
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].uid != entries[j].uid {
			return entries[i].uid < entries[j].uid
		}
		return entries[i].key < entries[j].key
	})
	for _, entry := range entries {
		uid, pod := entry.uid, entry.pod
		eligibility := remotePodEligibility(pod, snapshot.Nodes, localNode)
		switch eligibility.status {
		case reconcile.RemotePodReady:
			report.Ready++
			if onReady != nil {
				if err := onReady(pod.PodIPv4, eligibility.nodeIP); err != nil {
					return reconcile.RemotePodReport{}, err
				}
			}
		case reconcile.RemotePodSkipped, reconcile.RemotePodPending:
			if eligibility.status == reconcile.RemotePodSkipped {
				report.Skipped++
			} else {
				report.Pending++
			}
			report.Reasons[eligibility.reason]++
			if len(report.Summary) < maxRemotePodSummary {
				report.Summary = append(report.Summary, reconcile.RemotePodSummary{UID: uid, Status: eligibility.status, Reason: eligibility.reason})
			} else {
				report.Omitted++
			}
		}
	}
	return report, nil
}
