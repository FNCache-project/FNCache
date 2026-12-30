# FNCache observability runbooks

The Helm chart can render the Overview and Datapath Grafana dashboards and a
PrometheusRule. Both are opt-in:

```yaml
monitoring:
  dashboards:
    enabled: true
  prometheusRule:
    enabled: true
    labels:
      release: prometheus
metrics:
  enabled: true
  serviceMonitor:
    enabled: true
```

The Prometheus Operator must already be installed to accept the
`monitoring.coreos.com/v1` PrometheusRule and ServiceMonitor resources. The
Grafana deployment must watch ConfigMaps labelled `grafana_dashboard: "1"` or
the dashboards can be imported from `charts/oncache/files/observability/`.

The ServiceMonitor adds the Kubernetes node name as the `node` target label. It
also sets a `cluster` label from `monitoring.clusterName`, defaulting to the
Helm release name. Set `monitoring.clusterName` to a globally unique value when
one Prometheus queries multiple clusters. External scrape configurations must
set both `cluster` and `node` labels for dashboard filters and alert matching.
Dashboard and alert rules do not install or configure Prometheus, Grafana, or
Alertmanager routing.

The rules use the following initial windows and thresholds: not-ready 5m,
heartbeat/API stale 2m, datapath disabled/drift 1m, queue depth above 100 for
10m, and any reconciliation or BPF adjustment error observed in a five-minute
window. Heartbeat, datapath drift, and Agent failure timestamps remain
available as `oncache_agent_failure_timestamp_seconds` for ten minutes across
Agent restarts. The bounded, installation-scoped marker is stored under the
Agent `stateDir`; it supports alerting after fail-closed shutdown without
delaying shutdown. Tune the queue threshold for cluster workload before paging
on it.

| Alert | Runbook |
| --- | --- |
| `FNCacheAgentNotReady` | [Agent not ready](agent-not-ready.md) |
| `FNCacheHeartbeatStale` | [Heartbeat stale](heartbeat-stale.md) |
| `FNCacheDatapathDisabled` | [Datapath disabled](datapath-disabled.md) |
| `FNCacheDatapathDrift` | [Datapath drift](datapath-drift.md) |
| `FNCacheQueueBacklog` | [Queue backlog](queue-backlog.md) |
| `FNCacheReconcileError` | [Reconcile error](reconcile-error.md) |
| `FNCacheAPIStale` | [Kubernetes API stale](api-stale.md) |
| `FNCacheBPFAdjustmentError` | [BPF adjustment error](bpf-error.md) |
