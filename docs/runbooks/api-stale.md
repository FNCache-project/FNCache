# Runbook: Kubernetes API observation stale

Alert: `FNCacheAPIStale`

## PromQL

```promql
oncache_kube_api_healthy == 0 and on(cluster, node) (oncache_agent_intentionally_disabled == 0)
```

## Relevant logs

Use the `cluster` and `node` labels in metrics. Filter Agent and Kubernetes
integration logs by `node`. Inspect `component`,
`reason`, `class`, `generation`, and `error`; use `kind` and resource fields
when present.

## Diagnosis

1. Check the node Agent Pod and Kubernetes API availability from the cluster.
2. Inspect Agent logs for informer/watch errors, API timeouts, or snapshot
   freshness failures.
3. Check ServiceAccount permissions and API server/network events if other
   nodes are affected too.
4. Confirm heartbeat and datapath state. FNCache should keep acceleration
   disabled when its Kubernetes view is stale.

## Recovery

Restore API reachability, watch permissions, or informer health. Let the
existing resync process rebuild a fresh snapshot. Avoid forcing datapath enable
while the API observation is stale. Verify `oncache_kube_api_healthy` returns to
1 and Agent readiness recovers.
