# Runbook: Datapath unexpectedly disabled

Alert: `FNCacheDatapathDisabled`

## PromQL

```promql
oncache_datapath_enabled == 0
and on(cluster, node) (oncache_agent_intentionally_disabled == 0)
and on(cluster, node) (oncache_agent_state{state=~"Ready|Degraded"} == 1)
```

## Relevant logs

Use the `cluster` and `node` labels in metrics. Filter Agent and reconcile JSON
logs by `node`. Inspect `reason`, `class`,
`generation`, `kind`, `attempt`, and `error`. The readiness reason metric is
`oncache_agent_ready_reason`.

## Diagnosis

1. Check `oncache_agent_intentionally_disabled`. A value of 1 means the
   configured `features.enabled` switch intentionally disables acceleration.
2. If it is 0, inspect the first `health failure`, `reconcile failed`, or
   `runtime failed` record on the node.
3. Check whether API freshness, heartbeat, datapath state availability, or a
   reconcile error is also active.
4. Confirm ordinary Flannel networking remains available before changing
   datapath configuration.

## Recovery

For intentional disablement, confirm the operator's desired configuration and
do not attempt automatic recovery. For fault disablement, fix the logged
prerequisite and let normal reconciliation verify and publish the datapath.
Do not set enabled state directly or remove BPF/TC objects manually. Verify the
generation advances and the datapath enabled metric returns to 1.
