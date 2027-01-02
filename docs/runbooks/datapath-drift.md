# Runbook: Datapath drift

Alert: `FNCacheDatapathDrift`

## PromQL

```promql
((oncache_datapath_drift == 1) or (time() - oncache_agent_failure_timestamp_seconds{reason=~"DATAPATH_DRIFT|MARKER_DRIFT|STATE_MISMATCH|OWNERSHIP_CONFLICT"} < 600)) and on(cluster, node) (oncache_agent_intentionally_disabled == 0)
```

## Relevant logs

Use the `cluster` and `node` labels in metrics. Filter Agent/reconcile logs by
`node`; inspect `reason`, `class`, `generation`, and `error`. The dashboard's
`oncache_datapath_drift_reason` and
`oncache_datapath_map_status` panels show bounded drift class and known Map
presence/schema status.

## Diagnosis

1. Read the one-hot drift reason: `STATE_MISMATCH`, `MARKER_DRIFT`, or
   `OWNERSHIP_CONFLICT`.
2. Inspect the matching node's recent logs. For `STATE_MISMATCH`, check the Map
   table and the error for the specific program, attachment, or Map.
3. For `OWNERSHIP_CONFLICT`, identify the reported foreign object and its
   owner. Do not take ownership of it.
4. Compare the observed generation and Flannel/marker configuration with the
   current desired state.

## Recovery

Correct the desired configuration or remove the source of drift only after its
ownership is established. Let FNCache rescan and reconcile. Never delete
unknown Maps, TC filters, marker rules, or pin paths. Verify drift clears,
expected Maps report `present`, and readiness is restored. An unavailable scan
is reported separately as `SCAN_UNAVAILABLE`, not asserted as drift. The drift
event alert can remain active for up to ten minutes after a recovered failure.
