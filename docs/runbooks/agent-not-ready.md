# Runbook: Agent not ready

Alert: `FNCacheAgentNotReady`

## PromQL

```promql
(oncache_agent_ready == 0 or time() - oncache_agent_failure_timestamp_seconds{reason="AGENT_FAILURE"} < 600) and on(cluster, node) (oncache_agent_intentionally_disabled == 0)
```

## Relevant logs

Use the `cluster` and `node` labels in metrics. Filter Agent JSON logs by
`component="agent"` and `node`. Read
`reason`, `class`, `generation`, and `error`; startup and reconcile records can
also include `kind`, `attempt`, and `duration`.

## Diagnosis

1. Check the Agent Pod and node together: `kubectl -n <namespace> get pods -o wide`.
2. Inspect recent logs: `kubectl -n <namespace> logs <agent-pod> --since=15m`.
3. Check `oncache_agent_ready_reason` and `oncache_agent_state` for the affected
   node. Check `oncache_agent_intentionally_disabled` before treating Disabled
   as a fault.
4. Follow the more specific API, heartbeat, datapath, or reconcile alert if it
   is active.

## Recovery

If `features.enabled` is intentionally false, confirm that setting with the
operator; no recovery is needed. Otherwise correct the failure shown by the
stable `reason`/`class` fields and logs. Keep the datapath fail-closed while
investigating. Verify ready returns to 1 and the specific alert clears before
closing the incident. A persisted failure timestamp may keep its event alert
active for up to ten minutes after the Agent recovers.
