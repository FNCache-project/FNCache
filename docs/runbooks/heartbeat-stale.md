# Runbook: Heartbeat stale

Alert: `FNCacheHeartbeatStale`

## PromQL

```promql
oncache_heartbeat_fresh == 0 and on(node) (oncache_agent_state{state=~"Ready|Degraded"} == 1)
```

## Relevant logs

Filter Agent JSON logs by `component="agent"` and `node`. Inspect `reason`,
`class`, `generation`, and `error`, especially health failure/recovery and
runtime failure events.

## Diagnosis

1. Check Pod restarts and recent events with:

   ```sh
   kubectl -n <namespace> describe pod <agent-pod>
   ```
2. Inspect Agent logs around the first stale sample and look for heartbeat,
   control Map, scan, or runtime errors.
3. Check `oncache_datapath_enabled`, `oncache_datapath_state_available`, and
   `oncache_datapath_generation` on that node.
4. Confirm the node is not under sustained CPU or kernel pressure that could
   delay the Agent health loop.

## Recovery

Correct the underlying Agent or node health failure and allow the Agent to
refresh its heartbeat. Do not manually write the control Map. If the datapath
was disabled for safety, preserve Flannel fallback until the heartbeat is fresh
and readiness returns to 1.
