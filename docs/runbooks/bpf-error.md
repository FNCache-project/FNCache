# Runbook: BPF packet adjustment error

Alert: `FNCacheBPFAdjustmentError`

## PromQL

```promql
(sum by (cluster, node, stage, reason) (increase(oncache_datapath_counter_total{reason="adjust_room_fail"}[5m])) > 0)
and on(cluster, node) (oncache_datapath_counters_enabled == 1)
```

## Relevant logs

Use the `cluster` and `node` labels in metrics. Filter Agent and datapath logs
by `node`. Inspect `component`, `reason`,
`class`, `generation`, and `error`. Check
`oncache_datapath_counters_enabled` and the existing
`oncache_datapath_counters_available` gauge first.

## Diagnosis

1. Confirm counters are configured and currently available. Counters are
   optional and disabled by default.
2. Check whether `adjust_room_fail` is isolated or increasing and correlate it
   with traffic changes, kernel version, and datapath generation.
3. Review the related Agent logs and check datapath enabled/readiness state.
4. Do not treat policy, endpoint, or cache misses as BPF errors; those are
   separate fallback counters.

## Recovery

If the error persists, preserve Flannel fallback and collect the node's
redacted logs, kernel version, and generation for maintainers. Do not manually
change BPF Maps or TC attachments. After a supported runtime or configuration
correction, verify counters are available and the adjustment error rate stops
increasing.
