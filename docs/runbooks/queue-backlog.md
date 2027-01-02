# Runbook: Queue backlog

Alert: `FNCacheQueueBacklog`

## PromQL

```promql
oncache_queue_depth > 100
```

## Relevant logs

Use the `cluster` and `node` labels in metrics. Filter queue JSON logs by
`component="queue"` and `node`. Inspect `kind`,
`reason`, `class`, `generation`, `attempt`, `duration`, and `error`.

## Diagnosis

1. Check whether queue depth is still increasing or is draining.
2. Group `oncache_reconcile_total` errors by `kind` and `class` for the same
   node; inspect recent `reconcile failed` and `retry scheduled` logs.
3. Check API freshness and Agent/datapath readiness. Slow API observations or
   repeated retries can hold work back.
4. Compare queue depth with workload churn and the configured threshold.

## Recovery

Resolve the failing prerequisite or downstream reconcile error. Keep queued
work intact; do not clear or forget queue entries manually. If workload volume
is sustained and reconciles are healthy, tune the warning threshold for the
cluster. Verify the queue drains and new reconcile errors stop.
