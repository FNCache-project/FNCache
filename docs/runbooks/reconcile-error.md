# Runbook: Reconcile error

Alert: `FNCacheReconcileError`

## PromQL

```promql
sum by (cluster, node, kind, class) (increase(oncache_reconcile_total{result="error"}[5m])) > 0
```

## Relevant logs

Use the `cluster` and `node` labels in metrics. Filter JSON logs by `node`,
`kind`, and `class`; read `reason`, `generation`,
`attempt`, `duration`, and the redacted `error` field. Queue failures use
`component="queue"`; global startup reconciliation uses
`component="reconcile"`.

## Diagnosis

1. Use alert labels `kind` and `class` to narrow the log query.
2. Find the first failure and compare its generation with the current
   `oncache_datapath_generation`.
3. Check related API, heartbeat, datapath drift, and queue alerts.
4. For ownership or safety classes, inspect the named conflict and establish
   ownership before any cleanup.

## Recovery

Address the failure described by `reason` and `error`. Retryable errors should
recover through the existing queue policy; do not alter retry state manually.
For unsupported or ownership conflicts, follow the specific capability or
ownership guidance and leave acceleration disabled when state is uncertain.
Verify successful reconciles resume and the error rate returns to zero.
