# CodeRabbit review scheduler

FNCache keeps CodeRabbit's native automatic reviews disabled and uses a GitHub Actions FIFO queue to request one review for each eligible pull request. An eligible PR targets the repository's default branch. Fork PRs are included. The dispatcher uses CodeRabbit's documented label opt-in (`review-ready`), so the only CodeRabbit review request is a label addition made after the scheduler reserves quota.

## Flow

1. `pull_request_target` enqueues opened and reopened PRs. Scheduled reconciliation also discovers PRs if an event or workflow run was missed.
2. Draft PRs keep their FIFO position but are held until marked ready. New commits update the queued head SHA; a waiting task is still one task.
3. The dispatcher reserves quota in persistent state, then applies the `review-ready` label. It sends as many requests as fit the local sliding window. After a completion, skip, or rate-limit response, the scheduler removes the label so a later manual request can add it again.
4. A task is complete only after a CodeRabbit bot summary comment is observed. Rate-limit and skipped-review comments leave the task queued. The scheduler does not use a green check as completion evidence.
5. Closed and merged PRs leave the queue. Ordinary pushes after a confirmed review do not add another task. If a push lands while a review is in flight, the scheduler keeps the newer SHA queued.

Maintainers can ask for a new review of an open PR by posting exactly:

```text
/coderabbit-review
```

Only comments from repository owners, members, and collaborators can use this scheduler command. Maintainers with permission to manage labels can also add `review-ready` directly; the scheduler records that request. Avoid the direct `@coderabbitai review` comment because it bypasses quota reservation. CodeRabbit accepts that official command, so direct use is still recorded after the fact when reconciliation sees it.

## Persistence and safety

The queue, completed PRs, request reservations, retry timestamps, comment cursors, and recent rate-limit records live in `.github/coderabbit-review-queue.json` on the `coderabbit-review-state` branch. The workflow uses one repository-wide concurrency group. It checks out only the default branch, reads PR metadata through the GitHub API, and never checks out or executes a PR head. The scheduler does not use a secret other than the short-lived `GITHUB_TOKEN`.

The 5-minute scheduled run is a wake-up mechanism. It never sleeps on a runner. `next_retry_at` is stored in the state file; dispatch waits for that time and for the next quota slot. GitHub may delay scheduled workflows, so actual dispatch can happen a few minutes after the recorded time.

Each request is written as a quota reservation before the label is applied. If the API outcome is unclear, later runs read the PR's labels before retrying. The global quota uses a conservative shared window because FNCache has not confirmed whether public OSS capacity is attributed per PR author. Existing CodeRabbit requests from direct comments, label additions, and observed reviews are also recorded where visible.

## Rate limits

Current defaults are 2 reviews per rolling 60 minutes with a 60-second margin. A CodeRabbit rate-limit response takes precedence: a parseable recovery duration is stored with the configured safety margin. If CodeRabbit omits a duration, the scheduler waits at least one configured window plus its margin and increases the fallback delay after repeated limit responses.

The current defaults match the observed PR #230 warning: all 2 included OSS reviews were used and the next review was available in 54 minutes. The follow-up availability query returned 55 minutes. CodeRabbit's official docs describe rolling review windows, identify per-developer rate-limit attribution, and document both the `review-ready` label opt-in and `@coderabbitai review` command. FNCache still uses one shared repository bucket because the records available here do not establish whether this OSS limit is isolated by each PR author.

The GitHub Actions repository variables below are optional. Omitted variables use the defaults shown.

| Variable | Default | Meaning |
| --- | ---: | --- |
| `CODERABBIT_MAX_REVIEWS` | `2` | Shared review reservations per window |
| `CODERABBIT_WINDOW_SECONDS` | `3600` | Rolling window length |
| `CODERABBIT_SAFETY_SECONDS` | `60` | Margin after each slot expires and after a parsed recovery time |
| `CODERABBIT_DISPATCH_GRACE_SECONDS` | `300` | How long to reconcile an uncertain comment-post result before retrying |

## Observability and troubleshooting

Every scheduler run writes a queue table to the GitHub Actions job summary. It shows queue size, next dispatch time, draft/queued/submitted state, current SHA, total and recent confirmed reviews, and the most recent official rate-limit time. The state branch contains the full JSON history (up to 500 request attempts, 100 rate-limit events, and 5,000 comment-version entries). Idle reconciliation does not create a state commit.

If no review appears, inspect the latest scheduler run summary and the state file. A `rate_limited` result means the task will wait for CodeRabbit's indicated recovery time. A `skipped` result is not completion; the task remains queued with a conservative retry. If the repository loses write access for the `GITHUB_TOKEN`, state updates and requests fail visibly in the workflow run.

## Verification sources

- [CI Roadmap #209](https://github.com/FNCache-project/FNCache/issues/209)
- [PR #230 rate-limit record](https://github.com/FNCache-project/FNCache/pull/230)
- [CodeRabbit review commands](https://docs.coderabbit.ai/guides/commands)
- [CodeRabbit review limits](https://docs.coderabbit.ai/management/rate-limits)
- [CodeRabbit budget guidance for manual and label-triggered reviews](https://docs.coderabbit.ai/management/guides/use-coderabbit-budget-efficiently)
