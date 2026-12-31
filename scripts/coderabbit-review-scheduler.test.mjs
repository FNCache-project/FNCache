import test from 'node:test';
import assert from 'node:assert/strict';

import {
  applyCodeRabbitActivity,
  classifyCodeRabbitComment,
  computeNextRetryAt,
  createEmptyState,
  enqueueManualReview,
  expireUnresolvedAttempts,
  hasActiveAttempt,
  nextAvailableAt,
  parseRecoveryAt,
  reconcileQueue,
} from './coderabbit-review-scheduler.mjs';

const now = Date.parse('2026-12-30T12:00:00Z');
const config = { maxReviews: 2, windowSeconds: 3600, safetySeconds: 60, dispatchGraceSeconds: 300 };

function pull(number, overrides = {}) {
  return {
    number,
    state: 'open',
    draft: false,
    created_at: new Date(now + number * 1000).toISOString(),
    base: { ref: 'master' },
    head: { sha: 'sha-' + number },
    ...overrides,
  };
}

function botComment(id, body, createdAt = now) {
  return {
    id,
    body,
    created_at: new Date(createdAt).toISOString(),
    user: { login: 'coderabbitai[bot]' },
  };
}

test('parses CodeRabbit recovery duration and adds the configured margin', () => {
  assert.equal(parseRecoveryAt('Next included review available in 54 minutes.', now, 60), now + 55 * 60 * 1000);
  assert.equal(parseRecoveryAt('More reviews will be available in 1 hour 5 minutes.', now, 30), now + (65 * 60 + 30) * 1000);
  assert.equal(parseRecoveryAt('No recovery time was supplied.', now, 60), null);
});

test('only actual CodeRabbit review output is classified as completed', () => {
  assert.equal(classifyCodeRabbitComment(botComment(1, 'Review limit reached.')).kind, 'rate_limited');
  assert.equal(classifyCodeRabbitComment(botComment(2, 'Review skipped because automatic reviews are disabled.')).kind, 'skipped');
  assert.equal(classifyCodeRabbitComment(botComment(3, '<!-- coderabbit-ai-generated:v1 -->\n<!-- This is an auto-generated comment: summarize by coderabbit.ai -->')).kind, 'completed');
  assert.equal(classifyCodeRabbitComment({ user: { login: 'github-actions[bot]' }, body: 'CI check passed' }), null);
  assert.equal(classifyCodeRabbitComment({ user: { login: 'coderabbitai[bot]' }, body: 'Hello' }), null);
});

test('sliding window releases quota from the earliest expiry and includes safety margin', () => {
  const attempts = [
    { status: 'confirmed', submittedAt: new Date(now - 50 * 60 * 1000).toISOString() },
    { status: 'submitted', submittedAt: new Date(now - 10 * 60 * 1000).toISOString() },
  ];
  assert.equal(nextAvailableAt(attempts, now, config), now + 11 * 60 * 1000);
  assert.equal(nextAvailableAt([attempts[0]], now, config), now);
});

test('reconciliation adds eligible PRs in FIFO order, holds drafts, and drops closed or merged PRs', () => {
  const state = createEmptyState(now);
  const older = pull(2, { created_at: new Date(now - 20_000).toISOString(), draft: true });
  const newer = pull(3, { created_at: new Date(now - 10_000).toISOString() });
  reconcileQueue(state, [newer, older, pull(4, { state: 'closed' }), pull(5, { base: { ref: 'release' } })], 'master', now);
  assert.deepEqual(state.queue.map((item) => item.number), [2, 3]);
  assert.equal(state.queue[0].draft, true);
  assert.equal(state.queue[0].status, 'queued');
  state.completed['3'] = { sha: 'sha-3', completedAt: new Date(now).toISOString() };
  newer.head.sha = 'new-head';
  reconcileQueue(state, [newer, older], 'master', now + 1);
  assert.deepEqual(state.queue.map((item) => item.number), [2]);
  reconcileQueue(state, [older], 'master', now + 2);
  assert.equal(state.queue.length, 1);
});

test('manual maintainer request can queue a completed PR again', () => {
  const state = createEmptyState(now);
  state.completed['9'] = { sha: 'old', completedAt: new Date(now - 1000).toISOString() };
  enqueueManualReview(state, 9, 'new', now, 'maintainer');
  assert.equal(state.queue.length, 1);
  assert.equal(state.queue[0].headSha, 'new');
  assert.equal(state.queue[0].requestedBy, 'maintainer');
});

test('an active reservation deduplicates the corresponding review-ready label event', () => {
  const state = createEmptyState(now);
  state.attempts.push({
    number: 18,
    status: 'submitted',
    labelAddedAt: new Date(now - 1000).toISOString(),
  });
  assert.equal(hasActiveAttempt(state, 18), true);
  assert.equal(hasActiveAttempt(state, 19), false);
});

test('reconciliation recovers a missed manual label event for an already completed PR', () => {
  const state = createEmptyState(now);
  state.completed['15'] = { sha: 'old', completedAt: new Date(now - 1000).toISOString() };
  const labeled = pull(15, { labels: [{ name: 'review-ready' }] });
  reconcileQueue(state, [labeled], 'master', now);
  assert.equal(state.queue.length, 1);
  assert.equal(state.queue[0].requestedBy, 'review-ready label reconciliation');
  assert.equal(state.queue[0].headSha, 'sha-15');
});

test('rate-limit and skipped responses keep a PR queued and do not complete it', () => {
  const state = createEmptyState(now);
  state.queue = [{ number: 10, headSha: 'sha-10', enqueuedAt: new Date(now - 1000).toISOString(), status: 'submitted', draft: false }];
  state.attempts.push({ number: 10, headSha: 'sha-10', status: 'submitted', submittedAt: new Date(now - 500).toISOString() });
  const result = applyCodeRabbitActivity(state, 10, botComment(100, 'Review limit reached. Next included review available in 54 minutes.', now), now, config);
  assert.equal(result.kind, 'rate_limited');
  assert.equal(state.completed['10'], undefined);
  assert.equal(state.queue.length, 1);
  assert.equal(state.attempts[0].status, 'rate_limited');
  assert.equal(Date.parse(state.next_retry_at), now + 55 * 60 * 1000);
});

test('confirmed review removes a matching task; a stale result leaves the latest commit queued', () => {
  const state = createEmptyState(now);
  state.queue = [{ number: 11, headSha: 'sha-11', enqueuedAt: new Date(now - 1000).toISOString(), status: 'submitted', draft: false }];
  state.attempts.push({ number: 11, headSha: 'sha-11', status: 'submitted', submittedAt: new Date(now - 500).toISOString() });
  applyCodeRabbitActivity(state, 11, botComment(101, '<!-- coderabbit-ai-generated:v1 -->\n<!-- This is an auto-generated comment: summarize by coderabbit.ai -->', now), now, config);
  assert.equal(state.queue.length, 0);
  assert.equal(state.completed['11'].sha, 'sha-11');

  state.queue.push({ number: 12, headSha: 'latest-sha', enqueuedAt: new Date(now - 1000).toISOString(), status: 'submitted', draft: false });
  state.attempts.push({ number: 12, headSha: 'old-sha', status: 'submitted', submittedAt: new Date(now - 400).toISOString() });
  const stale = botComment(102, '<!-- coderabbit-ai-generated:v1 -->\n<!-- This is an auto-generated comment: summarize by coderabbit.ai -->\nReviewing files changed between base123 and old-sha.', now);
  applyCodeRabbitActivity(state, 12, stale, now, config);
  assert.equal(state.queue.length, 1);
  assert.equal(state.completed['12'], undefined);
  assert.match(state.queue[0].lastError, /older commit/);
});

test('computed next retry includes quota, global limit, and per-task retry time', () => {
  const state = createEmptyState(now);
  state.queue = [{ number: 13, draft: false, next_retry_at: new Date(now + 300_000).toISOString() }];
  state.attempts = [
    { status: 'confirmed', submittedAt: new Date(now - 5 * 60 * 1000).toISOString() },
    { status: 'submitted', submittedAt: new Date(now - 4 * 60 * 1000).toISOString() },
  ];
  state.next_retry_at = new Date(now + 15 * 60 * 1000).toISOString();
  assert.equal(computeNextRetryAt(state, now, config), new Date(now + 56 * 60 * 1000).toISOString());
});

test('new queue work is not held behind a stale next_retry_at estimate', () => {
  const state = createEmptyState(now);
  state.queue = [
    { number: 16, draft: false, status: 'submitted' },
    { number: 17, draft: false, status: 'queued' },
  ];
  state.attempts = [{ number: 16, status: 'submitted', submittedAt: new Date(now - 5 * 60 * 1000).toISOString() }];
  state.next_retry_at = new Date(now + 56 * 60 * 1000).toISOString();
  assert.equal(computeNextRetryAt(state, now, config), new Date(now).toISOString());
});

test('unresolved attempts become retryable after one full protected quota window', () => {
  const state = createEmptyState(now);
  state.queue = [{ number: 14, draft: false, status: 'submitted', headSha: 'sha-14' }];
  state.attempts = [{ number: 14, status: 'submitted', submittedAt: new Date(now - 3661_000).toISOString() }];
  expireUnresolvedAttempts(state, now, config);
  assert.equal(state.attempts[0].status, 'timed_out');
  assert.equal(state.queue[0].status, 'queued');
});
