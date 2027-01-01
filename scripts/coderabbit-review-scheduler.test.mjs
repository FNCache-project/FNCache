import test from 'node:test';
import assert from 'node:assert/strict';

import {
  applyCodeRabbitActivity,
  canQueueManualReview,
  classifyCodeRabbitComment,
  commentVersion,
  computeNextRetryAt,
  createEmptyState,
  enqueueManualReview,
  expireUnresolvedAttempts,
  hasActiveAttempt,
  nextAvailableAt,
  parseRecoveryAt,
  reconcileQueue,
  shouldPersistState,
  unseenIssueComments,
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

function botComment(id, body, createdAt = now, updatedAt = createdAt) {
  return {
    id,
    body,
    created_at: new Date(createdAt).toISOString(),
    updated_at: new Date(updatedAt).toISOString(),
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
  const stub = '<!-- coderabbit-ai-generated:v1 -->\n<!-- This is an auto-generated comment: summarize by coderabbit.ai -->\n<!-- review_stack_entry_start -->\nReview in progress by CodeRabbit.ai';
  const complete = '<!-- coderabbit-ai-generated:v1 -->\n<!-- This is an auto-generated comment: summarize by coderabbit.ai -->\n<!-- review_stack_entry_start -->\nReview completed.\n<!-- review_stack_entry_end -->';
  assert.equal(classifyCodeRabbitComment(botComment(3, stub)).kind, 'in_progress');
  assert.equal(classifyCodeRabbitComment(botComment(4, complete)).kind, 'completed');
  assert.equal(classifyCodeRabbitComment({ user: { login: 'github-actions[bot]' }, body: 'CI check passed' }), null);
  assert.equal(classifyCodeRabbitComment({ user: { login: 'coderabbitai[bot]' }, body: 'Hello' }), null);
});

test('an edited walkthrough is reprocessed by comment version and cannot complete before its final update', () => {
  const state = createEmptyState(now);
  state.queue = [{ number: 20, headSha: 'sha-20', enqueuedAt: new Date(now - 60_000).toISOString(), status: 'submitted', draft: false }];
  state.attempts.push({ number: 20, headSha: 'sha-20', status: 'submitted', submittedAt: new Date(now - 50_000).toISOString() });
  const stubBody = '<!-- coderabbit-ai-generated:v1 -->\n<!-- This is an auto-generated comment: summarize by coderabbit.ai -->\n<!-- review_stack_entry_start -->\nReview in progress by CodeRabbit.ai';
  const finalBody = '<!-- coderabbit-ai-generated:v1 -->\n<!-- This is an auto-generated comment: summarize by coderabbit.ai -->\n<!-- review_stack_entry_start -->\nReview completed.\n<!-- review_stack_entry_end -->';
  const inProgress = botComment(200, stubBody, now - 45_000, now - 40_000);
  applyCodeRabbitActivity(state, 20, inProgress, now, config);
  assert.equal(state.completed['20'], undefined);
  assert.equal(state.queue.length, 1);
  const completed = botComment(200, finalBody, now - 45_000, now - 10_000);
  assert.notEqual(commentVersion(inProgress), commentVersion(completed));
  applyCodeRabbitActivity(state, 20, completed, now, config);
  assert.equal(state.queue.length, 0);
  assert.equal(state.completed['20'].commentId, 200);

  const revisedFinal = botComment(200, finalBody + '\nUpdated final summary.', now - 45_000, now - 5_000);
  applyCodeRabbitActivity(state, 20, revisedFinal, now, config);
  assert.equal(state.attempts.filter((attempt) => String(attempt.resultCommentId) === '200').length, 1);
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

test('old review output cannot satisfy a later manual re-review request', () => {
  const state = createEmptyState(now);
  state.queue = [{
    number: 21,
    headSha: 'sha-21',
    enqueuedAt: new Date(now - 10 * 60_000).toISOString(),
    manualRequestedAt: new Date(now - 30_000).toISOString(),
    status: 'submitted',
    draft: false,
  }];
  state.attempts.push({ number: 21, headSha: 'sha-21', status: 'submitted', submittedAt: new Date(now - 5 * 60_000).toISOString() });
  const body = '<!-- coderabbit-ai-generated:v1 -->\n<!-- This is an auto-generated comment: summarize by coderabbit.ai -->\n<!-- review_stack_entry_start -->\n<!-- review_stack_entry_end -->';
  applyCodeRabbitActivity(state, 21, botComment(210, body, now - 6 * 60_000, now - 10_000), now, config);
  assert.equal(state.queue.length, 1);
  assert.equal(state.completed['21'], undefined);
});

test('maintainer commands are gated by author association and default branch', () => {
  const target = pull(22);
  assert.equal(canQueueManualReview('MEMBER', target, 'master'), true);
  assert.equal(canQueueManualReview('NONE', target, 'master'), false);
  assert.equal(canQueueManualReview('COLLABORATOR', pull(23, { base: { ref: 'release' } }), 'master'), false);
});

test('issue comment cursors prevent old request comments from being replayed', () => {
  const state = createEmptyState(now);
  state.requestCommentCursors['24'] = 500;
  const comments = [{ id: 499 }, { id: 503 }, { id: 501 }];
  assert.deepEqual(unseenIssueComments(state, 24, comments).map((comment) => comment.id), [501, 503]);
  assert.equal(state.requestCommentCursors['24'], 503);
  assert.deepEqual(unseenIssueComments(state, 24, comments), []);
});

test('idle scheduler state is not persisted as a new branch commit', () => {
  const state = createEmptyState(now);
  const snapshot = JSON.stringify(state);
  assert.equal(shouldPersistState(state, snapshot, true), false);
  state.lastError = 'changed';
  assert.equal(shouldPersistState(state, snapshot, true), true);
  assert.equal(shouldPersistState(state, snapshot, false), true);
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
  assert.equal(Date.parse(state.queue[0].next_retry_at), now + 55 * 60 * 1000);
});

test('an updated rate-limit comment uses the updated timestamp and replaces its old recovery', () => {
  const state = createEmptyState(now);
  state.queue = [{ number: 25, headSha: 'sha-25', enqueuedAt: new Date(now - 10 * 60_000).toISOString(), status: 'submitted', draft: false }];
  state.attempts.push({ number: 25, headSha: 'sha-25', status: 'submitted', submittedAt: new Date(now - 5 * 60_000).toISOString() });
  const first = botComment(250, 'Review limit reached. Next included review available in 54 minutes.', now - 24 * 60 * 60_000, now - 60 * 60_000);
  applyCodeRabbitActivity(state, 25, first, now, config);
  const revised = botComment(250, 'Review limit reached. Next included review available in 54 minutes.', now - 24 * 60 * 60_000, now);
  applyCodeRabbitActivity(state, 25, revised, now, config);
  assert.equal(state.rateLimits.length, 1);
  assert.equal(Date.parse(state.rateLimits[0].retryAt), now + 55 * 60 * 1000);
  assert.equal(state.attempts[0].status, 'rate_limited');
});

test('confirmed review removes a matching task; a stale result leaves the latest commit queued', () => {
  const state = createEmptyState(now);
  state.queue = [{ number: 11, headSha: 'sha-11', enqueuedAt: new Date(now - 1000).toISOString(), status: 'submitted', draft: false }];
  state.attempts.push({ number: 11, headSha: 'sha-11', status: 'submitted', submittedAt: new Date(now - 500).toISOString() });
  const complete11 = '<!-- coderabbit-ai-generated:v1 -->\n<!-- This is an auto-generated comment: summarize by coderabbit.ai -->\n<!-- review_stack_entry_start -->\nReview completed.\n<!-- review_stack_entry_end -->';
  applyCodeRabbitActivity(state, 11, botComment(101, complete11, now), now, config);
  assert.equal(state.queue.length, 0);
  assert.equal(state.completed['11'].sha, 'sha-11');

  state.queue.push({ number: 12, headSha: 'latest-sha', enqueuedAt: new Date(now - 1000).toISOString(), status: 'submitted', draft: false });
  state.attempts.push({ number: 12, headSha: 'old-sha', status: 'submitted', submittedAt: new Date(now - 400).toISOString() });
  const stale = botComment(102, '<!-- coderabbit-ai-generated:v1 -->\n<!-- This is an auto-generated comment: summarize by coderabbit.ai -->\n<!-- review_stack_entry_start -->\nReviewing files changed between base123 and old-sha.\n<!-- review_stack_entry_end -->', now);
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

test('retry time honors the longest outstanding official rate-limit response', () => {
  const state = createEmptyState(now);
  state.queue = [{ number: 26, draft: false }];
  state.rateLimits = [
    { at: new Date(now - 60_000).toISOString(), retryAt: new Date(now + 54 * 60_000).toISOString() },
    { at: new Date(now).toISOString(), retryAt: new Date(now + 12 * 60_000).toISOString() },
  ];
  assert.equal(computeNextRetryAt(state, now, config), new Date(now + 54 * 60_000).toISOString());
});

test('next retry timeout ignores confirmed attempts for the same PR', () => {
  const state = createEmptyState(now);
  state.queue = [{ number: 27, draft: false }];
  state.attempts = [
    { number: 27, status: 'confirmed', submittedAt: new Date(now - 2 * 60 * 60_000).toISOString() },
    { number: 27, status: 'submitted', submittedAt: new Date(now - 60_000).toISOString() },
  ];
  assert.equal(computeNextRetryAt(state, now, config), new Date(now + 60 * 60_000).toISOString());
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
