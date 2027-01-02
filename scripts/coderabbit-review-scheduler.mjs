import fs from 'node:fs/promises';
import { createHash } from 'node:crypto';

export const DEFAULT_CONFIG = Object.freeze({
  maxReviews: 2,
  windowSeconds: 60 * 60,
  safetySeconds: 60,
  dispatchGraceSeconds: 2 * 60,
});

const STATE_BRANCH = 'coderabbit-review-state';
const STATE_PATH = '.github/coderabbit-review-queue.json';
const CODE_RABBIT = 'coderabbitai[bot]';
const REVIEW_COMMAND = '@coderabbitai review';
const MANUAL_COMMAND = '/coderabbit-review';
const REVIEW_LABEL = 'review-ready';

function asDate(value, fallback = Date.now()) {
  const time = typeof value === 'number' ? value : Date.parse(value ?? '');
  return Number.isFinite(time) ? time : fallback;
}

function durationSeconds(text) {
  const source = String(text ?? '').toLowerCase();
  const units = [
    [/(\d+)\s*(?:days?|d)\b/g, 86400],
    [/(\d+)\s*(?:hours?|hrs?|h)\b/g, 3600],
    [/(\d+)\s*(?:minutes?|mins?|m)\b/g, 60],
    [/(\d+)\s*(?:seconds?|secs?|s)\b/g, 1],
  ];
  let total = 0;
  let matches = 0;
  for (const [pattern, multiplier] of units) {
    for (const match of source.matchAll(pattern)) {
      total += Number(match[1]) * multiplier;
      matches += 1;
    }
  }
  if (matches > 0 && total > 0) return total;

  const clock = source.match(/\b(\d{1,2}):(\d{2})(?::(\d{2}))?\b/);
  if (clock) {
    return clock[3]
      ? Number(clock[1]) * 3600 + Number(clock[2]) * 60 + Number(clock[3])
      : Number(clock[1]) * 60 + Number(clock[2]);
  }
  return null;
}

export function classifyCodeRabbitComment(comment) {
  if (String(comment?.user?.login ?? '').toLowerCase() !== CODE_RABBIT) return null;
  const body = String(comment.body ?? '');
  const lower = body.toLowerCase();

  if (
    lower.includes('rate limited by coderabbit.ai') ||
    lower.includes('review limit reached') ||
    lower.includes('more reviews will be available in')
  ) {
    return { kind: 'rate_limited', body };
  }

  if (lower.includes('skip review by coderabbit.ai') || lower.includes('review skipped')) {
    return { kind: 'skipped', body };
  }

  if (
    lower.includes('<!-- coderabbit-ai-generated:v1 -->') &&
    lower.includes('auto-generated comment: summarize by coderabbit.ai')
  ) {
    if (
      lower.includes('review in progress by coderabbit.ai') ||
      !lower.includes('review_stack_entry_end')
    ) {
      return { kind: 'in_progress', body };
    }
    return { kind: 'completed', body };
  }
  return null;
}

export function parseRecoveryAt(body, referenceTime, safetySeconds = DEFAULT_CONFIG.safetySeconds) {
  const source = String(body ?? '');
  const absolute = source.match(/(?:available|reset|retry)(?:\s+again)?\s+(?:at|on)\s+([^\n.]+)/i);
  if (absolute) {
    const parsed = Date.parse(absolute[1].trim());
    if (Number.isFinite(parsed) && parsed > referenceTime) return parsed + safetySeconds * 1000;
  }

  const seconds = durationSeconds(source);
  if (seconds !== null) return referenceTime + (seconds + safetySeconds) * 1000;
  return null;
}

export function fallbackRetryAt(now, failureCount, config = DEFAULT_CONFIG) {
  const base = Math.max(config.windowSeconds + config.safetySeconds, 15 * 60);
  const multiplier = 2 ** Math.min(Math.max(failureCount - 1, 0), 4);
  return now + Math.min(base * multiplier, 12 * 60 * 60) * 1000;
}

export function createEmptyState(now = Date.now()) {
  return {
    version: 1,
    initializedAt: new Date(now).toISOString(),
    updatedAt: new Date(now).toISOString(),
    next_retry_at: null,
    queue: [],
    completed: {},
    attempts: [],
    rateLimits: [],
    observedActivityVersions: {},
    requestCommentCursors: {},
    lastError: null,
  };
}

export function normalizeState(raw, now = Date.now()) {
  const state = raw && typeof raw === 'object' ? raw : createEmptyState(now);
  if (state.version !== 1) throw new Error('Unsupported CodeRabbit queue state version.');
  state.queue = Array.isArray(state.queue) ? state.queue : [];
  state.completed = state.completed && typeof state.completed === 'object' ? state.completed : {};
  state.attempts = Array.isArray(state.attempts) ? state.attempts : [];
  state.rateLimits = Array.isArray(state.rateLimits) ? state.rateLimits : [];
  state.rateLimits.sort((a, b) => asDate(a.at, 0) - asDate(b.at, 0));
  if (!state.observedActivityVersions || typeof state.observedActivityVersions !== 'object') {
    state.observedActivityVersions = {};
  }
  if (Array.isArray(state.observedActivityIds)) {
    for (const id of state.observedActivityIds) {
      state.observedActivityVersions[String(id)] ??= 'legacy';
    }
    delete state.observedActivityIds;
  }
  state.requestCommentCursors = state.requestCommentCursors && typeof state.requestCommentCursors === 'object'
    ? state.requestCommentCursors
    : {};
  state.next_retry_at = state.next_retry_at ?? null;
  state.lastError = state.lastError ?? null;
  return state;
}

export function reconcileQueue(state, pullRequests, defaultBranch, now = Date.now()) {
  const open = new Map(
    pullRequests
      .filter((pull) => pull.state === 'open' && pull.base?.ref === defaultBranch)
      .map((pull) => [pull.number, pull]),
  );
  state.queue = state.queue.filter((item) =>
    open.has(item.number) && (!state.completed[String(item.number)] || item.manualRequestedAt),
  );
  const queued = new Map(state.queue.map((item) => [item.number, item]));

  for (const pull of open.values()) {
    const number = String(pull.number);
    let existing = queued.get(pull.number);
    const hasReviewLabel = Array.isArray(pull.labels) && pull.labels.some((label) => String(label.name ?? label).toLowerCase() === REVIEW_LABEL);
    if (!existing && state.completed[number] && hasReviewLabel) {
      const completedAt = asDate(state.completed[number].completedAt, now);
      existing = enqueueManualReview(state, pull.number, pull.head?.sha ?? '', completedAt + 1, 'review-ready label reconciliation');
      queued.set(pull.number, existing);
    }
    if (existing) {
      existing.headSha = pull.head?.sha ?? existing.headSha;
      existing.draft = Boolean(pull.draft);
      existing.baseBranch = pull.base.ref;
      continue;
    }
    if (state.completed[number]) continue;
    state.queue.push({
      number: pull.number,
      headSha: pull.head?.sha ?? '',
      baseBranch: pull.base.ref,
      draft: Boolean(pull.draft),
      enqueuedAt: pull.created_at ?? new Date(now).toISOString(),
      requestedBy: 'reconciliation',
      status: 'queued',
      next_retry_at: null,
      lastError: null,
    });
  }

  state.queue.sort((a, b) => asDate(a.enqueuedAt) - asDate(b.enqueuedAt) || a.number - b.number);
  return state.queue;
}

export function enqueueManualReview(state, number, headSha, requestedAt, requestedBy) {
  let item = state.queue.find((entry) => entry.number === number);
  if (!item) {
    item = {
      number,
      headSha,
      baseBranch: null,
      draft: false,
      enqueuedAt: new Date(requestedAt).toISOString(),
      requestedBy,
      manualRequestedAt: new Date(requestedAt).toISOString(),
      status: 'queued',
      next_retry_at: null,
      lastError: null,
    };
    state.queue.push(item);
  } else {
    item.headSha = headSha || item.headSha;
    item.manualRequestedAt = new Date(requestedAt).toISOString();
    item.requestedBy = requestedBy;
    item.next_retry_at = null;
  }
  state.queue.sort((a, b) => asDate(a.enqueuedAt) - asDate(b.enqueuedAt) || a.number - b.number);
  return item;
}

export function nextAvailableAt(attempts, now, config = DEFAULT_CONFIG) {
  const protectedWindow = (config.windowSeconds + config.safetySeconds) * 1000;
  const cutoff = now - protectedWindow;
  const times = attempts
    .filter((attempt) => ['reserved', 'submitted', 'confirmed', 'unknown'].includes(attempt.status))
    .map((attempt) => asDate(attempt.submittedAt ?? attempt.reservedAt, now))
    .filter((time) => time > cutoff)
    .sort((a, b) => a - b);
  if (times.length < config.maxReviews) return now;
  const releasing = times[times.length - config.maxReviews];
  return releasing + protectedWindow;
}

function isQuotaReservation(attempt) {
  return ['reserved', 'submitted', 'confirmed', 'unknown'].includes(attempt.status);
}

export function hasActiveAttempt(state, number) {
  return state.attempts.some(
    (attempt) => attempt.number === number && ['reserved', 'submitted', 'unknown'].includes(attempt.status),
  );
}

function pushAttempt(state, attempt) {
  state.attempts.push(attempt);
  if (state.attempts.length > 500) state.attempts.splice(0, state.attempts.length - 500);
  return attempt;
}

function rememberActivity(state, id, version) {
  if (!id) return false;
  const key = String(id);
  if (state.observedActivityVersions[key] === version) return false;
  state.observedActivityVersions[key] = version;
  const keys = Object.keys(state.observedActivityVersions);
  if (keys.length > 5000) {
    keys
      .sort((a, b) =>
        asDate(String(state.observedActivityVersions[a]).split('|', 1)[0], 0) -
        asDate(String(state.observedActivityVersions[b]).split('|', 1)[0], 0),
      )
      .slice(0, keys.length - 5000)
      .forEach((oldKey) => delete state.observedActivityVersions[oldKey]);
  }
  return true;
}

export function commentVersion(comment) {
  const bodyHash = createHash('sha256').update(String(comment?.body ?? '')).digest('hex');
  return String(comment?.updated_at ?? comment?.created_at ?? '') + '|' + bodyHash;
}

export function unseenIssueComments(state, number, comments) {
  const key = String(number);
  const cursor = Number(state.requestCommentCursors[key] ?? 0);
  const sorted = [...comments].sort((a, b) => Number(a.id) - Number(b.id));
  const newest = sorted.reduce((max, comment) => Math.max(max, Number(comment.id) || 0), cursor);
  if (newest > cursor) state.requestCommentCursors[key] = newest;
  return sorted.filter((comment) => Number(comment.id) > cursor);
}

export function associationCanRequest(association) {
  return ['OWNER', 'MEMBER', 'COLLABORATOR'].includes(String(association ?? '').toUpperCase());
}

export function canQueueManualReview(association, pull, defaultBranch) {
  return associationCanRequest(association) && pull?.state === 'open' && pull.base?.ref === defaultBranch;
}

function taskRequestedAt(item) {
  return Math.max(asDate(item.enqueuedAt, 0), asDate(item.manualRequestedAt, 0));
}

function matchingAttempt(state, number, eventTime, commentId) {
  return state.attempts
    .filter((attempt) => attempt.number === number && asDate(attempt.submittedAt ?? attempt.reservedAt, 0) <= eventTime)
    .sort((a, b) => asDate(b.submittedAt ?? b.reservedAt, 0) - asDate(a.submittedAt ?? a.reservedAt, 0))[0]
    ?? state.attempts.find((attempt) => attempt.number === number && String(attempt.resultCommentId) === String(commentId));
}

export function applyCodeRabbitActivity(state, number, comment, now, config = DEFAULT_CONFIG) {
  const outcome = classifyCodeRabbitComment(comment);
  if (!outcome || !rememberActivity(state, comment.id, commentVersion(comment))) {
    return { changed: false, kind: null };
  }
  const occurredAt = asDate(comment.updated_at ?? comment.created_at, now);
  const attempt = matchingAttempt(state, number, occurredAt, comment.id);
  const queued = state.queue.find((item) => item.number === number);
  const taskRelevant = !queued || (
    occurredAt >= taskRequestedAt(queued) &&
    (!attempt || asDate(attempt.submittedAt ?? attempt.reservedAt, 0) >= taskRequestedAt(queued))
  );

  if (outcome.kind === 'in_progress') {
    return { changed: true, kind: outcome.kind, taskRelevant };
  }

  if (outcome.kind === 'rate_limited') {
    const previousLimit = state.rateLimits.find((entry) => String(entry.commentId) === String(comment.id));
    const failures = previousLimit?.failureCount ?? ((state.rateLimitFailures ?? 0) + 1);
    if (!previousLimit) state.rateLimitFailures = failures;
    const retryAt = parseRecoveryAt(outcome.body, occurredAt, config.safetySeconds)
      ?? fallbackRetryAt(now, failures, config);
    const rateLimit = {
      number,
      commentId: comment.id,
      at: new Date(occurredAt).toISOString(),
      retryAt: new Date(retryAt).toISOString(),
      parsed: parseRecoveryAt(outcome.body, occurredAt, config.safetySeconds) !== null,
      failureCount: failures,
    };
    const existingIndex = state.rateLimits.findIndex((entry) => String(entry.commentId) === String(comment.id));
    if (existingIndex >= 0) state.rateLimits[existingIndex] = rateLimit;
    else state.rateLimits.push(rateLimit);
    state.rateLimits.sort((a, b) => asDate(a.at, 0) - asDate(b.at, 0));
    if (state.rateLimits.length > 100) state.rateLimits.splice(0, state.rateLimits.length - 100);
    if (attempt && ['reserved', 'submitted', 'unknown'].includes(attempt.status)) {
      attempt.status = 'rate_limited';
      attempt.finishedAt = new Date(now).toISOString();
      attempt.lastError = 'CodeRabbit reported its official rate limit.';
    }
    if (queued) {
      queued.status = 'queued';
      queued.next_retry_at = new Date(retryAt).toISOString();
      queued.lastError = 'CodeRabbit reported its official rate limit.';
    }
    return { changed: true, kind: outcome.kind, retryAt, taskRelevant };
  }

  if (outcome.kind === 'skipped') {
    if (attempt && ['reserved', 'submitted', 'unknown'].includes(attempt.status)) {
      attempt.status = 'skipped';
      attempt.finishedAt = new Date(now).toISOString();
      attempt.lastError = 'CodeRabbit skipped this request; it was not counted as a review.';
    }
    if (queued) {
      const retryAt = now + (config.windowSeconds + config.safetySeconds) * 1000;
      queued.status = 'queued';
      queued.next_retry_at = new Date(retryAt).toISOString();
      queued.lastError = 'CodeRabbit skipped this request; it was not counted as a review.';
      state.next_retry_at = new Date(Math.max(asDate(state.next_retry_at, 0), retryAt)).toISOString();
    }
    return { changed: true, kind: outcome.kind, taskRelevant };
  }

  let reviewedSha = attempt?.headSha ?? null;
  const commitRange = outcome.body.match(/\bbetween\s+([a-f0-9]{7,40})\s+and\s+([a-f0-9]{7,40})/i);
  if (commitRange) reviewedSha = commitRange[2];
  if (!attempt) {
    pushAttempt(state, {
      id: 'external-' + String(comment.id),
      number,
      headSha: reviewedSha ?? '',
      reservedAt: new Date(occurredAt).toISOString(),
      submittedAt: new Date(occurredAt).toISOString(),
      requestCommentId: null,
      resultCommentId: comment.id,
      source: 'observed CodeRabbit review',
      status: 'confirmed',
      finishedAt: new Date(occurredAt).toISOString(),
    });
  } else {
    attempt.status = 'confirmed';
    attempt.resultCommentId = comment.id;
    attempt.finishedAt = new Date(occurredAt).toISOString();
    if (reviewedSha) attempt.reviewedSha = reviewedSha;
  }

  const targetSha = queued?.headSha ?? reviewedSha ?? '';
  if (taskRelevant) {
    const completedSha = reviewedSha || targetSha;
    if (!queued || !queued.headSha || !completedSha || queued.headSha === completedSha) {
      state.completed[String(number)] = {
        sha: completedSha,
        completedAt: new Date(occurredAt).toISOString(),
        commentId: comment.id,
        commentVersion: commentVersion(comment),
      };
      state.queue = state.queue.filter((item) => item.number !== number);
    } else {
      queued.status = 'queued';
      queued.next_retry_at = null;
      queued.lastError = 'CodeRabbit reviewed an older commit; the latest commit remains queued.';
    }
  }
  state.rateLimitFailures = 0;
  return { changed: true, kind: outcome.kind, taskRelevant };
}

export function computeNextRetryAt(state, now, config = DEFAULT_CONFIG) {
  const ready = state.queue.filter((item) => !item.draft);
  if (ready.length === 0) return null;
  const activeNumbers = new Set(
    state.attempts
      .filter((attempt) => ['reserved', 'submitted', 'unknown'].includes(attempt.status))
      .map((attempt) => attempt.number),
  );
  const dispatchable = ready.filter((item) => !activeNumbers.has(item.number));
  if (dispatchable.length === 0) {
    const timeouts = state.attempts
      .filter((attempt) =>
        activeNumbers.has(attempt.number) && ['reserved', 'submitted', 'unknown'].includes(attempt.status),
      )
      .map((attempt) => {
        const startedAt = asDate(attempt.submittedAt ?? attempt.reservedAt, now);
        const timeout = attempt.status === 'reserved'
          ? config.dispatchGraceSeconds
          : config.windowSeconds + config.safetySeconds;
        return startedAt + timeout * 1000;
      });
    return timeouts.length ? new Date(Math.min(...timeouts)).toISOString() : null;
  }
  const quotaAt = nextAvailableAt(state.attempts, now, config);
  const officialRetryAt = Math.max(
    now,
    ...state.rateLimits
      .map((entry) => asDate(entry.retryAt, 0))
      .filter((retryAt) => retryAt > now),
  );
  const taskAt = asDate(dispatchable[0].next_retry_at, now);
  return new Date(Math.max(now, quotaAt, officialRetryAt, taskAt)).toISOString();
}

export function shouldPersistState(state, previousSnapshot, hasStateFile) {
  return !hasStateFile || JSON.stringify(state) !== previousSnapshot;
}

export function expireUnresolvedAttempts(state, now, config = DEFAULT_CONFIG) {
  const timeoutMs = (config.windowSeconds + config.safetySeconds) * 1000;
  for (const attempt of state.attempts) {
    if (!['submitted', 'unknown'].includes(attempt.status)) continue;
    if (now - asDate(attempt.submittedAt ?? attempt.reservedAt, now) < timeoutMs) continue;
    attempt.status = 'timed_out';
    attempt.finishedAt = new Date(now).toISOString();
    attempt.lastError = 'No CodeRabbit completion or rate-limit response was observed before the review timeout.';
    const item = state.queue.find((queued) => queued.number === attempt.number);
    if (item) {
      item.status = 'queued';
      item.next_retry_at = new Date(now + config.dispatchGraceSeconds * 1000).toISOString();
      item.lastError = attempt.lastError;
    }
  }
}

function base64Encode(value) {
  return Buffer.from(value, 'utf8').toString('base64');
}

function base64Decode(value) {
  return Buffer.from(String(value ?? '').replace(/\s/g, ''), 'base64').toString('utf8');
}

class GitHubAPI {
  constructor(token, repository) {
    this.token = token;
    this.repository = repository;
    this.base = 'https://api.github.com/repos/' + repository;
  }

  async request(path, options = {}, allowNotFound = false) {
    const response = await fetch(this.base + path, {
      ...options,
      signal: AbortSignal.timeout(20_000),
      headers: {
        Accept: 'application/vnd.github+json',
        Authorization: 'Bearer ' + this.token,
        'X-GitHub-Api-Version': '2022-11-28',
        ...(options.body ? { 'Content-Type': 'application/json' } : {}),
        ...(options.headers ?? {}),
      },
    });
    if (allowNotFound && response.status === 404) return null;
    const text = await response.text();
    let data = null;
    try {
      data = text ? JSON.parse(text) : null;
    } catch {
      data = { message: text.slice(0, 1000) };
    }
    if (!response.ok) {
      const error = new Error('GitHub API ' + response.status + ': ' + (data?.message ?? response.statusText));
      error.status = response.status;
      error.retryAfter = Number(response.headers.get('retry-after')) || null;
      throw error;
    }
    return data;
  }

  async pages(path) {
    const all = [];
    for (let page = 1; page <= 100; page += 1) {
      const separator = path.includes('?') ? '&' : '?';
      const items = await this.request(path + separator + 'per_page=100&page=' + page);
      if (!Array.isArray(items)) throw new Error('GitHub API returned a non-list collection.');
      all.push(...items);
      if (items.length < 100) return all;
    }
    throw new Error('GitHub collection exceeded the 10,000 item safety limit.');
  }

  async openPullRequests() {
    const pulls = await this.pages('/pulls?state=open&sort=created&direction=asc');
    return pulls.sort((a, b) => asDate(a.created_at) - asDate(b.created_at));
  }

  async recentClosedPullRequests(since) {
    const recent = [];
    for (let page = 1; page <= 100; page += 1) {
      const items = await this.request('/pulls?state=closed&sort=updated&direction=desc&per_page=100&page=' + page);
      if (!Array.isArray(items)) throw new Error('GitHub API returned a non-list pull request collection.');
      for (const pull of items) {
        if (asDate(pull.updated_at, 0) >= since) recent.push(pull);
      }
      if (items.length < 100 || asDate(items.at(-1)?.updated_at, 0) < since) return recent;
    }
    throw new Error('Recent closed pull request scan exceeded the 10,000 item safety limit.');
  }

  async issueComments(number) {
    return this.pages('/issues/' + number + '/comments');
  }

  async issueLabels(number) {
    return this.pages('/issues/' + number + '/labels');
  }

  async ensureReviewLabel() {
    const path = '/labels/' + encodeURIComponent(REVIEW_LABEL);
    if (await this.request(path, {}, true)) return;
    try {
      await this.request('/labels', {
        method: 'POST',
        body: JSON.stringify({
          name: REVIEW_LABEL,
          color: '1d76db',
          description: 'Queue this pull request for one CodeRabbit review.',
        }),
      });
    } catch (error) {
      if (error.status !== 422) throw error;
      if (!(await this.request(path, {}, true))) throw error;
    }
  }

  async addReviewLabel(number) {
    return this.request('/issues/' + number + '/labels', {
      method: 'POST',
      body: JSON.stringify({ labels: [REVIEW_LABEL] }),
    });
  }

  async removeReviewLabel(number) {
    return this.request('/issues/' + number + '/labels/' + encodeURIComponent(REVIEW_LABEL), { method: 'DELETE' }, true);
  }

  async loadState(now) {
    let file = await this.request('/contents/' + STATE_PATH + '?ref=' + STATE_BRANCH, {}, true);
    if (!file) {
      const repository = await this.request('');
      const ref = await this.request('/git/ref/heads/' + encodeURIComponent(repository.default_branch), {}, true);
      if (!ref) throw new Error('Could not find the default branch ref for scheduler state initialization.');
      try {
        await this.request('/git/refs', {
          method: 'POST',
          body: JSON.stringify({ ref: 'refs/heads/' + STATE_BRANCH, sha: ref.object.sha }),
        });
      } catch (error) {
        if (error.status !== 422) throw error;
      }
      file = await this.request('/contents/' + STATE_PATH + '?ref=' + STATE_BRANCH, {}, true);
    }
    if (!file) return { state: createEmptyState(now), fileSha: null, persistedSnapshot: null };
    const parsed = JSON.parse(base64Decode(file.content));
    return {
      state: normalizeState(parsed, now),
      fileSha: file.sha,
      persistedSnapshot: JSON.stringify(parsed),
    };
  }

  async saveState(state, fileSha) {
    state.updatedAt = new Date().toISOString();
    const body = {
      message: 'ci: update CodeRabbit review queue',
      content: base64Encode(JSON.stringify(state, null, 2) + '\n'),
      branch: STATE_BRANCH,
      ...(fileSha ? { sha: fileSha } : {}),
    };
    const result = await this.request('/contents/' + STATE_PATH, {
      method: 'PUT',
      body: JSON.stringify(body),
    });
    return result.content.sha;
  }
}

function configFromEnv(env) {
  const config = {
    maxReviews: Number(env.CODERABBIT_MAX_REVIEWS || DEFAULT_CONFIG.maxReviews),
    windowSeconds: Number(env.CODERABBIT_WINDOW_SECONDS || DEFAULT_CONFIG.windowSeconds),
    safetySeconds: Number(env.CODERABBIT_SAFETY_SECONDS || DEFAULT_CONFIG.safetySeconds),
    dispatchGraceSeconds: Number(env.CODERABBIT_DISPATCH_GRACE_SECONDS || DEFAULT_CONFIG.dispatchGraceSeconds),
  };
  for (const [key, value] of Object.entries(config)) {
    if (!Number.isInteger(value) || value < 0 || (key === 'maxReviews' && value < 1)) {
      throw new Error('Invalid scheduler configuration for ' + key + '.');
    }
  }
  return config;
}

function appendSummary(state, dispatched, now, config) {
  const file = process.env.GITHUB_STEP_SUMMARY;
  if (!file) return Promise.resolve();
  const queue = [...state.queue].sort((a, b) => asDate(a.enqueuedAt) - asDate(b.enqueuedAt));
  const upcoming = computeNextRetryAt(state, now, config);
  const lines = [
    '## CodeRabbit review scheduler',
    '',
    '- Open queue: ' + queue.length,
    '- Requests submitted this run: ' + dispatched,
    '- Confirmed reviews recorded: ' + Object.keys(state.completed).length,
    '- Next dispatch window: ' + (upcoming ? new Date(upcoming).toISOString() : 'no ready task'),
    '- Latest official rate limit: ' + (state.rateLimits.at(-1)?.at ?? 'none recorded'),
    '',
    '| PR | State | Latest commit | Enqueued | Retry after |',
    '| --- | --- | --- | --- | --- |',
  ];
  for (const item of queue) {
    lines.push(
      '| [#' + item.number + '](' + process.env.GITHUB_SERVER_URL + '/' + process.env.GITHUB_REPOSITORY + '/pull/' + item.number + ')' +
      ' | ' + (item.draft ? 'draft' : item.status ?? 'queued') +
      ' | ' + String(item.headSha ?? '').slice(0, 12) +
      ' | ' + item.enqueuedAt +
      ' | ' + (item.next_retry_at ?? '—') + ' |',
    );
  }
  const completed = Object.entries(state.completed)
    .sort((a, b) => asDate(b[1]?.completedAt, 0) - asDate(a[1]?.completedAt, 0))
    .slice(0, 10);
  lines.push('', 'Recent confirmed reviews: ' + (completed.length ? '' : 'none'));
  for (const [number, entry] of completed) {
    lines.push(
      '- [#' + number + '](' + process.env.GITHUB_SERVER_URL + '/' + process.env.GITHUB_REPOSITORY + '/pull/' + number + ')' +
      ' at ' + entry.completedAt + ' on ' + String(entry.sha ?? '').slice(0, 12),
    );
  }
  if (state.lastError) lines.push('', 'Last error: ' + String(state.lastError).replace(/[\r\n|]/g, ' ').slice(0, 500));
  return fs.appendFile(file, lines.join('\n') + '\n\n', 'utf8');
}

function exactReviewCommand(body) {
  return String(body ?? '').trim().toLowerCase() === REVIEW_COMMAND;
}

export async function runScheduler({ env = process.env, now = Date.now() } = {}) {
  const config = configFromEnv(env);
  const api = new GitHubAPI(env.GITHUB_TOKEN, env.GITHUB_REPOSITORY);
  if (!env.GITHUB_TOKEN || !env.GITHUB_REPOSITORY) throw new Error('GITHUB_TOKEN and GITHUB_REPOSITORY are required.');

  const eventName = env.GITHUB_EVENT_NAME;
  const event = env.GITHUB_EVENT_PATH ? JSON.parse(await fs.readFile(env.GITHUB_EVENT_PATH, 'utf8')) : {};
  const { state, fileSha: initialFileSha, persistedSnapshot } = await api.loadState(now);
  let fileSha = initialFileSha;
  let lastPersistedSnapshot = persistedSnapshot;
  const persistState = async () => {
    if (!shouldPersistState(state, lastPersistedSnapshot, fileSha !== null)) return false;
    fileSha = await api.saveState(state, fileSha);
    lastPersistedSnapshot = JSON.stringify(state);
    return true;
  };
  const repository = await api.request('');
  const openPulls = await api.openPullRequests();
  const closedLookback = now - (config.windowSeconds + config.safetySeconds) * 1000;
  const recentClosed = await api.recentClosedPullRequests(closedLookback);
  const pulls = [...openPulls, ...recentClosed];
  reconcileQueue(state, openPulls, repository.default_branch, now);

  const labelsToRemove = new Set();
  const eligibleNumbers = new Set(
    pulls
      .filter((pull) =>
        (pull.state === 'open' && pull.base?.ref === repository.default_branch) ||
        asDate(pull.updated_at, 0) >= closedLookback,
      )
      .map((pull) => pull.number),
  );
  for (const item of state.queue) eligibleNumbers.add(item.number);
  if (eventName === 'issue_comment' && event.issue?.pull_request) eligibleNumbers.add(event.issue.number);

  for (const number of eligibleNumbers) {
    const comments = await api.issueComments(number);
    comments.sort((a, b) => Number(a.id) - Number(b.id));
    const pull = pulls.find((candidate) => candidate.number === number);
    const unseenIds = new Set(unseenIssueComments(state, number, comments).map((comment) => String(comment.id)));
    for (const comment of comments) {
      const isNewRequestComment = unseenIds.has(String(comment.id));
      if (isNewRequestComment && exactReviewCommand(comment.body) && comment.user?.login !== 'github-actions[bot]') {
        const authorized = canQueueManualReview(comment.author_association, pull, repository.default_branch);
        if (authorized) {
          enqueueManualReview(state, number, pull.head?.sha ?? '', asDate(comment.created_at, now), comment.user?.login ?? 'maintainer');
        }
        const withinQuotaWindow = now - asDate(comment.created_at, now) <= (config.windowSeconds + config.safetySeconds) * 1000;
        if (!state.attempts.some((attempt) => String(attempt.requestCommentId) === String(comment.id))) {
          if (withinQuotaWindow) {
            pushAttempt(state, {
              id: 'comment-' + comment.id,
              number,
              headSha: pull?.head?.sha ?? '',
              reservedAt: comment.created_at,
              submittedAt: comment.created_at,
              requestCommentId: comment.id,
              source: authorized ? 'maintainer CodeRabbit command' : 'external CodeRabbit command',
              status: 'submitted',
            });
          }
        }
      }
      if (
        isNewRequestComment &&
        String(comment.body ?? '').trim().toLowerCase() === MANUAL_COMMAND &&
        canQueueManualReview(comment.author_association, pull, repository.default_branch)
      ) {
        enqueueManualReview(state, number, pull.head?.sha ?? '', asDate(comment.created_at, now), comment.user?.login ?? 'maintainer');
      } else if (
        isNewRequestComment &&
        String(comment.body ?? '').trim().toLowerCase() === MANUAL_COMMAND &&
        !associationCanRequest(comment.author_association)
      ) {
        state.lastError = 'Ignored an unauthorized /coderabbit-review request on PR #' + number + '.';
      }
      const outcome = classifyCodeRabbitComment(comment);
      if (!outcome) continue;
      const result = applyCodeRabbitActivity(state, number, comment, now, config);
      if (result.changed && result.taskRelevant && ['completed', 'skipped', 'rate_limited'].includes(result.kind)) labelsToRemove.add(number);
      if (result.changed && result.kind === 'completed' && pull?.head?.sha) {
        const item = state.queue.find((queued) => queued.number === number);
        if (item && item.headSha !== pull.head.sha && item.status !== 'submitted') item.headSha = pull.head.sha;
      }
    }
  }

  for (const attempt of state.attempts) {
    if (!['reserved', 'unknown'].includes(attempt.status) || attempt.requestCommentId) continue;
    const labels = await api.issueLabels(attempt.number);
    if (labels.some((label) => String(label.name).toLowerCase() === REVIEW_LABEL)) {
      attempt.labelAddedAt = attempt.labelAddedAt ?? new Date(now).toISOString();
      attempt.submittedAt = attempt.submittedAt ?? new Date(now).toISOString();
      attempt.status = 'submitted';
      const item = state.queue.find((queued) => queued.number === attempt.number);
      if (item) item.status = 'submitted';
    } else if (now - asDate(attempt.reservedAt, now) >= config.dispatchGraceSeconds * 1000) {
      attempt.status = 'abandoned';
      attempt.finishedAt = new Date(now).toISOString();
      attempt.lastError = 'No review-ready label was found after the persisted quota reservation.';
      const item = state.queue.find((queued) => queued.number === attempt.number);
      if (item) {
        item.status = 'queued';
        item.lastError = attempt.lastError;
      }
    }
  }

  for (const pull of openPulls) {
    if (!pull.draft) continue;
    const labels = await api.issueLabels(pull.number);
    if (labels.some((label) => String(label.name).toLowerCase() === REVIEW_LABEL)) labelsToRemove.add(pull.number);
  }
  const beforeExpiry = new Set(state.attempts.filter((attempt) => ['submitted', 'unknown'].includes(attempt.status)).map((attempt) => attempt.id));
  expireUnresolvedAttempts(state, now, config);
  for (const attempt of state.attempts) {
    if (beforeExpiry.has(attempt.id) && attempt.status === 'timed_out') labelsToRemove.add(attempt.number);
  }
  for (const number of labelsToRemove) await api.removeReviewLabel(number);
  state.attempts = state.attempts.filter((attempt) =>
    isQuotaReservation(attempt) || now - asDate(attempt.finishedAt ?? attempt.reservedAt, now) < 7 * 86400 * 1000,
  );
  state.next_retry_at = computeNextRetryAt(state, now, config);
  await persistState();

  let dispatched = 0;
  const blockedUntil = asDate(state.next_retry_at, now);
  if (now < blockedUntil) {
    await appendSummary(state, dispatched, now, config);
    return { dispatched, state };
  }

  for (;;) {
    const currentNow = Date.now();
    const currentRetry = nextAvailableAt(state.attempts, currentNow, config);
    if (currentNow < currentRetry) break;
    const item = state.queue.find((entry) =>
      !entry.draft &&
      !hasActiveAttempt(state, entry.number),
    );
    if (!item || asDate(item.next_retry_at, 0) > currentNow) break;
    const pull = openPulls.find((candidate) => candidate.number === item.number);
    if (!pull || pull.state !== 'open' || pull.base?.ref !== repository.default_branch) {
      state.queue = state.queue.filter((queued) => queued.number !== item.number);
      await persistState();
      continue;
    }
    if (pull.draft) {
      item.draft = true;
      await persistState();
      continue;
    }

    const attempt = pushAttempt(state, {
      id: 'attempt-' + item.number + '-' + currentNow,
      number: item.number,
      headSha: pull.head?.sha ?? item.headSha,
      reservedAt: new Date(currentNow).toISOString(),
      requestCommentId: null,
      source: item.requestedBy ?? 'queue',
      status: 'reserved',
    });
    item.headSha = attempt.headSha;
    item.status = 'reserved';
    item.next_retry_at = null;
    await persistState();

    try {
      const labels = await api.issueLabels(item.number);
      if (labels.some((label) => String(label.name).toLowerCase() === REVIEW_LABEL)) {
        attempt.labelAddedAt = new Date().toISOString();
        attempt.submittedAt = attempt.labelAddedAt;
        attempt.status = 'submitted';
        item.status = 'submitted';
        await persistState();
        continue;
      }
      await api.ensureReviewLabel();
      await api.addReviewLabel(item.number);
      attempt.labelAddedAt = new Date().toISOString();
      attempt.submittedAt = attempt.labelAddedAt;
      attempt.status = 'submitted';
      item.status = 'submitted';
      dispatched += 1;
      state.lastError = null;
      await persistState();
    } catch (error) {
      let labelApplied = false;
      try {
        const currentLabels = await api.issueLabels(item.number);
        labelApplied = currentLabels.some((label) => String(label.name).toLowerCase() === REVIEW_LABEL);
      } catch {
        // Preserve the reservation when GitHub cannot confirm the label state.
      }
      if (labelApplied) {
        attempt.labelAddedAt = new Date().toISOString();
        attempt.submittedAt = attempt.labelAddedAt;
        attempt.status = 'submitted';
        item.status = 'submitted';
        dispatched += 1;
        await persistState();
        continue;
      }
      if (error.status && error.status < 500) {
        attempt.status = 'failed';
        attempt.finishedAt = new Date().toISOString();
        attempt.lastError = error.message;
        item.status = 'queued';
        item.lastError = error.message;
        item.next_retry_at = new Date(Date.now() + Math.max(15 * 60, error.retryAfter ?? 0) * 1000).toISOString();
        state.lastError = 'Could not apply the review-ready label for PR #' + item.number + ': ' + error.message;
        await persistState();
        break;
      }

      // The label may have reached GitHub. Reconcile its state before any retry.
      attempt.status = 'unknown';
      attempt.lastError = error.message;
      item.status = 'submitted';
      state.lastError = 'Review-label outcome is uncertain for PR #' + item.number + '; checking GitHub state before retrying.';
      await persistState();
      break;
    }
  }

  state.next_retry_at = computeNextRetryAt(state, Date.now(), config);
  await persistState();
  await appendSummary(state, dispatched, Date.now(), config);
  return { dispatched, state };
}

if (process.argv[1] && new URL(import.meta.url).pathname === process.argv[1]) {
  runScheduler().catch((error) => {
    console.error(error?.stack ?? error);
    process.exitCode = 1;
  });
}
