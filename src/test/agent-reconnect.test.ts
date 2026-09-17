import assert from 'node:assert/strict';
import test from 'node:test';
import {
  MAX_BACKOFF_MS,
  MAX_REPORT_FAILURES,
  computeBackoffMs,
  shouldDemoteRegistration,
} from '../core/agent.js';

test('report backoff grows monotonically with failures (no tight reconnect loop)', () => {
  let prev = 0;
  for (let f = 1; f <= MAX_REPORT_FAILURES; f++) {
    const delay = computeBackoffMs(f, 0);
    assert.ok(delay > prev, `backoff must grow: failure ${f} (${delay}) <= previous ${prev}`);
    prev = delay;
  }
});

test('report backoff is capped at the max', () => {
  assert.equal(computeBackoffMs(MAX_REPORT_FAILURES, 0), MAX_BACKOFF_MS);
  assert.equal(computeBackoffMs(50, 0), MAX_BACKOFF_MS);
  assert.ok(computeBackoffMs(MAX_REPORT_FAILURES, 0) <= MAX_BACKOFF_MS);
});

test('report backoff with jitter stays bounded and deterministic', () => {
  const deterministic = computeBackoffMs(3, 0.5);
  const again = computeBackoffMs(3, 0.5);
  assert.equal(deterministic, again, 'same jitter must give the same delay');
  assert.ok(deterministic > 0);
  // jitter is a fraction of at most 20% of the base delay
  const baseDelay = Math.min(MAX_BACKOFF_MS, 1000 * 2 ** 2);
  assert.ok(deterministic <= baseDelay + Math.floor(0.5 * Math.max(250, baseDelay * 0.2)));
});

test('a single failure backs off (first delay ~ base)', () => {
  const delay = computeBackoffMs(1, 0);
  assert.ok(delay >= 1000 && delay < 2000, `expected ~1s first backoff, got ${delay}`);
});

test('registration demotes only after the failure threshold while registered', () => {
  assert.equal(shouldDemoteRegistration(false, MAX_REPORT_FAILURES), false, 'not registered must never demote');
  assert.equal(shouldDemoteRegistration(true, MAX_REPORT_FAILURES - 1), false, 'below threshold must not demote');
  assert.equal(shouldDemoteRegistration(true, MAX_REPORT_FAILURES), true, 'at threshold must demote');
  assert.equal(shouldDemoteRegistration(true, MAX_REPORT_FAILURES + 1), true, 'above threshold must demote');
  assert.equal(shouldDemoteRegistration(true, 0), false);
});