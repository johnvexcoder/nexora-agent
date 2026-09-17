import assert from 'node:assert/strict';
import test from 'node:test';
import { isSafeDevice } from '../plugins/smart/index.js';

test('smart device allowlist accepts normal single-segment block device paths', () => {
  assert.equal(isSafeDevice('/dev/sda'), true);
  assert.equal(isSafeDevice('/dev/nvme0n1'), true);
  assert.equal(isSafeDevice('/dev/sdb1'), true);
  assert.equal(isSafeDevice('/dev/vda'), true);
  assert.equal(isSafeDevice('/dev/dm-0'), true);
});

test('smart device allowlist rejects shell metacharacters and traversal (TASK-040)', () => {
  for (const evil of [
    '/dev/sda; touch /tmp/pwned',
    '/dev/sda$(id)',
    '/dev/sda`id`',
    '/dev/../etc/passwd',
    '/dev/../../bin/sh',
    '/dev/sda && rm -rf /',
    '/dev/sda | cat /etc/shadow',
    '/dev/sda\nreboot',
    '/dev/"$(id)"',
    '',
    'relative/path',
    '/dev/../../../../etc/passwd; id',
    // Multi-segment paths are never produced by lsblk -d; rejecting them is safe.
    '/dev/mapper/vol-group-lv',
    '/dev/disk/by-id/wwn-0x5000c5001234abcd',
  ]) {
    assert.equal(isSafeDevice(evil), false, `expected reject: ${evil}`);
  }
});