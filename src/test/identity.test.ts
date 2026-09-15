import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import {
  deriveHostId,
  isValidNodeId,
  resolveNodeIdentity,
  rotateNodeIdentity,
  shouldAdoptCoreIdentity,
  type NodeIdentity,
} from '../core/identity.js';

async function tempStateDir(): Promise<string> {
  return fs.mkdtemp(path.join(os.tmpdir(), 'nexora-identity-'));
}

test('deriveHostId prefixes the machine fingerprint', () => {
  assert.equal(deriveHostId('0123456789abcdef'), 'agent-0123456789ab');
  assert.equal(deriveHostId('one'), 'agent-one');
});

test('isValidNodeId accepts safe ids and rejects unsafe ones', () => {
  assert.equal(isValidNodeId('agent-abc123'), true);
  assert.equal(isValidNodeId('proxmox node 01'), true);
  assert.equal(isValidNodeId(''), false);
  assert.equal(isValidNodeId('  padded  '), false);
  assert.equal(isValidNodeId('a'.repeat(129)), false);
  assert.equal(isValidNodeId('bad"quote'), false);
  assert.equal(isValidNodeId('bad\\slash'), false);
  assert.equal(isValidNodeId('bad\nnewline'), false);
  assert.equal(isValidNodeId(42), false);
});

test('rotateNodeIdentity produces unique, valid agent- ids', () => {
  const a = rotateNodeIdentity();
  const b = rotateNodeIdentity();
  assert.match(a, /^agent-[0-9a-f-]{36}$/);
  assert.equal(isValidNodeId(a), true);
  assert.notEqual(a, b);
});

test('resolve derives and persists a stable identity on first run', async () => {
  const dir = await tempStateDir();
  try {
    const identity = await resolveNodeIdentity(dir, '', 'machine-fingerprint-1');
    assert.equal(identity.nodeId, deriveHostId('machine-fingerprint-1'));
    assert.equal(identity.source, 'derived');
    assert.equal(identity.pinned, false);

    const file = path.join(dir, 'node-id.json');
    const stored = JSON.parse(await fs.readFile(file, 'utf8')) as Record<string, unknown>;
    assert.equal(stored.nodeId, identity.nodeId);
    assert.equal(stored.source, 'derived');
    const stat = await fs.stat(file);
    assert.equal((stat.mode & 0o777).toString(8), '600');
  } finally {
    await fs.rm(dir, { recursive: true, force: true });
  }
});

test('resolve keeps the persisted identity across restarts', async () => {
  const dir = await tempStateDir();
  try {
    const first = await resolveNodeIdentity(dir, '', 'machine-fingerprint-1');
    // A changed machine fingerprint (renamed host, replaced NIC) must NOT
    // change the node identity once it has been persisted.
    const second = await resolveNodeIdentity(dir, '', 'completely-different-fingerprint');
    assert.equal(second.nodeId, first.nodeId);
    assert.equal(second.source, 'derived');
  } finally {
    await fs.rm(dir, { recursive: true, force: true });
  }
});

test('resolve prefers an explicit HOST_ID and persists it', async () => {
  const dir = await tempStateDir();
  try {
    const identity = await resolveNodeIdentity(dir, 'web-01', 'machine-fingerprint-1');
    assert.equal(identity.nodeId, 'web-01');
    assert.equal(identity.source, 'configured');
    assert.equal(identity.pinned, true);

    // The pinned identity is persisted and wins on later runs too.
    const later = await resolveNodeIdentity(dir, '', 'machine-fingerprint-1');
    assert.equal(later.nodeId, 'web-01');
    assert.equal(later.source, 'configured');
    assert.equal(later.pinned, false, 'pinned is a runtime flag, not persisted');
  } finally {
    await fs.rm(dir, { recursive: true, force: true });
  }
});

test('resolve rejects an invalid explicit HOST_ID', async () => {
  const dir = await tempStateDir();
  try {
    await assert.rejects(() => resolveNodeIdentity(dir, 'bad"identity', 'm'), /not a valid node identity/);
    await assert.rejects(() => resolveNodeIdentity(dir, 'a'.repeat(200), 'm'), /not a valid node identity/);
  } finally {
    await fs.rm(dir, { recursive: true, force: true });
  }
});

test('resolve discards a corrupted persisted identity and re-derives', async () => {
  const dir = await tempStateDir();
  try {
    await fs.mkdir(dir, { recursive: true });
    await fs.writeFile(path.join(dir, 'node-id.json'), '{not json', { mode: 0o600 });
    const identity = await resolveNodeIdentity(dir, '', 'machine-fingerprint-1');
    assert.equal(identity.nodeId, deriveHostId('machine-fingerprint-1'));
    assert.equal(identity.source, 'derived');
  } finally {
    await fs.rm(dir, { recursive: true, force: true });
  }
});

test('resolve discards a persisted identity with an invalid nodeId and re-derives', async () => {
  const dir = await tempStateDir();
  try {
    await fs.mkdir(dir, { recursive: true });
    await fs.writeFile(path.join(dir, 'node-id.json'), JSON.stringify({ nodeId: 'x'.repeat(200), source: 'derived' }), { mode: 0o600 });
    const identity = await resolveNodeIdentity(dir, '', 'machine-fingerprint-1');
    assert.equal(identity.nodeId, deriveHostId('machine-fingerprint-1'));
    assert.equal(identity.source, 'derived');
  } finally {
    await fs.rm(dir, { recursive: true, force: true });
  }
});

const baseIdentity: NodeIdentity = { nodeId: 'agent-derived', source: 'derived', pinned: false, persistedAt: 0 };

test('shouldAdoptCoreIdentity only adopts for non-pinned automatic identities', () => {
  assert.equal(shouldAdoptCoreIdentity({ ...baseIdentity }, 'agent-derived'), false, 'identical id, nothing to adopt');
  assert.equal(shouldAdoptCoreIdentity({ ...baseIdentity }, 'canonical-node'), true);
  assert.equal(shouldAdoptCoreIdentity({ ...baseIdentity, source: 'rotated' }, 'canonical-node'), true);
  assert.equal(shouldAdoptCoreIdentity({ ...baseIdentity, pinned: true }, 'canonical-node'), false);
  assert.equal(shouldAdoptCoreIdentity({ ...baseIdentity, source: 'configured' }, 'canonical-node'), false);
  assert.equal(shouldAdoptCoreIdentity({ ...baseIdentity, source: 'core' }, 'canonical-node'), false);
  assert.equal(shouldAdoptCoreIdentity({ ...baseIdentity }, ''), false);
  assert.equal(shouldAdoptCoreIdentity({ ...baseIdentity }, 'a'.repeat(200)), false);
  assert.equal(shouldAdoptCoreIdentity({ ...baseIdentity }, 'bad"id'), false);
});