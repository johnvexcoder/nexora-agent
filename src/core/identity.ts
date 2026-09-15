import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import { log } from './logger.js';

/**
 * Persistent node identity management.
 *
 * The node identity (`hostId`) is the name under which this host is known by
 * the Core. It must stay stable across restarts even when the underlying
 * machine-id, hostname or MAC address changes (renames, NIC replacement,
 * container recreation), and stay distinct when a VM template is cloned.
 *
 * Resolution order (first match wins):
 *   1. `HOST_ID` env — operator pin, authoritative while set. Also persisted
 *      so removing the variable later does not silently change identity.
 *   2. `STATE_DIR/node-id.json` — identity persisted by a previous run
 *      (stable across restarts).
 *   3. Derived identity (`agent-<machineId[0..12]>`, the historical default)
 *      — persisted on first run.
 *
 * Two registration-time corrections keep this safe (see `docs/PROTOCOL.md`):
 *   - Adoption: the Core authenticates agents by API key and owns the
 *     canonical `host_id` of the provisioned agent row, echoed back by a
 *     successful `POST /agent/register`. A non-pinned identity adopts that
 *     canonical id once (`source='core'`), so the agent stays aligned with
 *     the provisioned node and the `/agent/events` `agent_identity_mismatch`
 *     (403) guard never fires.
 *   - Rotation: if the Core rejects registration with 409 (identity already
 *     claimed), a non-pinned agent rotates to a fresh id once per process so
 *     two cloned hosts never flap on the same conflicting nodeId forever.
 */
export type NodeIdentitySource = 'configured' | 'derived' | 'rotated' | 'core';

export interface NodeIdentity {
  nodeId: string;
  /** Where this identity came from. Persisted with the identity file. */
  source: NodeIdentitySource;
  /** True when the operator pinned the identity via HOST_ID. Never auto-overridden. */
  pinned: boolean;
  /** When the identity was first persisted/updated (epoch ms). */
  persistedAt: number;
}

/** HostId length cap from the Core registration contract (≤128 chars). */
export const MAX_NODE_ID_LENGTH = 128;

const NODE_ID_FILE = 'node-id.json';

const STORED_SOURCES: readonly NodeIdentitySource[] = ['configured', 'derived', 'rotated', 'core'];

function nodeIdPath(stateDir: string): string {
  return path.join(stateDir, NODE_ID_FILE);
}

/**
 * Accepts node ids that are safe to persist and transmit: printable ASCII
 * (internal spaces allowed), no control characters, quotes or backslashes,
 * capped at the protocol's 128-char limit, and no leading/trailing
 * whitespace. Derived/rotated identities always satisfy this; operator
 * HOST_ID values and Core echoes are validated against it.
 */
export function isValidNodeId(nodeId: unknown): boolean {
  if (typeof nodeId !== 'string') return false;
  if (nodeId.trim() !== nodeId) return false;
  if (nodeId.length === 0 || nodeId.length > MAX_NODE_ID_LENGTH) return false;
  // Reject control characters, quotes and backslashes — unsafe in JSON,
  // logs, headers and URL path segments.
  for (let i = 0; i < nodeId.length; i++) {
    const code = nodeId.charCodeAt(i);
    if (code < 0x20 || code === 0x7f || code === 0x22 || code === 0x5c) return false;
  }
  return true;
}

/** Historical default identity: `agent-` + first 12 chars of the machine fingerprint. */
export function deriveHostId(machineId: string): string {
  return `agent-${machineId.slice(0, 12)}`;
}

/**
 * Fresh unique identity used after a confirmed registration conflict.
 * Decoupled from any host fingerprint so cloned VMs diverge immediately.
 */
export function rotateNodeIdentity(): string {
  return `agent-${crypto.randomUUID()}`;
}

/**
 * Whether a non-pinned identity should adopt a hostId echoed by the Core.
 * Only automatic identities (derived or rotated) adopt. Operator-pinned
 * identities (`configured`, and `core` after a prior adoption) never change,
 * so the identity cannot churn against a misbehaving Core.
 */
export function shouldAdoptCoreIdentity(identity: NodeIdentity, echoedHostId: string): boolean {
  if (identity.pinned) return false;
  if (identity.source !== 'derived' && identity.source !== 'rotated') return false;
  if (!isValidNodeId(echoedHostId)) return false;
  return echoedHostId !== identity.nodeId;
}

/** Atomically persist the node identity with secure permissions. */
export async function persistNodeIdentity(stateDir: string, identity: NodeIdentity): Promise<void> {
  await fs.mkdir(stateDir, { recursive: true, mode: 0o700 });
  const target = nodeIdPath(stateDir);
  const temporary = `${target}.tmp`;
  const payload = JSON.stringify({ nodeId: identity.nodeId, source: identity.source, persistedAt: identity.persistedAt });
  await fs.writeFile(temporary, payload, { encoding: 'utf8', mode: 0o600 });
  await fs.rename(temporary, target);
}

async function loadNodeIdentity(stateDir: string): Promise<NodeIdentity | null> {
  try {
    const raw = await fs.readFile(nodeIdPath(stateDir), 'utf8');
    const parsed = JSON.parse(raw) as unknown;
    if (typeof parsed !== 'object' || parsed === null) return null;
    const record = parsed as Partial<NodeIdentity>;
    if (!isValidNodeId(record.nodeId)) return null;
    const nodeId = record.nodeId as string;
    const source = STORED_SOURCES.includes(record.source as NodeIdentitySource)
      ? (record.source as NodeIdentitySource)
      : 'derived';
    return {
      nodeId,
      source,
      pinned: false,
      persistedAt: typeof record.persistedAt === 'number' ? record.persistedAt : Date.now(),
    };
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== 'ENOENT') {
      log.warn('identity', `Unable to read persisted node identity: ${(err as Error).message}`);
    }
    return null;
  }
}

/**
 * Resolve the node identity for this run: operator pin → persisted identity
 * → derived default. Auto-derived and pinned identities are persisted so the
 * identity remains stable across restarts.
 */
export async function resolveNodeIdentity(stateDir: string, explicitHostId: string, machineId: string): Promise<NodeIdentity> {
  if (explicitHostId) {
    if (!isValidNodeId(explicitHostId)) {
      throw new Error(`HOST_ID "${explicitHostId}" is not a valid node identity (printable ASCII, 1-${MAX_NODE_ID_LENGTH} chars, no quotes or backslashes)`);
    }
    const identity: NodeIdentity = { nodeId: explicitHostId, source: 'configured', pinned: true, persistedAt: Date.now() };
    try {
      await persistNodeIdentity(stateDir, identity);
    } catch (err) {
      log.warn('identity', `Unable to persist node identity: ${(err as Error).message}`);
    }
    log.info('identity', `Node identity: ${identity.nodeId} (configured via HOST_ID)`);
    return identity;
  }

  const stored = await loadNodeIdentity(stateDir);
  if (stored) {
    log.info('identity', `Node identity: ${stored.nodeId} (persisted, source=${stored.source})`);
    return stored;
  }

  const identity: NodeIdentity = { nodeId: deriveHostId(machineId), source: 'derived', pinned: false, persistedAt: Date.now() };
  try {
    await persistNodeIdentity(stateDir, identity);
  } catch (err) {
    log.warn('identity', `Unable to persist node identity: ${(err as Error).message}`);
  }
  log.info('identity', `Node identity: ${identity.nodeId} (derived, persisted)`);
  return identity;
}