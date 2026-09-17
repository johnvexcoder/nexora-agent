import fs from 'node:fs';
import path from 'node:path';
import type { AgentConfig } from './config.js';
import { AGENT_VERSION } from './protocol.js';
import { getCapabilities, getEnabledPlugins, getAllPlugins } from './registry.js';
import type { NodeIdentity } from './identity.js';

/**
 * Secret-safe diagnostics (TASK-034). Used by the `--diagnose` CLI mode to
 * print a structured, operator-facing troubleshooting report covering the
 * three most common failure areas — connection, version and capabilities —
 * WITHOUT ever printing the API key, key file path contents, or any credential.
 */

/** Summarize the dashboard URL as host + scheme only (never query/credentials). */
function dashboardSummary(url: string): string {
  try {
    const u = new URL(url);
    return `${u.hostname} (${u.protocol.replace(':', '')})`;
  } catch {
    return 'invalid';
  }
}

/** Read the persisted health state, or a short reason it is unavailable. */
function readHealth(stateDir: string): string {
  try {
    const raw = fs.readFileSync(path.join(stateDir, 'health.json'), 'utf8');
    const health = JSON.parse(raw) as { checkedAt?: number; lastSuccessAt?: number; pollInterval?: number };
    const now = Date.now();
    const lastSuccess = health.lastSuccessAt ? Math.round((now - health.lastSuccessAt) / 1000) : null;
    const sinceCheck = health.checkedAt ? Math.round((now - health.checkedAt) / 1000) : null;
    const stale =
      !health.lastSuccessAt || !health.checkedAt || now - health.checkedAt >= 120_000 ||
      (health.lastSuccessAt > 0 && now - health.lastSuccessAt >= Math.max(600_000, (health.pollInterval ?? 0) * 3));
    return `lastSuccess ${lastSuccess === null ? 'never' : `${lastSuccess}s ago`}, lastCheck ${sinceCheck === null ? 'never' : `${sinceCheck}s ago`}${stale ? ' [STALE]' : ''}`;
  } catch {
    return 'unavailable';
  }
}

export function printDiagnostics(
  config: AgentConfig,
  identity: NodeIdentity,
  hostInfo: { hostId: string; hostName: string; ip?: string },
): void {
  const caps = getCapabilities();
  const enabled = getEnabledPlugins();
  const all = getAllPlugins();
  const keySource = config.apiKeyFile ? 'file' : 'env';
  const keySet = config.apiKeyFile ? true : config.apiKey.length > 0;

  const lines = [
    `Nexora Agent ${AGENT_VERSION}`,
    `protocolVersion: ${config.protocolVersion}`,
    `dashboard: ${dashboardSummary(config.dashboardUrl)}`,
    `key source: ${keySource} (${keySet ? 'set' : 'MISSING'})`,
    `nodeId: ${identity.nodeId}`,
    `hostId: ${hostInfo.hostId}`,
    `hostName: ${hostInfo.hostName}${hostInfo.ip ? ` (ip ${hostInfo.ip})` : ''}`,
    `plugins enabled: ${enabled.length}/${all.length}`,
    `capabilities: ${caps.length ? caps.join(', ') : '(none)'}`,
    `stateDir: ${config.stateDir}`,
    `health: ${readHealth(config.stateDir)}`,
  ];
  console.log('[diagnose] ----- Nexora Agent Diagnostics -----');
  for (const line of lines) console.log(`[diagnose] ${line}`);
  console.log('[diagnose] ------------------------------------');
}