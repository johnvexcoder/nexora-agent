import http from 'node:http';
import https from 'node:https';
import { currentApiKey, type AgentConfig } from './config.js';
import type { AgentReport, AgentEvent, HostInfo } from '../types/index.js';
import { AGENT_VERSION, PROTOCOL_V0, SUPPORTED_PROTOCOL_VERSIONS } from './protocol.js';
import { log } from './logger.js';

/**
 * POST JSON to the backend using Node.js http/https module.
 * Undici's fetch() hangs on some Node.js 20 builds (e.g. pve0),
 * so we use the classic http module which is battle-tested.
 */
function postJson(
  url: string,
  headers: Record<string, string>,
  body: unknown,
  timeoutMs = 30_000,
): Promise<{ ok: boolean; status: number; body: string }> {
  return new Promise((resolve, reject) => {
    const parsed = new URL(url);
    const isHttps = parsed.protocol === 'https:';
    const mod = isHttps ? https : http;

    const payload = JSON.stringify(body);
    const payloadBytes = Buffer.byteLength(payload);

    const req = mod.request(
      parsed,
      {
        method: 'POST',
        headers: {
          ...headers,
          'Content-Type': 'application/json',
          'Content-Length': payloadBytes,
          'Connection': 'close',
        },
        timeout: timeoutMs,
        agent: false,
      },
      (res) => {
        let data = '';
        let responseBytes = 0;
        res.on('data', (chunk: Buffer) => {
          responseBytes += chunk.length;
          if (responseBytes > 1024 * 1024) {
            req.destroy(new Error('Response exceeded 1 MiB'));
            return;
          }
          data += chunk;
        });
        res.on('error', reject);
        res.on('aborted', () => reject(new Error('Dashboard response aborted')));
        res.on('end', () => {
          resolve({ ok: res.statusCode !== undefined && res.statusCode >= 200 && res.statusCode < 300, status: res.statusCode ?? 0, body: data });
        });
      },
    );

    req.on('error', (err) => {
      log.error('api', `HTTP error for ${parsed.pathname}: ${(err as Error).message} (body=${payloadBytes}b)`);
      reject(err);
    });
    req.on('timeout', () => {
      req.destroy(new Error('Request timed out'));
    });

    req.write(payload);
    req.end();
  });
}

/**
 * Effective protocol version actually spoken on the wire, once the agent has
 * been forced to downgrade by a Core that rejected a newer envelope.
 * `undefined` means the configured version is used.
 */
let protocolVersionOverride: number | undefined;

/**
 * Resolve the wire protocol version. The override persists for the process
 * lifetime so a one-time downgrade is not retried on every polling cycle.
 */
function effectiveProtocolVersion(config: AgentConfig): number {
  return protocolVersionOverride ?? config.protocolVersion;
}

/**
 * Status codes that indicate the dashboard rejected the envelope (schema or
 * version) rather than the request contents or credentials. These trigger a
 * one-time downgrade when the agent is speaking a newer protocol than the
 * Core understands. Auth failures (401/403) and server errors (5xx) never
 * downgrade.
 */
const ENVELOPE_REJECT_STATUS = new Set([400, 404, 406, 415, 422, 501]);

/** Upper bound for Core response bodies echoed into log lines. */
const MAX_LOG_BODY = 300;

/**
 * Response bodies are server-controlled input: a broken or malicious Core
 * could echo a request back (spilling the `X-Agent-Key` into the log) or
 * inject fake log lines via CR/LF/ANSI escapes. Bounds the logged snippet
 * and strips control characters so error logs stay short and secret-safe.
 * The full body is never written to the log; only this sanitized snippet is.
 */
function sanitizeLogBody(body: string, max = MAX_LOG_BODY): string {
  let cleaned = '';
  for (const ch of body) {
    const code = ch.charCodeAt(0);
    if (code === 0x09) {
      cleaned += ' ';
    } else if (code >= 0x20 && code !== 0x7f) {
      cleaned += ch;
    }
    if (cleaned.length >= max) break;
  }
  return cleaned;
}

/**
 * Downgrade to the highest supported version below `current`. Called only
 * when a downgrade path exists.
 */
function downgradeProtocolVersion(current: number): number {
  let fallback = PROTOCOL_V0;
  for (const version of SUPPORTED_PROTOCOL_VERSIONS) {
    if (version < current && version > fallback) fallback = version;
  }
  protocolVersionOverride = fallback;
  log.warn('api', `Dashboard rejected protocol v${current}; downgrading to v${fallback} — upgrade Core to restore v${current}`);
  return fallback;
}

/**
 * v0 bodies are sent as-is (backward compatible). Newer versions wrap the
 * same body in the versioned envelope defined by the shared protocol
 * contract: protocolVersion, agentVersion, nodeId, hostname, mac (optional),
 * timestamp, payload.
 */
function buildEnvelope(version: number, hostInfo: HostInfo, payload: unknown, timestamp: number): unknown {
  if (version <= PROTOCOL_V0) return payload;
  return {
    protocolVersion: version,
    agentVersion: AGENT_VERSION,
    nodeId: hostInfo.hostId,
    hostname: hostInfo.hostName,
    ...(hostInfo.mac ? { mac: hostInfo.mac } : {}),
    timestamp,
    payload,
  };
}

function buildHeaders(config: AgentConfig, version: number): Record<string, string> {
  return {
    'X-Agent-Key': currentApiKey(config),
    'X-Agent-Version': AGENT_VERSION,
    ...(version > PROTOCOL_V0 ? { 'X-Protocol-Version': String(version) } : {}),
  };
}

interface SendResult {
  ok: boolean;
  status: number;
  /** Response body when the dashboard responded non-2xx. */
  body: string;
  /** Transport error message, when the request never got a response. */
  error?: string;
  /** Protocol version used for the transmission. */
  protocolVersion: number;
}

/**
 * Push a payload to the Core under the active protocol version. When the
 * dashboard rejects a newer envelope shape (older Core during migration),
 * the agent downgrades once and retries, preserving compatibility.
 */
async function send(
  config: AgentConfig,
  hostInfo: HostInfo,
  path: string,
  payload: unknown,
  timestamp: number,
): Promise<SendResult> {
  let version = effectiveProtocolVersion(config);
  let last: SendResult | undefined;
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      const res = await postJson(
        `${config.dashboardUrl}${path}`,
        buildHeaders(config, version),
        buildEnvelope(version, hostInfo, payload, timestamp),
      );
      if (res.ok || !ENVELOPE_REJECT_STATUS.has(res.status) || version <= PROTOCOL_V0) {
        return { ok: res.ok, status: res.status, body: res.body, protocolVersion: version };
      }
      version = downgradeProtocolVersion(version);
    } catch (err) {
      last = { ok: false, status: 0, body: '', error: (err as Error).message, protocolVersion: version };
      break;
    }
  }
  return last ?? { ok: false, status: 0, body: '', protocolVersion: version };
}

export interface AgentRegisterResult {
  ok: boolean;
  /** HTTP status of the register response (0 when the request never got a response). */
  status: number;
  /**
   * hostId echoed by the dashboard on success. The Core authenticates by API
   * key and owns the canonical node identity of the provisioned agent row, so
   * this is the authoritative nodeId for this key (see `src/core/identity.ts`).
   */
  echoedHostId?: string;
}

function parseEchoedHostId(body: string): string | undefined {
  if (!body) return undefined;
  try {
    const parsed = JSON.parse(body) as Record<string, unknown>;
    return typeof parsed.hostId === 'string' && parsed.hostId ? parsed.hostId : undefined;
  } catch {
    return undefined;
  }
}

export async function registerAgent(
  config: AgentConfig,
  report: AgentReport,
): Promise<AgentRegisterResult> {
  const payload = {
    hostId: report.hostInfo.hostId,
    hostName: report.hostInfo.hostName,
    ip: report.hostInfo.ip,
    os: report.hostInfo.os,
    osId: report.hostInfo.osId,
    kernel: report.hostInfo.kernel,
    arch: report.hostInfo.arch,
    hostType: report.hostInfo.hostType,
    hypervisor: report.hostInfo.hypervisor,
    platform: report.hostInfo.platform,
    manufacturer: report.hostInfo.manufacturer,
    product: report.hostInfo.product,
    machineId: report.hostInfo.machineId,
    capabilities: report.capabilities,
    capabilityDetails: report.capabilityDetails,
    plugins: report.plugins.map((p) => p.plugin),
  };
  const res = await send(config, report.hostInfo, '/agent/register', payload, Date.now());
  if (res.ok) {
    log.info('api', 'Registered with dashboard');
    return { ok: true, status: res.status, echoedHostId: parseEchoedHostId(res.body) };
  }
  if (res.error) {
    log.error('api', `Register failed: ${res.error}`);
  } else {
    log.error('api', `Register failed ${res.status}: ${sanitizeLogBody(res.body)}`);
  }
  return { ok: false, status: res.status, echoedHostId: parseEchoedHostId(res.body) };
}

export async function reportMetrics(
  config: AgentConfig,
  report: AgentReport,
): Promise<boolean> {
  const res = await send(config, report.hostInfo, '/agent/report', report, report.reportedAt);
  if (res.ok) return true;
  if (res.error) {
    log.error('api', `Report failed: ${res.error}`);
  } else {
    log.error('api', `Report failed ${res.status}: ${sanitizeLogBody(res.body)}`);
  }
  return false;
}

export async function reportEvents(
  config: AgentConfig,
  hostInfo: HostInfo,
  events: AgentEvent[],
): Promise<boolean> {
  if (events.length === 0) return true;
  const res = await send(config, hostInfo, '/agent/events', { hostId: hostInfo.hostId, events }, Date.now());
  return res.ok;
}

/**
 * Reset the protocol fallback override. Test-only: a running agent never
 * calls this; the override is meant to last for the process lifetime.
 */
export function resetProtocolFallback(): void {
  protocolVersionOverride = undefined;
}