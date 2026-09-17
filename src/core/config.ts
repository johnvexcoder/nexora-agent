import fs from 'node:fs';
import { log } from './logger.js';
import { DEFAULT_PROTOCOL_VERSION, SUPPORTED_PROTOCOL_VERSIONS, isSupportedProtocolVersion } from './protocol.js';

export interface AgentConfig {
  dashboardUrl: string;
  apiKey: string;
  pollInterval: number;
  eventCheckInterval: number;
  hostId: string;
  hostName: string;
  dockerSocket: string;
  logLevel: 'debug' | 'info' | 'warn' | 'error';
  maxEventsPerReport: number;
  hostRoot: string;
  apiKeyFile: string;
  allowInsecureHttp: boolean;
  stateDir: string;
  /** Wire protocol version (see src/core/protocol.ts). Defaults to v0 for current-Core compatibility. */
  protocolVersion: number;
}

const DEFAULTS: Partial<AgentConfig> = {
  pollInterval: 2_000,
  eventCheckInterval: 1_000,
  hostId: '',
  hostName: '',
  dockerSocket: '/var/run/docker.sock',
  logLevel: 'info',
  maxEventsPerReport: 50,
  hostRoot: '/',
  apiKeyFile: '',
  allowInsecureHttp: false,
  stateDir: '/var/lib/homelab-agent',
};

export function loadConfig(): AgentConfig {
  const dashboardUrl = env('DASHBOARD_URL');
  const apiKeyFile = env('API_KEY_FILE');
  const apiKey = apiKeyFile ? readSecretFile(apiKeyFile) : validateApiKey(env('API_KEY'));
  const allowInsecureHttp = bool('ALLOW_INSECURE_HTTP', DEFAULTS.allowInsecureHttp!);

  if (!dashboardUrl) {
    throw new Error('DASHBOARD_URL is required');
  }
  let parsedDashboard: URL;
  try {
    parsedDashboard = new URL(dashboardUrl);
  } catch {
    throw new Error('DASHBOARD_URL must be a valid http:// or https:// URL');
  }
  if (!['http:', 'https:'].includes(parsedDashboard.protocol)) {
    throw new Error('DASHBOARD_URL must use http:// or https://');
  }
  if (parsedDashboard.username || parsedDashboard.password || parsedDashboard.search || parsedDashboard.hash) {
    throw new Error('DASHBOARD_URL must not contain credentials, query parameters, or fragments');
  }
  if (parsedDashboard.pathname.replace(/\/+$/, '') !== '/api') throw new Error('DASHBOARD_URL must end in /api');
  const logLevel = env('LOG_LEVEL') || DEFAULTS.logLevel!;
  if (!['debug', 'info', 'warn', 'error'].includes(logLevel)) throw new Error('LOG_LEVEL must be debug, info, warn, or error');
  const loopback = ['localhost', '127.0.0.1', '[::1]'].includes(parsedDashboard.hostname);
  if (parsedDashboard.protocol === 'http:' && !loopback && !allowInsecureHttp) {
    throw new Error('Refusing to send the agent key over HTTP. Use HTTPS or explicitly set ALLOW_INSECURE_HTTP=true for a trusted LAN.');
  }
  if (parsedDashboard.protocol === 'http:' && !loopback) {
    console.warn('[config] ALLOW_INSECURE_HTTP=true: agent credentials are not encrypted in transit');
  }

  const stateDir = env('STATE_DIR') || DEFAULTS.stateDir!;
  validateStateDir(stateDir);

  return {
    dashboardUrl: dashboardUrl.replace(/\/+$/, ''),
    apiKey,
    apiKeyFile,
    allowInsecureHttp,
    pollInterval: num('POLL_INTERVAL', DEFAULTS.pollInterval!),
    eventCheckInterval: num('EVENT_CHECK_INTERVAL', DEFAULTS.eventCheckInterval!),
    hostId: env('HOST_ID') || '',
    hostName: env('HOST_NAME') || '',
    dockerSocket: env('DOCKER_SOCKET') || DEFAULTS.dockerSocket!,
    logLevel: logLevel as AgentConfig['logLevel'],
    maxEventsPerReport: num('MAX_EVENTS_PER_REPORT', DEFAULTS.maxEventsPerReport!),
    hostRoot: env('HOST_ROOT') || DEFAULTS.hostRoot!,
    stateDir,
    protocolVersion: protocolVersion(),
  };
}

export function currentApiKey(config: AgentConfig): string {
  return config.apiKeyFile ? readSecretFile(config.apiKeyFile) : config.apiKey;
}

/**
 * Permission safety review for the agent state directory (TASK-035).
 * Agent state holds private data (pending events, node identity, health) and
 * the API key may be mounted nearby. This is deliberately non-destructive:
 * a missing directory is fine (created lazily with 0700 by the agent); a
 * directory that allows group/world access logs a warning so operators can
 * tighten it; only a genuinely unusable path (a regular file in place of the
 * directory) fails clearly at startup instead of failing obscurely later.
 */
function validateStateDir(stateDir: string): void {
  let st;
  try {
    st = fs.statSync(stateDir);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === 'ENOENT') return; // created lazily with 0700 by the agent
    if (code === 'EACCES') {
      log.warn('config', `STATE_DIR "${stateDir}" is not readable by this process; the agent may be unable to persist state`);
      return;
    }
    throw err;
  }
  if (!st.isDirectory()) {
    throw new Error(`STATE_DIR "${stateDir}" exists but is not a directory`);
  }
  if (st.mode & 0o077) {
    log.warn('config', `STATE_DIR "${stateDir}" is group/world accessible (mode ${(st.mode & 0o777).toString(8)}); consider chmod 700 — it holds private agent state`);
  }
}

/**
 * Core-generated API keys are `hl_` + 32 random bytes (67 chars). The Core
 * rejects the `X-Agent-Key` header without the `hl_` discriminator, and the
 * installer already enforces the charset below, so every conforming
 * installation validates cleanly. The charset is intentionally strict: an
 * invalid character (whitespace, control chars, quotes, non-ASCII) would
 * otherwise reach the HTTP transport as a malformed header value or an
 * undebuggable 401 at the Core.
 */
export const API_KEY_PATTERN = /^[A-Za-z0-9_-]{1,512}$/;
export const API_KEY_PREFIX = 'hl_';

/** Fail-closed check shared by env and file sources. Never echoed in errors. */
export function isValidApiKey(key: unknown): key is string {
  return typeof key === 'string' && API_KEY_PATTERN.test(key);
}

function validateApiKey(key: string): string {
  if (!key) throw new Error('API_KEY is required');
  if (!isValidApiKey(key)) {
    throw new Error('Invalid API key: must be 1-512 chars of [A-Za-z0-9_-] with no spaces or control characters (use the hl_ key issued by the Core)');
  }
  if (!key.startsWith(API_KEY_PREFIX)) {
    log.warn('config', 'API key does not start with the Core discriminator prefix "hl_"; the Core will reject requests. Re-issue the key from the Core admin panel.');
  }
  return key;
}

function readSecretFile(file: string): string {
  try {
    const raw = fs.readFileSync(file, 'utf8').trim();
    if (!raw) throw new Error('key file is empty');
    return validateApiKey(raw);
  } catch (err) {
    throw new Error(`Unable to read API_KEY_FILE ${file}: ${(err as Error).message}`, { cause: err });
  }
}

function env(key: string): string {
  return process.env[key] ?? '';
}

function num(key: string, fallback: number): number {
  const raw = process.env[key];
  if (!raw) return fallback;
  const n = Number(raw);
  if (!Number.isSafeInteger(n) || n <= 0 || n > 2_147_483_647) throw new Error(`${key} must be a positive integer below 2147483648`);
  return n;
}

function bool(key: string, fallback: boolean): boolean {
  const raw = process.env[key];
  if (raw === undefined || raw === '') return fallback;
  if (!['true', 'false'].includes(raw.toLowerCase())) throw new Error(`${key} must be true or false`);
  return raw.toLowerCase() === 'true';
}

/**
 * Wire protocol version. Unset → v0 (backward compatible with the current
 * Core). Explicit values must be integer protocol versions this build can
 * emit, so a typo or an unsupported version fails fast instead of mis-
 * negotiating silently.
 */
function protocolVersion(): number {
  const raw = process.env.PROTOCOL_VERSION;
  if (raw === undefined || raw === '') return DEFAULT_PROTOCOL_VERSION;
  const version = Number(raw);
  if (!Number.isInteger(version)) throw new Error('PROTOCOL_VERSION must be an integer');
  if (!isSupportedProtocolVersion(version)) {
    throw new Error(`PROTOCOL_VERSION ${version} is not supported by this agent (supported: ${SUPPORTED_PROTOCOL_VERSIONS.join(', ')})`);
  }
  return version;
}
