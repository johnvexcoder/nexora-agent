import fs from 'node:fs';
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
  const apiKey = apiKeyFile ? readSecretFile(apiKeyFile) : env('API_KEY');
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
  if (!apiKey) {
    throw new Error('API_KEY is required');
  }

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
    stateDir: env('STATE_DIR') || DEFAULTS.stateDir!,
    protocolVersion: protocolVersion(),
  };
}

export function currentApiKey(config: AgentConfig): string {
  return config.apiKeyFile ? readSecretFile(config.apiKeyFile) : config.apiKey;
}

function readSecretFile(file: string): string {
  try {
    const key = fs.readFileSync(file, 'utf8').trim();
    if (!key) throw new Error('key file is empty');
    return key;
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
