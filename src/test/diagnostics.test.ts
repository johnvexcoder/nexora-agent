import assert from 'node:assert/strict';
import test from 'node:test';
import { printDiagnostics } from '../core/diagnostics.js';
import type { AgentConfig } from '../core/config.js';
import type { NodeIdentity } from '../core/identity.js';

const identity: NodeIdentity = { nodeId: 'node-1', source: 'derived', pinned: false, persistedAt: 0 };

function baseConfig(): AgentConfig {
  return {
    dashboardUrl: 'http://127.0.0.1:3000/api',
    apiKey: 'hl_TEST_SECRET_KEY_0123456789abcdef',
    pollInterval: 2000,
    eventCheckInterval: 1000,
    hostId: '',
    hostName: '',
    dockerSocket: '/var/run/docker.sock',
    logLevel: 'info',
    maxEventsPerReport: 50,
    hostRoot: '/',
    apiKeyFile: '',
    allowInsecureHttp: false,
    stateDir: '/tmp/opencode/diag-absent-dir-xyz',
    protocolVersion: 0,
  };
}

test('diagnostics output never leaks the API key or key file path contents', () => {
  const out: string[] = [];
  const originalLog = console.log;
  console.log = (...a: unknown[]) => out.push(a.map(String).join(' '));
  try {
    printDiagnostics(baseConfig(), identity, { hostId: 'node-1', hostName: 'host', ip: '10.0.0.5' });
  } finally {
    console.log = originalLog;
  }
  const joined = out.join('\n');
  assert.ok(joined.includes('Diagnostics'), 'diagnostics report was printed');
  assert.equal(joined.includes('hl_TEST_SECRET_KEY_0123456789abcdef'), false, 'API key must never appear in diagnostics');
});

test('diagnostics reports the key source and presence without the key value', () => {
  const out: string[] = [];
  const originalLog = console.log;
  console.log = (...a: unknown[]) => out.push(a.map(String).join(' '));
  try {
    printDiagnostics(baseConfig(), identity, { hostId: 'node-1', hostName: 'host' });
  } finally {
    console.log = originalLog;
  }
  const joined = out.join('\n');
  assert.match(joined, /key source: env \(set\)/);
  assert.match(joined, /protocolVersion: 0/);
  assert.match(joined, /nodeId: node-1/);
  assert.match(joined, /dashboard: 127\.0\.0\.1 \(http\)/);
});