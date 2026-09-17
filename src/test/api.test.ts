import assert from 'node:assert/strict';
import test from 'node:test';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { loadConfig } from '../core/config.js';
import { registerAgent, reportMetrics, reportEvents, resetProtocolFallback } from '../core/api.js';
import { AGENT_VERSION, PROTOCOL_V0, PROTOCOL_V1 } from '../core/protocol.js';
import type { AgentEvent, AgentReport, HostInfo } from '../types/index.js';

const hostInfo: HostInfo = {
  hostId: 'host-1',
  hostName: 'node-1',
  hostname: 'node-1',
  machineId: 'machine-1',
  ip: '10.0.0.5',
  mac: 'aa:bb:cc:dd:ee:ff',
  os: 'linux',
  osId: 'ubuntu',
  osVersion: '24.04',
  kernel: '6.8.0',
  arch: 'amd64',
  hostType: 'vm',
  hypervisor: 'proxmox',
  platform: 'linux',
  manufacturer: 'QEMU',
  product: 'Standard PC (i440FX)',
  bios: 'SeaBIOS',
  uptimeSeconds: 42,
};

const event = { id: 'test-event' } as AgentEvent;

const report: AgentReport = {
  hostInfo,
  capabilities: ['cpu', 'memory'],
  plugins: [],
  events: [],
  reportedAt: 12345,
  agentVersion: AGENT_VERSION,
};

for (const [key, value] of [['POLL_INTERVAL', '100oops'], ['EVENT_CHECK_INTERVAL', '-1'], ['LOG_LEVEL', 'verbose'], ['ALLOW_INSECURE_HTTP', 'yes'], ['PROTOCOL_VERSION', '2'], ['PROTOCOL_VERSION', '1.5']]) {
  test(`rejects invalid ${key}`, () => {
    const previous = { ...process.env };
    try {
      process.env.DASHBOARD_URL = 'http://127.0.0.1/api';
      process.env.API_KEY = 'hl_test';
      delete process.env.API_KEY_FILE;
      delete process.env.PROTOCOL_VERSION;
      process.env[key] = value;
      assert.throws(loadConfig);
    } finally { process.env = previous; }
  });
}

function listen(server: http.Server): Promise<number> {
  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => resolve((server.address() as AddressInfo).port));
  });
}

function loadConfigWithEnv(port: number, extra: Record<string, string> = {}): import('../core/config.js').AgentConfig {
  const previous = { ...process.env };
  process.env.DASHBOARD_URL = `http://127.0.0.1:${port}/api`;
  process.env.API_KEY = 'hl_test';
  delete process.env.API_KEY_FILE;
  delete process.env.PROTOCOL_VERSION;
  for (const [k, v] of Object.entries(extra)) process.env[k] = v;
  const config = loadConfig();
  process.env = previous;
  resetProtocolFallback();
  return config;
}

interface CapturedRequest {
  headers: http.IncomingHttpHeaders;
  body: unknown;
}

function capture(server: http.Server, captured: CapturedRequest[]): void {
  server.on('request', (req, res) => {
    let raw = '';
    req.on('data', (chunk: Buffer) => { raw += chunk.toString(); });
    req.on('end', () => {
      captured.push({ headers: req.headers, body: raw === '' ? undefined : JSON.parse(raw) });
      res.writeHead(200, { 'Content-Type': 'application/json' }); res.end('{}');
    });
  });
}

test('default v0 transport sends flat bodies and no protocol header', async () => {
  const server = http.createServer();
  const captured: CapturedRequest[] = [];
  capture(server, captured);
  try {
    const port = await listen(server);
    const config = loadConfigWithEnv(port);
    assert.equal(config.protocolVersion, PROTOCOL_V0);
    assert.equal((await registerAgent(config, report)).ok, true);
    assert.equal(await reportMetrics(config, report), true);
    assert.equal(await reportEvents(config, hostInfo, [event]), true);

    assert.equal(captured.length, 3);
    for (const c of captured) {
      assert.equal(c.headers['x-agent-key'], 'hl_test');
      assert.equal(c.headers['x-agent-version'], AGENT_VERSION);
      assert.equal(c.headers['x-protocol-version'], undefined);
    }
    // v0 registration is flat (no payload envelope).
    const reg = captured[0].body as Record<string, unknown>;
    assert.equal(reg.hostId, 'host-1');
    assert.deepEqual(reg.capabilities, ['cpu', 'memory']);
    assert.equal(reg.payload, undefined);
    assert.equal((captured[1].body as Record<string, unknown>).reportedAt, 12345);
    assert.deepEqual((captured[2].body as Record<string, unknown>).events, [{ id: 'test-event' }]);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

test('v1 transport wraps payloads in the versioned envelope and sends X-Protocol-Version', async () => {
  const server = http.createServer();
  const captured: CapturedRequest[] = [];
  capture(server, captured);
  try {
    const port = await listen(server);
    const config = loadConfigWithEnv(port, { PROTOCOL_VERSION: '1' });
    assert.equal(config.protocolVersion, PROTOCOL_V1);
    assert.equal((await registerAgent(config, report)).ok, true);
    assert.equal(await reportMetrics(config, report), true);
    assert.equal(await reportEvents(config, hostInfo, [event]), true);

    assert.equal(captured.length, 3);
    for (const c of captured) {
      assert.equal(c.headers['x-agent-key'], 'hl_test');
      assert.equal(c.headers['x-agent-version'], AGENT_VERSION);
      assert.equal(c.headers['x-protocol-version'], '1');
      const env = c.body as Record<string, unknown>;
      assert.equal(env.protocolVersion, PROTOCOL_V1);
      assert.equal(env.agentVersion, AGENT_VERSION);
      assert.equal(env.nodeId, 'host-1');
      assert.equal(env.hostname, 'node-1');
      assert.equal(env.mac, 'aa:bb:cc:dd:ee:ff');
      assert.equal(typeof env.timestamp, 'number');
      assert.ok(env.payload, 'v1 envelope must contain a payload');
    }
    // Registration fields move inside payload.
    const reg = (captured[0].body as Record<string, unknown>).payload as Record<string, unknown>;
    assert.equal(reg.hostId, 'host-1');
    assert.deepEqual(reg.capabilities, ['cpu', 'memory']);
    assert.deepEqual((captured[1].body as Record<string, unknown>).payload, report);
    const evt = (captured[2].body as Record<string, unknown>).payload as Record<string, unknown>;
    assert.deepEqual(evt.events, [{ id: 'test-event' }]);
    assert.equal(evt.hostId, 'host-1');
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

test('dashboard that rejects v1 envelope makes the agent downgrade to v0 and persist', async () => {
  const seen: { url: string; header: string | undefined; body: unknown }[] = [];
  let requestCount = 0;
  const server = http.createServer((req, res) => {
    let raw = '';
    req.on('data', (chunk: Buffer) => { raw += chunk.toString(); });
    req.on('end', () => {
      seen.push({ url: req.url!.split('?')[0], header: req.headers['x-protocol-version'] as string | undefined, body: JSON.parse(raw) });
      res.writeHead(requestCount === 0 ? 400 : 200, { 'Content-Type': 'application/json' });
      res.end('{}');
      requestCount++;
    });
  });
  try {
    const port = await listen(server);
    const config = loadConfigWithEnv(port, { PROTOCOL_VERSION: '1' });

    // First register: rejected at v1 → downgraded v0 retry succeeds.
    assert.equal((await registerAgent(config, report)).ok, true);
    assert.equal(seen[0].header, '1');
    assert.equal(seen[1].header, undefined);
    assert.equal((seen[1].body as Record<string, unknown>).hostId, 'host-1');

    // Subsequent requests stay on v0 without the header.
    assert.equal(await reportMetrics(config, report), true);
    assert.equal(await reportEvents(config, hostInfo, [event]), true);
    assert.equal(seen[2].header, undefined);
    assert.equal(seen[3].header, undefined);
    assert.deepEqual((seen[3].body as Record<string, unknown>).events, [{ id: 'test-event' }]);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

test('authentication rejection does not trigger a protocol downgrade', async () => {
  let seen = 0;
  const server = http.createServer((req, res) => {
    seen++;
    req.resume();
    res.writeHead(401); res.end('{}');
  });
  try {
    const port = await listen(server);
    const config = loadConfigWithEnv(port, { PROTOCOL_VERSION: '1' });
    assert.equal((await registerAgent(config, report)).ok, false);
    assert.equal(seen, 1, 'no retry on auth failure');
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

test('transport sends events to /api with authentication and handles failures', async () => {
  const previous = { ...process.env };
  let status = 200;
  let seen = 0;
  const server = http.createServer((req, res) => {
    assert.equal(req.url, '/api/agent/events');
    assert.equal(req.headers['x-agent-key'], 'hl_test');
    seen++;
    req.resume();
    res.writeHead(status); res.end('{}');
  });
  try {
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const address = server.address() as { port: number };
    const config = loadConfigWithEnv(address.port);
    assert.equal(await reportEvents(config, hostInfo, [event]), true);
    status = 401;
    assert.equal(await reportEvents(config, hostInfo, [event]), false);
    assert.equal(seen, 2);
  } finally {
    process.env = previous;
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

test('registerAgent surfaces the canonical hostId echoed by the dashboard', async () => {
  const server = http.createServer((req, res) => {
    req.resume();
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: true, agentId: 7, hostId: 'canonical-node' }));
  });
  try {
    const port = await listen(server);
    const config = loadConfigWithEnv(port);
    const result = await registerAgent(config, report);
    assert.equal(result.ok, true);
    assert.equal(result.echoedHostId, 'canonical-node');
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

test('registerAgent yields no echoed hostId for a non-JSON success body', async () => {
  const server = http.createServer((req, res) => {
    req.resume();
    res.writeHead(200, { 'Content-Type': 'text/plain' });
    res.end('ok');
  });
  try {
    const port = await listen(server);
    const config = loadConfigWithEnv(port);
    const result = await registerAgent(config, report);
    assert.equal(result.ok, true);
    assert.equal(result.echoedHostId, undefined);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

test('registerAgent reports a 409 identity conflict without a protocol downgrade', async () => {
  let seen = 0;
  const server = http.createServer((req, res) => {
    seen++;
    req.resume();
    res.writeHead(409, { 'Content-Type': 'application/json' });
    res.end('{}');
  });
  try {
    const port = await listen(server);
    const config = loadConfigWithEnv(port, { PROTOCOL_VERSION: '1' });
    const result = await registerAgent(config, report);
    assert.equal(result.ok, false);
    assert.equal(result.status, 409);
    assert.equal(result.echoedHostId, undefined);
    assert.equal(seen, 1, '409 is a conflict, not an envelope rejection — no version downgrade retry');
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

test('error logs sanitize and truncate server response bodies (no injection, bounded size)', async () => {
  let serve = 0;
  const server = http.createServer((req, res) => {
    req.resume();
    serve++;
    const body = `{ "debug":"x-agent-key echo: hl_leaks" }\nINJECTED-LOG-LINE\x1b[31mred\x07beep${'padding'.repeat(1000)}`;
    res.writeHead(500, { 'Content-Type': 'text/plain' });
    res.end(body);
  });
  const errorLines: string[] = [];
  const originalError = console.error;
  console.error = (...args: unknown[]) => errorLines.push(args.map(String).join(' '));
  try {
    const port = await listen(server);
    const config = loadConfigWithEnv(port);
    assert.equal(await reportMetrics(config, report), false);
  } finally {
    console.error = originalError;
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
  assert.equal(serve, 1);
  assert.equal(errorLines.length, 1);
  const line = errorLines[0];
  assert.match(line, /Report failed 500:/);
  assert.ok(line.length < 500, `log line must stay bounded, got ${line.length} chars`);
  assert.equal(line.includes('\n'), false, 'newlines in a response body must not inject log lines');
  assert.equal(line.includes('\x1b'), false, 'ANSI escapes in a response body must be stripped');
  assert.equal(line.includes('\x07'), false, 'control characters in a response body must be stripped');
  assert.ok(line.includes('INJECTED-LOG-LINE[31mred'), 'injected text is flattened inline into the same single line');
});
