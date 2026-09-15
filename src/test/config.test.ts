import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { currentApiKey, loadConfig } from '../core/config.js';

const originalEnv = { ...process.env };

test.afterEach(() => {
  process.env = { ...originalEnv };
});

test('refuses non-loopback HTTP unless explicitly allowed', () => {
  process.env.DASHBOARD_URL = 'http://192.168.1.31:3000/api';
  process.env.API_KEY = 'hl_test';
  delete process.env.API_KEY_FILE;
  delete process.env.ALLOW_INSECURE_HTTP;
  assert.throws(() => loadConfig(), /Refusing to send the agent key over HTTP/);
});

test('loads and reloads an explicitly permitted LAN key file', async () => {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'homelab-agent-config-'));
  const keyFile = path.join(dir, 'key');
  try {
    await fs.writeFile(keyFile, 'hl_first\n', { mode: 0o600 });
    process.env.DASHBOARD_URL = 'http://192.168.1.31:3000/api';
    process.env.API_KEY_FILE = keyFile;
    process.env.ALLOW_INSECURE_HTTP = 'true';
    delete process.env.API_KEY;
    const config = loadConfig();
    assert.equal(currentApiKey(config), 'hl_first');
    await fs.writeFile(keyFile, 'hl_second\n', { mode: 0o600 });
    assert.equal(currentApiKey(config), 'hl_second');
  } finally {
    await fs.rm(dir, { recursive: true, force: true });
  }
});

test('defaults PROTOCOL_VERSION to 0 for current-Core compatibility', () => {
  process.env.DASHBOARD_URL = 'http://127.0.0.1:3000/api';
  process.env.API_KEY = 'hl_test';
  delete process.env.API_KEY_FILE;
  delete process.env.PROTOCOL_VERSION;
  assert.equal(loadConfig().protocolVersion, 0);
});

test('accepts a supported PROTOCOL_VERSION', () => {
  process.env.DASHBOARD_URL = 'http://127.0.0.1:3000/api';
  process.env.API_KEY = 'hl_test';
  delete process.env.API_KEY_FILE;
  process.env.PROTOCOL_VERSION = '1';
  assert.equal(loadConfig().protocolVersion, 1);
});

test('rejects unsupported PROTOCOL_VERSION values', () => {
  process.env.DASHBOARD_URL = 'http://127.0.0.1:3000/api';
  process.env.API_KEY = 'hl_test';
  delete process.env.API_KEY_FILE;
  process.env.PROTOCOL_VERSION = '2';
  assert.throws(() => loadConfig(), /PROTOCOL_VERSION 2 is not supported/);
  process.env.PROTOCOL_VERSION = '1.5';
  assert.throws(() => loadConfig(), /PROTOCOL_VERSION must be an integer/);
  process.env.PROTOCOL_VERSION = 'v1';
  assert.throws(() => loadConfig(), /PROTOCOL_VERSION must be an integer/);
});
