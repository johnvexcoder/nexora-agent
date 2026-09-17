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

test('accepts a standard hl_ API key', () => {
  process.env.DASHBOARD_URL = 'http://127.0.0.1:3000/api';
  process.env.API_KEY = 'hl_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde';
  delete process.env.API_KEY_FILE;
  delete process.env.PROTOCOL_VERSION;
  const config = loadConfig();
  assert.equal(config.apiKey, 'hl_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde');
});

test('rejects an API key with control or newline characters', () => {
  process.env.DASHBOARD_URL = 'http://127.0.0.1:3000/api';
  process.env.API_KEY = 'hl_test\nx-agent-key-echo';
  delete process.env.API_KEY_FILE;
  assert.throws(() => loadConfig(), /Invalid API key/);
});

test('rejects an API key containing whitespace or quotes', () => {
  process.env.DASHBOARD_URL = 'http://127.0.0.1:3000/api';
  process.env.API_KEY = 'hl_test space';
  delete process.env.API_KEY_FILE;
  assert.throws(() => loadConfig(), /Invalid API key/);
  process.env.API_KEY = 'hl_te"st';
  assert.throws(() => loadConfig(), /Invalid API key/);
});

test('rejects an over-long API key', () => {
  process.env.DASHBOARD_URL = 'http://127.0.0.1:3000/api';
  process.env.API_KEY = 'a'.repeat(513);
  delete process.env.API_KEY_FILE;
  assert.throws(() => loadConfig(), /Invalid API key/);
});

test('warns when the key lacks the hl_ prefix but never prints the key', () => {
  const warnings: string[] = [];
  const originalWarn = console.warn;
  console.warn = (...args: unknown[]) => warnings.push(args.map(String).join(' '));
  const key = 'no-prefix-key-123';
  try {
    process.env.DASHBOARD_URL = 'http://127.0.0.1:3000/api';
    process.env.API_KEY = key;
    delete process.env.API_KEY_FILE;
    delete process.env.PROTOCOL_VERSION;
    assert.equal(loadConfig().apiKey, key);
  } finally {
    console.warn = originalWarn;
  }
  const joined = warnings.join('\n');
  assert.match(joined, /does not start with the Core discriminator prefix "hl_"/);
  assert.equal(joined.includes(key), false, 'warning must not contain the key');
});

test('a rotated key file with an invalid key fails closed on the next request', async () => {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'homelab-agent-config-'));
  const keyFile = path.join(dir, 'key');
  try {
    await fs.writeFile(keyFile, 'hl_validkey123\n', { mode: 0o600 });
    process.env.DASHBOARD_URL = 'http://192.168.1.31:3000/api';
    process.env.API_KEY_FILE = keyFile;
    process.env.ALLOW_INSECURE_HTTP = 'true';
    delete process.env.API_KEY;
    delete process.env.PROTOCOL_VERSION;
    const config = loadConfig();
    assert.equal(currentApiKey(config), 'hl_validkey123');
    await fs.writeFile(keyFile, 'hl_bad key\n', { mode: 0o600 });
    assert.throws(() => currentApiKey(config), /Invalid API key/);
  } finally {
    await fs.rm(dir, { recursive: true, force: true });
  }
});

test('state-dir safety: a file in place of the state dir fails clearly', async () => {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'homelab-agent-config-'));
  const file = path.join(dir, 'statefile');
  await fs.writeFile(file, 'x', { mode: 0o600 });
  try {
    process.env.DASHBOARD_URL = 'http://127.0.0.1:3000/api';
    process.env.API_KEY = 'hl_test';
    process.env.STATE_DIR = file;
    delete process.env.API_KEY_FILE;
    assert.throws(() => loadConfig(), /not a directory/);
  } finally {
    await fs.rm(dir, { recursive: true, force: true });
  }
});

test('state-dir safety: a missing state dir is allowed (created lazily)', () => {
  process.env.DASHBOARD_URL = 'http://127.0.0.1:3000/api';
  process.env.API_KEY = 'hl_test';
  process.env.STATE_DIR = '/tmp/opencode/nonexistent-agent-state-xyz';
  delete process.env.API_KEY_FILE;
  assert.equal(loadConfig().stateDir, '/tmp/opencode/nonexistent-agent-state-xyz');
});

test('state-dir safety: a group/world-writable state dir warns without leaking', async () => {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'homelab-agent-config-'));
  await fs.chmod(dir, 0o777);
  const warnings: string[] = [];
  const originalWarn = console.warn;
  console.warn = (...args: unknown[]) => warnings.push(args.map(String).join(' '));
  try {
    process.env.DASHBOARD_URL = 'http://127.0.0.1:3000/api';
    process.env.API_KEY = 'hl_test';
    process.env.STATE_DIR = dir;
    delete process.env.API_KEY_FILE;
    const config = loadConfig();
    assert.equal(config.stateDir, dir);
  } finally {
    console.warn = originalWarn;
    await fs.chmod(dir, 0o700);
    await fs.rm(dir, { recursive: true, force: true });
  }
  assert.ok(warnings.some((w) => /STATE_DIR/.test(w) && /group\/world accessible/.test(w)), 'expected a state-dir permission warning');
});
