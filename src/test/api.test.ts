import assert from 'node:assert/strict';
import test from 'node:test';
import http from 'node:http';
import { loadConfig } from '../core/config.js';
import { reportEvents } from '../core/api.js';

for (const [key, value] of [['POLL_INTERVAL', '100oops'], ['EVENT_CHECK_INTERVAL', '-1'], ['LOG_LEVEL', 'verbose'], ['ALLOW_INSECURE_HTTP', 'yes']]) {
  test(`rejects invalid ${key}`, () => {
    const previous = { ...process.env };
    try {
      process.env.DASHBOARD_URL = 'http://127.0.0.1/api';
      process.env.API_KEY = 'hl_test';
      delete process.env.API_KEY_FILE;
      process.env[key] = value;
      assert.throws(loadConfig);
    } finally { process.env = previous; }
  });
}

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
    process.env.DASHBOARD_URL = `http://127.0.0.1:${address.port}/api`;
    process.env.API_KEY = 'hl_test';
    delete process.env.API_KEY_FILE;
    const config = loadConfig();
    const event = { id: 'test-event' } as import('../types/index.js').AgentEvent;
    assert.equal(await reportEvents(config, 'test-host', [event]), true);
    status = 401;
    assert.equal(await reportEvents(config, 'test-host', [event]), false);
    assert.equal(seen, 2);
  } finally {
    process.env = previous;
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});
