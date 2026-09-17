import test from 'node:test';
import assert from 'node:assert/strict';
import { SensorsPlugin } from '../plugins/sensors/index.js';
import { LinuxPlugin } from '../plugins/linux/index.js';
import { SmartPlugin } from '../plugins/smart/index.js';
import type { CollectedMetrics } from '../types/index.js';
import type { PluginContext } from '../core/plugin.js';

const ctx: PluginContext = { hostId: 'h1', hostName: 'host', dockerSocket: '/no-socket' };

test('smart plugin gracefully reports disk_health unavailable when no drive exposes SMART', async () => {
  const plugin = new SmartPlugin();
  plugin.init(ctx);
  // When smartctl / readable SMART drives are absent (typical CI), the plugin
  // must not advertise disk_health and must still collect without fabricating
  // a PASSED/FAILED status.
  const caps = await plugin.probeCapabilities();
  if (!caps.includes('disk_health')) {
    const metrics: CollectedMetrics = await plugin.collect();
    assert.ok(!('failingCount' in metrics && (metrics.failingCount as number) > 0),
      'no fabricated failures when disk_health is unavailable');
  }
});

test('sensors plugin never reports an unsupported sensor as zero', async () => {
  const plugin = new SensorsPlugin();
  plugin.init(ctx);
  await plugin.probeCapabilities();
  const caps = plugin.getAvailableCapabilities();
  const metrics: CollectedMetrics = await plugin.collect();

  if (!caps.includes('fan')) {
    assert.ok(!('fans' in metrics), 'fans absent when fan capability unavailable');
    assert.ok(!('fanCount' in metrics), 'fanCount absent (never a zero) when fan capability unavailable');
  } else {
    assert.equal(typeof metrics.fanCount, 'number');
  }

  if (!caps.includes('voltage')) {
    assert.ok(!('voltages' in metrics), 'voltages absent when voltage capability unavailable');
  }

  if (!caps.includes('temperature')) {
    assert.ok(!('cpuTempC' in metrics), 'cpuTempC absent when temperature capability unavailable');
  } else {
    assert.ok('temperatures' in metrics, 'temperatures present when temperature capability available');
  }
});

test('linux plugin omits swap/packages metrics the host does not support', async () => {
  const plugin = new LinuxPlugin();
  plugin.init(ctx);
  await plugin.probeCapabilities();
  const caps = plugin.getAvailableCapabilities();
  const metrics: CollectedMetrics = await plugin.collect();

  if (caps.includes('swap')) {
    assert.ok('swap' in metrics, 'swap metric present when host has swap');
  } else {
    assert.ok(!('swap' in metrics), 'swap metric absent (never a zero) when host has no swap');
  }

  if (caps.includes('packages')) {
    assert.ok('packages' in metrics, 'packages metric present when a package manager exists');
  } else {
    assert.ok(!('packages' in metrics), 'packages metric absent when no package manager exists');
  }
});

test('linux plugin normalizes per-core CPU usage to match core count', async () => {
  const plugin = new LinuxPlugin();
  plugin.init(ctx);
  await plugin.probeCapabilities();
  const metrics: CollectedMetrics = await plugin.collect();
  const cpu = metrics.cpu as { cores: number; coresUsage?: number[] } | undefined;
  assert.ok(cpu, 'cpu metric present');
  assert.ok(cpu.cores >= 1, 'host exposes at least one core');
  assert.ok(Array.isArray(cpu.coresUsage), 'coresUsage is an array (TASK-031 normalization)');
  assert.equal(cpu.coresUsage!.length, cpu.cores, 'one per-core usage entry per logical core');
  for (const u of cpu.coresUsage!) {
    assert.ok(typeof u === 'number' && u >= 0 && u <= 100, `per-core usage is 0-100, got ${u}`);
  }
});