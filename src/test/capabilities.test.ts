import test from 'node:test';
import assert from 'node:assert/strict';
import { Plugin, type PluginContext } from '../core/plugin.js';
import { registerPlugin, initPlugins, getCapabilities, getCapabilityDetails } from '../core/registry.js';
import type { PluginMeta, AgentEvent, CollectedMetrics, Capability } from '../types/index.js';

const ctx: PluginContext = { hostId: 'h1', hostName: 'host', dockerSocket: '/no-socket' };

class PartialPlugin extends Plugin {
  meta: PluginMeta = {
    id: 'network',
    name: 'Mock Network',
    description: 'test plugin',
    version: '9.9.9',
    capabilities: ['network_interfaces', 'gateway', 'dns'],
    platform: 'linux',
    recommendedPollMs: 1000,
    recommendedEventMs: 5000,
  };

  async detect(): Promise<boolean> {
    return true;
  }

  async probeCapabilities(): Promise<Capability[]> {
    // Host has interfaces and DNS but no default gateway.
    return ['network_interfaces', 'dns'];
  }

  async collect(): Promise<CollectedMetrics> {
    return {};
  }

  async checkEvents(): Promise<AgentEvent[]> {
    return [];
  }
}

class DefaultProbePlugin extends Plugin {
  meta: PluginMeta = {
    id: 'linux',
    name: 'Mock Linux',
    description: 'test plugin',
    version: '9.9.9',
    capabilities: ['cpu', 'memory'],
    platform: 'linux',
    recommendedPollMs: 1000,
    recommendedEventMs: 5000,
  };

  async detect(): Promise<boolean> {
    return true;
  }

  async collect(): Promise<CollectedMetrics> {
    return {};
  }

  async checkEvents(): Promise<AgentEvent[]> {
    return [];
  }
}

test('registry only registers probed capabilities', async () => {
  registerPlugin(new PartialPlugin());
  await initPlugins(ctx);

  const caps = getCapabilities();
  assert.deepEqual([...caps].sort(), ['dns', 'network_interfaces']);
});

test('default probeCapabilities keeps all declared capabilities', async () => {
  registerPlugin(new DefaultProbePlugin());
  await initPlugins(ctx);

  const caps = getCapabilities();
  assert.deepEqual([...caps].sort(), ['cpu', 'dns', 'memory', 'network_interfaces']);
});

test('getCapabilityDetails records availability for every probed capability', async () => {
  const details = getCapabilityDetails();
  const gateway = details.find((d) => d.capability === 'gateway');
  const iface = details.find((d) => d.capability === 'network_interfaces');
  const cpu = details.find((d) => d.capability === 'cpu');

  assert.ok(gateway, 'gateway capability detail exists');
  assert.equal(gateway.available, false);
  assert.equal(gateway.plugin, 'network');
  assert.equal(typeof gateway.probedAt, 'number');

  assert.ok(iface, 'network_interfaces capability detail exists');
  assert.equal(iface.available, true);
  assert.equal(iface.plugin, 'network');

  assert.ok(cpu, 'cpu capability detail exists');
  assert.equal(cpu.available, true);
  assert.equal(cpu.plugin, 'linux');
});