import type { Plugin, PluginContext } from './plugin.js';
import type { PluginData, AgentEvent, Capability, CapabilityDetail } from '../types/index.js';
import { cacheSet, cacheGetByCapability } from './cache.js';
import { log } from './logger.js';

interface PluginEntry {
  plugin: Plugin;
  lastPollAt: number;
  lastEventAt: number;
}

const allEntries: PluginEntry[] = [];
const enabledEntries: PluginEntry[] = [];

/** Capability → plugin mapping built during init. */
const capabilityMap = new Map<Capability, PluginEntry>();

/**
 * Explicit capability discovery results. One entry per probed capability:
 * `available=false` means the host does NOT support that telemetry type.
 */
const probedCapabilities: CapabilityDetail[] = [];

export function registerPlugin(plugin: Plugin): void {
  allEntries.push({ plugin, lastPollAt: 0, lastEventAt: 0 });
}

/**
 * Initialize all registered plugins:
 * 1. Detect support
 * 2. Probe per-capability availability (discovery)
 * 3. Build capability map from actually-available capabilities
 * 4. Log what's enabled
 */
export async function initPlugins(ctx: PluginContext): Promise<void> {
  log.info('registry', `Probing ${allEntries.length} plugin(s)...`);

  for (const entry of allEntries) {
    const p = entry.plugin;
    const probedAt = Date.now();
    try {
      p.init(ctx);
      const supported = await p.detect();
      p.setEnabled(supported);
      if (supported) {
        enabledEntries.push(entry);
        let available: Capability[];
        try {
          const probed = await p.probeCapabilities();
          available = probed.filter((cap): cap is Capability => p.meta.capabilities.includes(cap));
        } catch (err) {
          log.warn('registry', `${p.meta.name} capability probe failed, falling back to declared: ${(err as Error).message}`);
          available = [...p.meta.capabilities];
        }
        p.setAvailableCapabilities(available);
        // Record the explicit discovery result for every probed capability.
        for (const cap of p.meta.capabilities) {
          probedCapabilities.push({ capability: cap, plugin: p.meta.id, available: available.includes(cap), probedAt });
        }
        // Only actually-available capabilities are requestable.
        for (const cap of available) {
          capabilityMap.set(cap, entry);
        }
        log.info('registry', `  ✓ ${p.meta.name} v${p.meta.version} — [${available.join(', ')}]`);
      } else {
        log.info('registry', `  ✗ ${p.meta.name} — not applicable`);
        for (const cap of p.meta.capabilities) {
          probedCapabilities.push({ capability: cap, plugin: p.meta.id, available: false, probedAt });
        }
      }
    } catch (err) {
      p.setEnabled(false);
      log.error('registry', `  ✗ ${p.meta.name} — detection failed: ${(err as Error).message}`);
      for (const cap of p.meta.capabilities) {
        probedCapabilities.push({ capability: cap, plugin: p.meta.id, available: false, probedAt });
      }
    }
  }

  log.info('registry', `${enabledEntries.length}/${allEntries.length} plugin(s) enabled, ${capabilityMap.size} capability(ies)`);
}

/**
 * Collect from plugins whose poll interval has elapsed.
 * Returns only newly-collected PluginData (not cached).
 * Each plugin's data is written to the shared cache.
 */
export async function collectDue(): Promise<PluginData[]> {
  const now = Date.now();
  const results: PluginData[] = [];

  const tasks = enabledEntries
    .filter((e) => now - e.lastPollAt >= e.plugin.meta.recommendedPollMs)
    .map(async (e) => {
      e.lastPollAt = now;
      try {
        const data = await e.plugin.collect();
        const pd = e.plugin.wrapData(data);
        e.lastPollAt = now;
        // Publish to shared cache — one system call, many consumers
        cacheSet(pd.plugin, pd);
        results.push(pd);
      } catch (err) {
        log.error('registry', `${e.plugin.meta.name} collect failed: ${(err as Error).message}`);
      }
    });

  await Promise.allSettled(tasks);
  return results;
}

/**
 * Check events from plugins whose event interval has elapsed.
 */
export async function checkEventsDue(): Promise<AgentEvent[]> {
  const now = Date.now();
  const events: AgentEvent[] = [];

  const tasks = enabledEntries
    .filter((e) => now - e.lastEventAt >= e.plugin.meta.recommendedEventMs)
    .map(async (e) => {
      e.lastEventAt = now;
      try {
        const evts = await e.plugin.checkEvents();
        events.push(...evts);
        e.lastEventAt = now;
      } catch (err) {
        log.error('registry', `${e.plugin.meta.name} event check failed: ${(err as Error).message}`);
      }
    });

  await Promise.allSettled(tasks);
  return events;
}

/**
 * Get all current capabilities provided by enabled plugins.
 * Used during registration to tell the backend what data is available.
 * Only capabilities the host actually supports are included.
 */
export function getCapabilities(): Capability[] {
  return Array.from(capabilityMap.keys());
}

/**
 * Get the explicit capability discovery detail for every probed capability —
 * including `available:false` for telemetry the host does not support.
 * Sent in the report/registration envelope so Core can distinguish
 * an unsupported sensor from a zero-valued reading.
 */
export function getCapabilityDetails(): CapabilityDetail[] {
  return probedCapabilities.map((d) => ({ ...d }));
}

/**
 * Get cached data for a specific capability.
 * The backend can request data by capability — the cache resolves it
 * to the correct plugin's last-collected data.
 */
export function getByCapability(cap: Capability): PluginData | undefined {
  return cacheGetByCapability(cap);
}

export function getEnabledPlugins(): Plugin[] {
  return enabledEntries.map((e) => e.plugin);
}

export function getAllPlugins(): Plugin[] {
  return allEntries.map((e) => e.plugin);
}
