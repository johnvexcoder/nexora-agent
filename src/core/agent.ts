import fs from 'node:fs/promises';
import path from 'node:path';
import type { AgentConfig } from './config.js';
import type { HostInfo, AgentReport, AgentEvent, PluginData } from '../types/index.js';
import { log } from './logger.js';
import { cacheGetAll } from './cache.js';
import { registerAgent, reportMetrics, reportEvents, type AgentRegisterResult } from './api.js';
import { persistNodeIdentity, rotateNodeIdentity, shouldAdoptCoreIdentity, type NodeIdentity } from './identity.js';
import { collectDue, checkEventsDue, getCapabilities, getCapabilityDetails } from './registry.js';
import { loadEventQueue, saveEventQueue } from './event-queue.js';
import { AGENT_VERSION } from './protocol.js';

/**
 * Consecutive report failures before the agent treats its registration as
 * stale, drops it and re-registers on the next cycle. This makes reconnect
 * self-healing: after a long outage where the Core rotated the API key or
 * re-provisioned the agent row, the agent re-establishes identity/key
 * alignment instead of sending reports into the void forever. The value is
 * aligned with the report backoff cap (300 s), so demotion never tight-loops.
 */
export const MAX_REPORT_FAILURES = 10;
/** Report/event reconnect backoff ceiling (ms). */
export const MAX_BACKOFF_MS = 300_000;
/** Report/event reconnect backoff base (ms). */
export const BASE_BACKOFF_MS = 1_000;

/**
 * Exponential backoff with jitter for report/event delivery, capped at
 * `maxMs`. Failures are 1-indexed. Pure and deterministic when `jitter` is
 * fixed, so reconnect behavior is unit-testable without wall-clock flakiness.
 * Growing monotonically with `failures` guarantees no tight reconnect loop.
 */
export function computeBackoffMs(
  failures: number,
  jitter = Math.random(),
  baseMs = BASE_BACKOFF_MS,
  maxMs = MAX_BACKOFF_MS,
): number {
  const baseDelay = Math.min(maxMs, baseMs * 2 ** (Math.max(failures, 1) - 1));
  const jitterMs = Math.floor(jitter * Math.max(250, baseDelay * 0.2));
  return baseDelay + jitterMs;
}

/**
 * Decide whether to demote a registered agent back to unregistered so the
 * next cycle re-registers (refreshing identity/key alignment after a
 * prolonged outage or Core-side re-provisioning).
 */
export function shouldDemoteRegistration(registered: boolean, failures: number): boolean {
  return registered && failures >= MAX_REPORT_FAILURES;
}

/**
 * The Agent Core orchestrates everything.
 *
 * RULES:
 *   - Only the agent core does HTTP, auth, WebSocket, retries.
 *   - Plugins only collect data. The core schedules them.
 *   - Per-plugin poll scheduling: each plugin runs at its own interval.
 *   - Reports include capabilities so the backend knows what data is available.
 */
export class Agent {
  private config: AgentConfig;
  private hostInfo!: HostInfo;
  private identity: NodeIdentity;
  private pollTimer: ReturnType<typeof setInterval> | null = null;
  private eventTimer: ReturnType<typeof setInterval> | null = null;
  private pendingEvents: AgentEvent[] = [];
  private registered = false;
  private pollRunning = false;
  private eventRunning = false;
  private reportFailures = 0;
  private nextReportAt = 0;
  private nextEventsAt = 0;
  private eventFailures = 0;
  private lastSuccessAt = 0;
  private stopping = false;
  /** Guards the identity-rotation recovery so a conflicting registration rotates at most once per process. */
  private identityRotated = false;

  constructor(config: AgentConfig, identity: NodeIdentity) {
    this.config = config;
    this.identity = identity;
  }

  async start(hostInfo: HostInfo): Promise<void> {
    this.hostInfo = hostInfo;
    this.pendingEvents = (await loadEventQueue(this.config.stateDir)).slice(-500);
    if (this.pendingEvents.length > 0) {
      log.info('events', `Recovered ${this.pendingEvents.length} queued event(s) from disk`);
    }

    // Initial collection + registration
    const report = await this.buildReport();
    const { registered } = await this.registerWithRecovery(report);
    this.registered = registered;
    if (this.registered) {
      log.info('agent', 'Registration successful');
    } else {
      log.warn('agent', 'Registration failed — will retry on next report');
    }

    // Send initial report via poll cycle
    await this.pollCycle();

    // Start polling — the global tick triggers per-plugin scheduling
    // Fastest tick = 1s (for CPU/memory plugins). Slower plugins skip ticks.
    const fastestPoll = 1000;
    this.pollTimer = setInterval(() => void this.pollCycle(), fastestPoll);
    this.eventTimer = setInterval(() => void this.eventCycle(), this.config.eventCheckInterval);

    const caps = getCapabilities();
    log.info('agent', `Capabilities: [${caps.join(', ')}]`);
    log.info('agent', `Event check interval: ${this.config.eventCheckInterval}ms`);
    log.info('agent', 'Agent running. Press Ctrl+C to stop.');
  }

  async stop(): Promise<void> {
    this.stopping = true;
    if (this.pollTimer) clearInterval(this.pollTimer);
    if (this.eventTimer) clearInterval(this.eventTimer);
    while (this.pollRunning || this.eventRunning) await new Promise((resolve) => setTimeout(resolve, 50));
    await saveEventQueue(this.config.stateDir, this.pendingEvents);
    log.info('agent', 'Agent stopped');
  }

  /**
   * Poll cycle: collect from plugins whose interval has elapsed.
   * Only changed data is sent to the backend (delta reporting).
   * The shared cache is updated internally by the registry.
   */
  private async pollCycle(): Promise<void> {
    if (this.stopping || this.pollRunning) return;
    this.pollRunning = true;
    try {
      const freshlyCollected = await collectDue();
      if (cacheGetAll().length === 0) return;

      // Build a delta report — only freshly collected data
      const report = this.buildDeltaReport(cacheGetAll());

      if (Date.now() < this.nextReportAt) return;

      if (!this.registered) {
        const { registered } = await this.registerWithRecovery(report);
        this.registered = registered;
        if (!this.registered) { this.scheduleReportRetry(); return; }
      }

      const ok = await reportMetrics(this.config, report);
      if (ok) {
        this.reportFailures = 0;
        this.nextReportAt = Date.now() + this.config.pollInterval;
        this.lastSuccessAt = Date.now();
        log.debug('agent', `Reported ${freshlyCollected.length} plugin(s): ${freshlyCollected.map((p) => p.plugin).join(', ')}`);
      } else {
        this.scheduleReportRetry();
      }
    } catch (err) {
      this.scheduleReportRetry();
      log.error('agent', `Poll cycle failed: ${(err as Error).message}`);
    } finally {
      try {
        await fs.mkdir(this.config.stateDir, { recursive: true, mode: 0o700 });
        await fs.writeFile(path.join(this.config.stateDir, 'health.json'), JSON.stringify({ checkedAt: Date.now(), lastSuccessAt: this.lastSuccessAt, pollInterval: this.config.pollInterval }), { mode: 0o600 });
      } catch (err) { log.error('health', `Unable to persist health: ${(err as Error).message}`); }
      this.pollRunning = false;
    }
  }

  /**
   * Event cycle: check for state changes across all plugins.
   * Events are accumulated and flushed periodically.
   */
  private async eventCycle(): Promise<void> {
    if (this.stopping || this.eventRunning) return;
    this.eventRunning = true;
    try {
      const events = await checkEventsDue();
      if (events.length > 0) {
        this.pendingEvents.push(...events);
        if (this.pendingEvents.length > 500) {
          log.warn('events', 'Event queue exceeded maximum bounds, dropping oldest events');
          this.pendingEvents = this.pendingEvents.slice(-500);
        }
        await saveEventQueue(this.config.stateDir, this.pendingEvents);
        log.info('events', `${events.length} new event(s): ${events.map((e) => e.message).join('; ')}`);
      }

      // Flush accumulated events
      if (this.registered && Date.now() >= this.nextEventsAt && this.pendingEvents.length > 0) {
        // Peek at the batch without removing them yet
        const batch = this.pendingEvents.slice(0, this.config.maxEventsPerReport);
        const ok = await reportEvents(this.config, this.hostInfo, batch);
        if (ok) {
          this.eventFailures = 0;
          this.nextEventsAt = 0;
          // Success: remove acknowledged events
          this.pendingEvents.splice(0, batch.length);
          await saveEventQueue(this.config.stateDir, this.pendingEvents);
        } else {
          this.eventFailures = Math.min(this.eventFailures + 1, 10);
          this.nextEventsAt = Date.now() + Math.min(300_000, 1000 * 2 ** this.eventFailures) + Math.random() * 1000;
          log.warn('events', `Failed to deliver ${batch.length} event(s), retaining in queue (size: ${this.pendingEvents.length})`);
          // Ensure queue does not grow infinitely during a long outage
        }
      }
    } catch (err) {
      log.error('events', `Event cycle failed: ${(err as Error).message}`);
    } finally {
      this.eventRunning = false;
    }
  }

  private scheduleReportRetry(): void {
    this.reportFailures = Math.min(this.reportFailures + 1, MAX_REPORT_FAILURES);
    const delayMs = computeBackoffMs(this.reportFailures);
    this.nextReportAt = Date.now() + delayMs;
    log.warn('agent', `Dashboard reporting paused for ${Math.ceil(delayMs / 1000)}s after ${this.reportFailures} consecutive failure(s)`);
    // Self-healing reconnect: after sustained failures (e.g. the Core rotated
    // the API key or re-provisioned the agent row during an outage), drop the
    // registration so the next cycle re-registers instead of sending reports
    // into the void. Still governed by the exponential backoff, so no tight loop.
    if (shouldDemoteRegistration(this.registered, this.reportFailures)) {
      this.registered = false;
      log.warn('agent', `Sustained dashboard failures (${MAX_REPORT_FAILURES}); re-registering on next cycle to refresh identity/key alignment`);
    }
  }

  /**
   * Register with the dashboard, recovering from identity conflicts:
   *
   *   1. 409 (node identity already claimed): a non-pinned identity rotates
   *      to a fresh id once per process and registration is retried
   *      immediately, so cloned hosts never flap on the same conflict.
   *   2. Success that echoes a canonical hostId: adopted when safe, keeping
   *      the agent aligned with the provisioned Core node (also prevents the
   *      events endpoint's `agent_identity_mismatch` 403 from firing).
   */
  private async registerWithRecovery(report: AgentReport): Promise<{ registered: boolean }> {
    let reg = await registerAgent(this.config, report);
    if (!reg.ok && reg.status === 409 && !this.identity.pinned && !this.identityRotated) {
      this.identityRotated = true;
      const nodeId = rotateNodeIdentity();
      this.identity = { nodeId, source: 'rotated', pinned: false, persistedAt: Date.now() };
      try {
        await persistNodeIdentity(this.config.stateDir, this.identity);
      } catch (err) {
        log.warn('identity', `Unable to persist rotated node identity: ${(err as Error).message}`);
      }
      log.error('identity', `Dashboard rejected node identity "${this.hostInfo.hostId}" as already in use (409). Rotated to fresh identity "${nodeId}". Re-provision the template if this host was cloned.`);
      this.hostInfo.hostId = nodeId;
      reg = await registerAgent(this.config, report);
    }
    await this.maybeAdoptCoreIdentity(reg);
    return { registered: reg.ok };
  }

  /** Adopt a canonical hostId echoed by a successful registration when safe. */
  private async maybeAdoptCoreIdentity(reg: AgentRegisterResult): Promise<void> {
    if (!reg.ok || !reg.echoedHostId) return;
    if (!shouldAdoptCoreIdentity(this.identity, reg.echoedHostId)) return;
    this.identity = { nodeId: reg.echoedHostId, source: 'core', pinned: false, persistedAt: Date.now() };
    try {
      await persistNodeIdentity(this.config.stateDir, this.identity);
    } catch (err) {
      log.warn('identity', `Unable to persist adopted node identity: ${(err as Error).message}`);
    }
    log.info('identity', `Adopted canonical node identity "${reg.echoedHostId}" from the dashboard`);
    this.hostInfo.hostId = reg.echoedHostId;
  }

  /**
   * Build a full report (used for registration and initial report).
   * Includes all cached data + all capabilities.
   */
  private async buildReport(): Promise<AgentReport> {
    // Trigger an immediate collection of all due plugins
    await collectDue();

    return {
      hostInfo: this.hostInfo,
      capabilities: getCapabilities(),
      capabilityDetails: getCapabilityDetails(),
      plugins: cacheGetAll(),
      events: [],
      reportedAt: Date.now(),
      agentVersion: AGENT_VERSION,
    };
  }

  /**
   * Build a delta report — only freshly collected plugins.
   * The backend merges deltas into its view of the agent.
   */
  private buildDeltaReport(freshPlugins: PluginData[]): AgentReport {
    return {
      hostInfo: this.hostInfo,
      capabilities: getCapabilities(),
      capabilityDetails: getCapabilityDetails(),
      plugins: freshPlugins,
      events: [],
      reportedAt: Date.now(),
      agentVersion: AGENT_VERSION,
    };
  }
}
