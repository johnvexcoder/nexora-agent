import { loadConfig } from './core/config.js';
import { setLogLevel, log } from './core/logger.js';
import { detectHost, getMachineId } from './core/detection.js';
import { resolveNodeIdentity } from './core/identity.js';
import { setHostRootPath } from './core/host.js';
import { initPlugins } from './core/registry.js';
import { Agent } from './core/agent.js';
import { registerAllPlugins } from './plugins/index.js';
import { AGENT_VERSION } from './core/protocol.js';
import { printDiagnostics } from './core/diagnostics.js';

async function main() {
  console.log(`
  ╔═══════════════════════════════════════╗
  ║   Nexora Agent v${AGENT_VERSION}              ║
  ║   Modular Plugin-Based Architecture   ║
  ╚═══════════════════════════════════════╝
`);

  const config = loadConfig();
  setHostRootPath(config.hostRoot);
  setLogLevel(config.logLevel);

  // `--diagnose` prints a secret-safe connection/version/capability report and
  // exits without starting the agent (TASK-034). Useful for troubleshooting.
  const diagnose = process.argv.includes('--diagnose');

  log.info('main', `Dashboard: ${config.dashboardUrl}`);
  log.info('main', `Poll interval: ${config.pollInterval}ms`);
  log.info('main', `Protocol version: ${config.protocolVersion}`);

  // Register all plugins before detection
  registerAllPlugins();

  // Resolve the persistent node identity (HOST_ID → persisted → derived)
  const identity = await resolveNodeIdentity(config.stateDir, config.hostId, getMachineId());

  // Detect environment and host info
  const hostInfo = await detectHost(identity.nodeId, config.hostName);

  // Initialize plugins (detect + enable/disable)
  await initPlugins({
    hostId: hostInfo.hostId,
    hostName: hostInfo.hostName,
    dockerSocket: config.dockerSocket,
  });

  if (diagnose) {
    printDiagnostics(config, identity, hostInfo);
    process.exit(0);
  }

  // Start the agent
  const agent = new Agent(config, identity);

  // Graceful shutdown
  const shutdown = async () => {
    log.info('main', 'Shutting down...');
    await agent.stop();
    process.exit(0);
  };
  process.on('SIGINT', () => void shutdown());
  process.on('SIGTERM', () => void shutdown());

  await agent.start(hostInfo);
}

main().catch((err) => {
  console.error('[FATAL]', err);
  process.exit(1);
});
