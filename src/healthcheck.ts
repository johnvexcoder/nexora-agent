import fs from 'node:fs';
import path from 'node:path';
try {
  const health = JSON.parse(fs.readFileSync(path.join(process.env.STATE_DIR || '/var/lib/homelab-agent', 'health.json'), 'utf8'));
  const now = Date.now();
  if (!(now - health.checkedAt < 120_000 && health.lastSuccessAt > 0 && now - health.lastSuccessAt < Math.max(600_000, health.pollInterval * 3))) process.exit(1);
} catch { process.exit(1); }
