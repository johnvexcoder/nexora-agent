# Nexora Agent — Release Candidate Report

Status: release candidate (TASK-042; later local changes remain uncommitted)
Branch: `nexora/redesign-agent`
Version: 2.1.0

## Verification (all pass on this working tree)

| Check | Result |
|-------|--------|
| `npm run typecheck` | pass |
| `npm run lint` | pass |
| `npm test` | 59/59 pass |
| `npm run build` | pass |
| `npm audit --omit=dev` | 0 vulnerabilities |

## Cross-repository compatibility

- Speaks the shared Core↔Agent protocol (`docs/PROTOCOL.md`): v0 implicit default and an
  opt-in v1 envelope (`PROTOCOL_VERSION=1`). Core v1 parsing is implemented, so v1 is safe
  to enable fleet-wide; the agent also auto-downgrades to v0 if a Core rejects a newer
  envelope.
- Core↔Agent integration is exercised end to end by the Core's
  `backend/src/test/agentTelemetry.test.ts` (registration, auth, telemetry, events,
  missing-data, heartbeat-check, v0 and v1).

## Security posture

- Outbound-only transport; `X-Agent-Key` (`hl_…`) auth; SHA-256 hashed at Core; key
  validated and never logged; response bodies logged only as sanitized bounded snippets.
- SMART `smartctl` calls run via `execFile` with a device allowlist (no shell) —
  command-injection hardening added in TASK-040.
- Config fail-closed: insecure HTTP refused by default, `STATE_DIR` permission reviewed,
  invalid keys/protocol versions fail clearly at startup.

## Known issues / limitations

- Package inventory is cached for five minutes in `src/plugins/linux/index.ts` to avoid
  repeating full package-manager queries on every telemetry poll. Counts may be up to five
  minutes old; this change still needs observation on a clean host.
- No collector unit tests for the Proxmox/SMART/Docker plugins against live backends;
  behavior is validated through auto-detection and graceful degradation in the field.
- Code poll/event defaults (`2000`/`1000` ms) differ from the installer's recommended
  values (`10000`/`5000` ms) by design.
- Remaining `homelab-*` strings (systemd unit, paths, `STATE_DIR` default, cookie/file
  names) are intentional compatibility identifiers, not stale branding; changing them is
  reserved for a future breaking release.

## Not done (by policy)

- No push, merge, tag, deploy, or production-infrastructure changes.
