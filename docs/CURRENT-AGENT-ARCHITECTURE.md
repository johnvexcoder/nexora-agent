# Nexora Agent — Current Architecture Audit

Status: audit snapshot of `HomeLab-Agent` as of commit `62924be` (branch `nexora/redesign-agent`).
This document describes the repository as it works today. It is a point-in-time reference for the Nexora migration and should be updated when the architecture changes.

## 1. Language and runtime

- **Language:** TypeScript, strict mode, cross-platform targets via Node.js only.
- **Runtime:** Node.js `>=24` (ESM, `"type": "module"`). CI and the Docker image pin Node 24 LTS.
- **Compilation target:** ES2022, `module` / `moduleResolution` = NodeNext, output to `dist/`.
- **Dependencies:**
  - Runtime: `dockerode` v5 (Docker socket client — the only runtime dependency).
  - Dev: `tsx`, `typescript`, `eslint`, `typescript-eslint`, `@types/*`.
- **Version:** `2.1.0` (`package.json`). Since TASK-027 the version is single-sourced: both `src/index.ts` (banner) and `src/core/agent.ts` (report envelope) import `AGENT_VERSION` from `src/core/protocol.ts`, which imports `package.json`.

## 2. Repository layout

```
src/
  index.ts                 entrypoint: config → detection → plugin init → Agent lifecycle
  healthcheck.ts           Docker/staging health probe reading STATE_DIR/health.json
  core/
    agent.ts               Agent Core orchestrator: poll/event cycles, backoff, health.json
    api.ts                 outbound HTTP(S) transport: register / report / events
    config.ts              env config validation + API key handling
    detection.ts           host identity discovery (OS, virt, VMID, IP, machine-id)
    identity.ts            persistent node identity: resolution, adoption, rotation (TASK-028)
    registry.ts            plugin lifecycle, capability→plugin map, scheduling
    plugin.ts              abstract Plugin base class + PluginContext
    cache.ts               shared per-plugin metric cache + capability resolution
    event-engine.ts        state observation + threshold events
    event-queue.ts         durable pending-event queue (atomic writes)
    host.ts                container hostRoot path mapping (/proc, /sys, /etc)
    logger.ts              leveled console logger
  plugins/                 one folder per collector, each a single index.ts
    linux/    |  docker/   |  proxmox/  |  sensors/  |  smart/  |  network/
  types/
    index.ts               shared types: Capability, PluginId, HostInfo, AgentReport, AgentEvent, PluginMeta
  test/
    api.test.ts            config validation + transport auth/error behavior
    config.test.ts         HTTP fail-closed + key-file reload
    event-queue.test.ts    durable queue persistence + file mode
```

## 3. Agent Core

The Agent Core owns everything that is not data collection:

- **Per-plugin scheduling** (`src/core/registry.ts`): each plugin declares `recommendedPollMs` and `recommendedEventMs`. The global 1 s tick (`src/core/agent.ts:63`) collects from plugins whose interval has elapsed via `collectDue()`.
- **Shared metric cache** (`src/core/cache.ts`): one syscall feeds multiple consumers; the last `PluginData` per plugin is cached and served on demand by capability.
- **Event engine** (`src/core/event-engine.ts`): `observeState()` emits events only on state transitions (first observation emits none); `observeThresholds()` fires warning/critical transitions.
- **Durable delivery** (`src/core/event-queue.ts`): events persist to `STATE_DIR/pending-events.json` with atomic tmp+rename writes, mode `0600`; the queue is capped at 500 events and loaded at startup.
- **Delta reporting** (`src/core/agent.ts:95`): only freshly collected plugin data is sent per cycle; the Core backend merges deltas into its view of the agent.
- **Retry/backoff** (`src/core/agent.ts:169`): consecutive report failures back off exponentially (1 s → max 300 s) with jitter, up to 10 failures. Events use exponential backoff up to 300 s. Delivery failures retain the queue. The backoff grows monotonically, so there is no tight reconnect loop; after 10 consecutive report failures the agent drops its registration and re-registers on the next cycle, so a long outage that lets the Core rotate the key or re-provision the agent row self-heals (TASK-030).
- **Health state** (`src/core/agent.ts:118`): `STATE_DIR/health.json` records `checkedAt`, `lastSuccessAt`, `pollInterval`; `healthcheck.ts` exits 1 when stale (>120 s since check, or `lastSuccessAt` older than `max(600 s, 3×pollInterval)`).

Plugins never perform HTTP, authentication, or retries — that responsibility is confined to the Agent Core (`src/core/plugin.ts:16`).

## 4. Collectors (plugins)

All six plugins register in `src/plugins/index.ts`. Detection at startup disables any plugin whose environment/tools are missing; capability reporting is therefore capability-based, and missing metrics are represented explicitly (`null` / empty) rather than fabricated. Since TASK-026 each enabled plugin additionally runs `probeCapabilities()` at startup (`src/core/plugin.ts`), which narrows its declared capability set to the telemetry types the host actually supports (e.g. sensors probes `temperature`/`fan`/`voltage` independently; Proxmox drops `zfs_health`/`ceph_health` when no pools/cluster exist). The report exposes this via `capabilities[]` (available only) plus the additive `capabilityDetails[]` (`available` + `probedAt` per capability), so the Core can tell an unsupported sensor apart from a zero-valued reading.

Optional hardware telemetry (TASK-032) sits behind capabilities with graceful unsupported states: the SMART plugin probes `disk_health` via `smartctl -i -j` and only advertises it when a drive actually exposes SMART support, and the sensors plugin reports `cpuTempC`/`maxTempC` as `null` (never fabricated) when no temperature source exists.

| Plugin | Capabilities | Poll | Event | Data sources |
|--------|--------------|------|-------|--------------|
| Linux | `cpu`, `memory`, `swap`, `filesystem`, `processes`, `packages`, `services`, `system_info` | 1 s | 5 s | `/proc/stat`, `/proc/meminfo`, `/proc/mounts`, `statfs`, `/proc/net/dev`, `dpkg`/`rpm`/`pacman`, `systemctl`, daemon detection via host `/proc/*/comm`, `os.cpus()` |

Linux telemetry is normalized into documented structures (TASK-031): `cpu` carries `usagePercent` plus an additive per-core `coresUsage[]` (both 0–100), memory/swap/disk are reported in gigabytes with `percent`, load as `avg1/avg5/avg15`, network rates in Mbps alongside cumulative byte counters, and `uptime` as seconds. Field names already consumed by the Core's v0 parser are unchanged.
| Docker | `containers`, `images`, `compose_projects` (also reports networks/volumes in data) | 1 s | 1 s | dockerode over `DOCKER_SOCKET`; per-container inspect+stats (1 s AbortController timeout), health/restart counts, Compose labels |

Container/service telemetry is normalized (TASK-033): the Docker plugin reports `containers[]` with per-container health/restart counts/resource stats plus `containerCount`, `runningCount`, `stoppedCount`, `unhealthyCount`, `images`, `networks`, `volumes` and `composeProjects`; the Linux plugin reports `services { running[], runningCount, failedCount }` via systemd. The Docker container `health` value is taken from `inspect` health (falling back to `none`/`unknown`) rather than derived from labels.
| Proxmox VE | `node_telemetry`, `node_events`, `hardware_inventory`, `zfs_health`, `ceph_health` | 10 s | 15 s | sysfs thermal/hwmon, DMI/SMBIOS, `zpool list/status`, `ceph status --format json`, NUT `upsc`, `pvesh` node/cpuinfo. Node-local only — explicitly **not** VM/LXC inventory |
| Sensors | `temperature`, `fan`, `voltage` | 5 s | 10 s | `sensors -j` (lm-sensors JSON) with sysfs `thermal_zone`/`hwmon` fallback |
| SMART | `disk_health` | 10 min | 60 s | `lsblk` device discovery, `smartctl -a -j` (NVMe + ATA attribute parsing) with text fallback |

SMART invokes `smartctl` via `execFile` with the device passed as an argument (no shell) and validates the device path against `/dev/[A-Za-z0-9._-]+` (TASK-040), eliminating a shell-command-injection vector from `lsblk`-discovered device names.
| Network | `network_interfaces`, `gateway`, `dns`, `public_ip`, `latency`, `packet_loss` | 5 s | 10 s | `/sys/class/net`, `ip route`, `/etc/resolv.conf`, `ping`, external IP services (`api.ipify.org`, `ifconfig.me/ip`, `icanhazip.com`) with a 15 min cache |

Ownership rule (README + Proxmox plugin header): Proxmox API stays authoritative for VM/LXC inventory, cluster, storage, snapshots, HA, backups, replication, task history. The agent owns node-local enrichment (temps, fans, SMART, packages, services, ZFS/Ceph node health, UPS, hardware inventory).

## 5. Transport and protocol

- **Direction:** outbound-only. The agent never opens inbound ports (README §Security; single-endpoint REST API).
- **Transport:** plain JSON over HTTP(S) via the Node `http`/`https` module (`src/core/api.ts`), `Connection: close` and agent pooling disabled (avoids socket hang-ups on the Proxmox host). 30 s request timeout; responses capped at 1 MiB.
- **Endpoints** (prefixed by `DASHBOARD_URL`, which must end in `/api`):
  - `POST /agent/register` — host identity (hostId, hostName, ip, os, kernel, arch, hostType, hypervisor, machineId, …), `capabilities[]`, and the enabled plugin id list. Sends `X-Agent-Version`.
  - `POST /agent/report` — full `AgentReport` envelope for initial report; thereafter delta reports (freshly collected `PluginData[]`). Sends `X-Agent-Version`.
  - `POST /agent/events` — `{ hostId, events[] }` batches.
- **Report envelope** (`AgentReport` in `src/types/index.ts`):
  ```ts
  { hostInfo: HostInfo; capabilities: Capability[]; plugins: PluginData[]; events: AgentEvent[]; reportedAt: number; agentVersion: string }
  ```
  `PluginData` = `{ plugin: PluginId; collectedAt: number; data: Record<string, unknown> }`.
- **Versioning:** wire protocol versioning (`src/core/protocol.ts`, `config.protocolVersion`).
  - The agent defaults to the **v0 implicit format** — flat bodies, no `protocolVersion` field, no `X-Protocol-Version` header — so it stays compatible with the current Core deployment.
  - **v1 is opt-in** via `PROTOCOL_VERSION=1`: requests gain an `X-Protocol-Version: 1` header and the unmodified body moves inside a versioned envelope (`protocolVersion`, `agentVersion`, `nodeId`, `hostname`, `mac` when present, `timestamp`, `payload`) per the shared contract in `nexora-workspace/docs/CORE-AGENT-PROTOCOL.md`.
  - **Compatibility handling:** if the dashboard rejects a newer envelope shape (400/404/406/415/422/501), the transport downgrades once to v0 for the process lifetime and logs a warning (auth/5xx never downgrade). Config values the build cannot emit are rejected at startup.
  - The agent version string is sent as `X-Agent-Version` on all three endpoints and inside the report envelope.
- **Reconnect/offline behavior:** exponential backoff with jitter keeps retrying; a failed registration is re-attempted on the next report cycle; events survive outages in the durable queue (idempotent per-event UUID, so a batch removed only after a 2xx response).
- **Node identity (TASK-028):** resolved once at startup and persisted to `STATE_DIR/node-id.json` (mode `0600`, atomic write) so it stays stable across restarts even when machine-id/hostname/MAC change. Resolution order: `HOST_ID` env pin → persisted file → derived default (`agent-<machine-[0..12]>`). Registration keeps the identity aligned with the provisioned Core node: the agent adopts the canonical `hostId` echoed by a successful register (preventing the events endpoint's `agent_identity_mismatch` 403) and, on a `409` identity conflict, rotates a non-pinned identity once per process before re-registering. Pinned identities are never auto-changed. See `docs/PROTOCOL.md` "Node identity".

## 6. Authentication and secrets

- **Auth:** every request carries `X-Agent-Key`; `register`/`report` also carry `X-Agent-Version`.
- **Key sources:** `API_KEY` env var, or `API_KEY_FILE` path re-read per request (`src/core/config.ts:89`) to support rotation without restart. Installer writes the key to `/etc/homelab-agent/agent-api-key` mode `0600`; Docker uses a Swarm secret mounted at `/run/secrets/agent_api_key`.
- **Key validation (TASK-029):** keys are validated at load and on every file re-read against `[A-Za-z0-9_-]` (1–512 chars, no whitespace/control chars). A malformed key fails fast at startup or fails the next request closed after a bad rotation, and is never transmitted or echoed in errors. Missing `hl_` prefix logs a startup warning (Core rejects such keys). The installer already enforced the same charset, so this is validation hardening only — no installed key becomes invalid.
- **Fail-closed transport:** non-loopback HTTP is refused unless `ALLOW_INSECURE_HTTP=true` (`src/core/config.ts:58`). URL validation rejects credentials, query strings, fragments, and non-`/api` paths.
- **No secrets in code or logs:** keys never appear in log lines; the installer validates key characters before writing. Since TASK-029, Core response bodies are only logged as sanitized, truncated snippets (control chars stripped, ≤300 chars, `src/core/api.ts`) so a misbehaving Core cannot echo the key back into the log, flood it, or inject log lines.
- **Diagnostics (TASK-034):** running `nexora-agent --diagnose` prints a secret-safe structured troubleshooting report (`src/core/diagnostics.ts`) covering connection (dashboard scheme/host, key source present/absent), version (agent + protocol), and capabilities (enabled plugins, capability list), plus node identity and health state — then exits without starting the agent or ever printing the API key.
- **Hardening:** systemd unit uses `NoNewPrivileges`, `ProtectSystem=strict`, `ReadWritePaths=$STATE_DIR`, restricted address families, `UMask=0077`; Docker image runs as `node` with `read_only: true`, `cap_drop: ALL`, `no-new-privileges`, `mem_limit`, `pids_limit`, `cpus`.

## 7. Installation and deployment

Two supported paths (see `install.sh` and `PRODUCTION.md`):

- **Native systemd:**
  1. Requires root, Node.js 24, and a clean checkout of a reviewed local tag (`--version TAG`); the installer refuses moving branches, dirty trees, and non-matching HEAD.
  2. Builds the tag archive in staging (`npm ci` + `tsc` + `npm prune --omit=dev`) **before** stopping the running service.
  3. Creates the `nexora-agent` system user, installs `dist/`, `node_modules/`, and `package.json` to `/opt/homelab-agent`.
  4. Writes `/etc/homelab-agent/agent.env` (mode `0600`) and the API key file (mode `0600`), sets up `STATE_DIR=/var/lib/homelab-agent` (mode `0700`), and installs a sandboxed `homelab-agent.service` (see §6).
- **Docker (compose):** multi-stage `node:24-bookworm-slim` image installing `curl`, `lm-sensors`, `vnstat`, `smartmontools`, `procps`, `iputils-ping`. Mounts host `/proc`, `/sys`, `/etc/os-release`, `/etc/machine-id` read-only at `HOST_ROOT=/host`; Docker socket is optional via the `docker-compose.docker.yml` overlay (requires `DOCKER_GID`). SMART device passthrough is documented but not default.

## 8. Configuration

All runtime configuration is environment variables (`.env`, systemd `EnvironmentFile`, or compose):

| Variable | Default | Notes |
|----------|---------|-------|
| `DASHBOARD_URL` | required | Must be a valid `http(s)://host/api` URL; no creds/query/fragment. |
| `API_KEY` | required | Direct key; prefer `API_KEY_FILE` in production. |
| `API_KEY_FILE` | empty | Secret file, re-read per request for rotation. |
| `ALLOW_INSECURE_HTTP` | `false` | Explicit opt-in for private-LAN plaintext HTTP. |
| `POLL_INTERVAL` | `2000` (code) / `10000` (installer) | Report throttle between successful emissions (ms). |
| `EVENT_CHECK_INTERVAL` | `1000` (code) / `5000` (installer) | Event scheduler tick (ms). |
| `HOST_ID` / `HOST_NAME` | auto-detected | Overrides for the registered identity. `HOST_ID` pins the node identity and is persisted (TASK-028); the auto-detected result is persisted too, so identity is stable across restarts. |
| `DOCKER_SOCKET` | `/var/run/docker.sock` | Docker plugin socket path. |
| `LOG_LEVEL` | `info` | `debug` / `info` / `warn` / `error`. |
| `MAX_EVENTS_PER_REPORT` | `50` | Batches per `/agent/events` request. |
| `HOST_ROOT` | `/` | Container mode: mount point of host `/proc`, `/sys`, `/etc`. |
| `STATE_DIR` | `/var/lib/homelab-agent` | Durable event queue + health state. |
| `PROTOCOL_VERSION` | `0` | Wire protocol version (see §5). `0` = implicit v0 format (current Core). `1` = v1 envelope — requires a Core that parses v1. |

Configuration is fail-closed and validated at load (TASK-035): invalid keys, non-`/api` URLs, credentials/query/fragments in the URL, insecure HTTP to a non-loopback host, and unsupported `PROTOCOL_VERSION` values all fail clearly at startup. `STATE_DIR` is also reviewed for safety — a missing directory is created lazily with mode `0700`, a group/world-accessible directory logs a warning, and a regular file in place of the directory fails with a clear error. None of these checks are destructive.

## 9. Update mechanism

- **No self-update / auto-deploy.** Updates are explicit operator actions: check out a reviewed tag with a clean tree, then run `sudo ./install.sh --version <tag> --dashboard-url … --api-key-file …`.
- The installer archives the **tag** (never a branch), builds it in a staging dir, and only stops the running service after the new build succeeds; config (`/etc/homelab-agent`) and state (`/var/lib/homelab-agent`) are preserved across installs.
- Key rotation is live: replacing the key file takes effect on the next request.

## 10. Tests and build commands

Run from the repository root:

```bash
npm ci
npm run build        # tsc → dist/
npm run typecheck    # tsc --noEmit
npm run lint         # eslint src
npm test             # node --import tsx --test src/test/**/*.test.ts
```

Baseline: typecheck, lint, tests (38, incl. TASK-028 identity/registration coverage), and build all pass. CI (`.github/workflows/ci.yml`) runs `lint`, `typecheck`, `test`, `build`, `npm audit --omit=dev`, and `docker build`.

Current coverage:
- `api.test.ts` — config validation rejection paths, event transport auth/failure behavior, v0 flat bodies, v1 envelopes, the automatic v0 downgrade against an older Core, the canonical `hostId` echo on register, the `409` conflict-no-downgrade path (real local HTTP server), and sanitized log output (TASK-029).
- `config.test.ts` — fail-closed HTTP refusal, `API_KEY_FILE` reload, `PROTOCOL_VERSION` parsing/validation, API-key format/`hl_` validation, and `STATE_DIR` permission safety (TASK-035).
- `event-queue.test.ts` — durable queue persistence and file mode.
- `identity.test.ts` — node identity resolution/persistence, stable identity across restarts, `HOST_ID` pinning, corruption recovery, and the adoption/rotation rules.
- `capabilities.test.ts` / `plugin-availability.test.ts` — capability discovery, sensor availability, Linux per-core CPU normalization, SMART graceful-unsupported probing, and swap/packages omission (TASK-032/TASK-031/TASK-026).
- `protocol.test.ts` — protocol constants and single-source version consistency.
- `agent-reconnect.test.ts` — reconnect backoff growth/cap and registration-demotion threshold (TASK-030).
- `diagnostics.test.ts` — the `--diagnose` report never leaks the API key (TASK-034).

There are no plugin collector unit tests for the Proxmox/SMART/Docker collectors against live backends; plugin behavior is validated in the field through auto-detection and graceful degradation.

## 11. Core coupling

- The agent’s world is exactly three endpoints under `DASHBOARD_URL` (`/agent/register`, `/agent/report`, `/agent/events`) plus the shared `X-Agent-Key` secret. No other Core API surface is touched.
- Core is expected to merge agent data with the Proxmox API into a unified model; the frontend must not need to know the source. Data is requested by **capability**, which decouples Core’s data model from the agent’s internal plugin layout (`src/core/cache.ts:34`).
- Explicit nullability is used where a sensor may be absent (e.g. `cpuTempC: number | null` in Sensors/Proxmox plugins, `SmartDrive` fields typed `number | null`), matching the "missing ≠ zero" rule.
- The agent implements the shared protocol versioning contract (TASK-027): default v0 (implicit format the current Core understands), opt-in v1 envelope via `PROTOCOL_VERSION`, and automatic downgrade when an older Core rejects the newer envelope. The Core-side v1 parser (Phase 3 in the workspace checklist) is the remaining cross-repository step before `PROTOCOL_VERSION=1` is safe to enable fleet-wide.
- Outbound public-IP probing (external HTTP services) is a deliberate, documented exception to the otherwise Core-only outbound surface.

## 12. Observations and gaps (documented only, no behavior changed)

1. ~~No numeric `protocolVersion` in the agent↔Core envelope — versioning is implicit via `agentVersion`.~~ **Addressed in TASK-027:** protocol versioning is implemented (`src/core/protocol.ts`, `PROTOCOL_VERSION`, v1 envelope + `X-Protocol-Version`, automatic downgrade against older Cores); default remains v0 for current-Core compatibility.
2. ~~Some failure values double as legitimate "no data" values in `NetworkPlugin` (`latency: -1`, `packetLoss: 100`) — distinguishable only by context, not by explicit absence semantics.~~ **Addressed in TASK-026:** `latency`/`packetLoss` are now `null` when there is no default route or no read was obtained, and `gateway`/`latency`/`packet_loss` are only advertised as capabilities when a default route exists.
3. `getPackageCount()` (`src/plugins/linux/index.ts`) runs full `dpkg -l`/`rpm -qa`/`pacman -Q` inventories on a 1 s poll with no cache — a potential CPU/IO cost on large package sets.
4. Test suite has no plugin-level unit tests; collectors rely on field validation. (Note: TASK-026 added capability-discovery and sensor-availability tests in `src/test/capabilities.test.ts` and `src/test/plugin-availability.test.ts`.)
5. Config defaults in code (`POLL_INTERVAL=2000`, `EVENT_CHECK_INTERVAL=1000`) differ from installer values (`10000` / `5000`) — intentional (code = min scheduling baseline, installer = recommended), but worth keeping in sync deliberately.
6. ~~Agent version string is duplicated in three places.~~ **Addressed in TASK-027:** single-sourced in `src/core/protocol.ts` (imports `package.json`), used by `src/index.ts` and `src/core/agent.ts`. The Proxmox plugin still declares its own `2.0.0` plugin version (plugin-scoped, unrelated to the agent version).
7. ~~Node identity (`hostId`) was re-derived each run from a hash of machine-id+hostname+MAC, so a rename or NIC change re-keyed the host at the Core; there was no recovery when a registration identity conflicted (duplicate clone boots) or disagreed with the provisioned node (events endpoint 403 `agent_identity_mismatch`).~~ **Addressed in TASK-028:** the node identity is persisted to `STATE_DIR/node-id.json` (stable across restarts, re-derived only when corrupted), registration adopts the canonical `hostId` echoed by the Core (keeps the events identity-mismatch guard aligned), and a `409` identity conflict rotates a non-pinned identity once per process. `HOST_ID`-pinned identities are never auto-changed.