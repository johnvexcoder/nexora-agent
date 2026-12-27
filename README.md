<div align="center">

<img src="https://raw.githubusercontent.com/johnvexcoder/nexora-lab/refs/heads/nexora/redesign/frontend/public/favicon.svg" width="110" height="110" alt="Nexora Lab icon" />

# Nexora Agent

**Modular, plugin-based system telemetry agent for [Nexora Lab](https://github.com/johnvexcoder/nexora-lab).**

Collects host metrics, Docker containers, Proxmox VE node telemetry, hardware sensors, SMART disk health, and network data — then reports securely to Nexora Lab.

**v2.1.0**

[![Node 24](https://img.shields.io/static/v1?style=for-the-badge&label=Node%2024%20LTS&message=TypeScript&color=34D399)](https://nodejs.org)
[![Plugins](https://img.shields.io/static/v1?style=for-the-badge&label=Plugins&message=6%20modular&color=34D399)](src/plugins)
[![Platform](https://img.shields.io/static/v1?style=for-the-badge&label=Platform&message=Linux%20%7C%20Proxmox%20%7C%20Docker&color=34D399)](install.sh)
[![License](https://img.shields.io/static/v1?style=for-the-badge&label=License&message=GPLv3&color=blue&logo=gnu&logoColor=white)](LICENSE)

</div>

---

## Table of Contents

- [Overview](#overview)
- [Architecture](#architecture)
- [Plugin System](#plugin-system)
- [Events](#events)
- [Features](#features)
- [Installation](#installation)
- [Go Agent v3 (alpha)](#go-agent-v3-alpha)
- [Setup Guide](#setup-guide)
- [Configuration](#configuration)
- [Security](#security)
- [Maintenance & Monitoring](#maintenance--monitoring)
- [Troubleshooting](#troubleshooting)
- [Compatibility & Migration](#compatibility--migration)
- [Adding a Plugin](#adding-a-plugin)
- [Extending](#extending)
- [Requirements](#requirements)
- [Author & Credits](#author--credits)
- [License](#license)

---

## Overview

Nexora Agent runs on every host in your infrastructure and reports **node-local telemetry** that the Proxmox API does **not** expose — temperatures, fan speeds, SMART health, kernel information, local services, and more.

The agent and the Proxmox API are two independent data providers. The Nexora Lab backend merges data from both into a single unified model. The frontend never needs to know whether information came from the Proxmox API or the agent.

| Proxmox API (authoritative) | Nexora Agent (enrichment) |
|---|---|
| VM / LXC inventory & runtime metrics | CPU temperature, fan speeds, voltages |
| Cluster information | SMART disk health & remaining life |
| Storage configuration | Docker containers & compose projects |
| Snapshots, HA, replication | Kernel information & package updates |
| Backup jobs & history | Local system services & processes |
| Task history | ZFS / Ceph health (local node) |
| VM CPU / Memory / Disk / Network | Network interface stats & throughput |
| | UPS battery status |
| | Hardware inventory (DMI / SMBIOS) |

> **Ownership rule:** only one component owns a specific type of information. No duplication.

---

## Architecture

```
┌────────────────────────────────────────────────────────────────┐
│                    Nexora Agent                               │
│      Agent Core  ·  TypeScript / Node 24 LTS                   │
│                                                                │
│   Registry (capabil.) · Shared cache · Event engine            │
│   REST API  ·  X-Agent-Key auth  ·  single endpoint            │
│                                                                │
│            Per-Plugin Poll Scheduler                           │
│        (each plugin runs at its own interval)                  │
└────────────────────────────────────────────────────────────────┘

                              │
                              ▼

┌────────────────────────────────────────────────────────────────┐
│  Plugins · auto-detected, only active ones run                 │
│  ├─ Linux    (1s)   cpu · mem · swap · fs · proc               │
│  ├─ Docker   (5s)   containers · images                        │
│  ├─ Proxmox (10s)   node telemetry · zfs · ceph                │
│  ├─ Sensors  (5s)   temperature · fan · voltage                │
│  ├─ SMART  (10min)  disk_health                                │
│  └─ Network (5s)    ifaces · gw · dns · latency                │
└────────────────────────────────────────────────────────────────┘

                              │
                          report ────►

┌────────────────────────────────────────────────────────────────┐
│              Nexora Lab (backend)                           │
│  merges Agent + Proxmox data into a unified model              │
│  telemetry engine · history · alerts · WebSocket               │
└────────────────────────────────────────────────────────────────┘
```

### Plugin System

Every feature is an independent plugin. Plugins **only** collect, normalize, and publish data. They never do HTTP, authentication, WebSocket, or network retries — those responsibilities belong exclusively to the **Agent Core**.

| Plugin | Capabilities | Poll Interval |
|--------|-------------|---------------|
| **Linux** | `cpu`, `memory`, `swap`, `filesystem`, `processes`, `packages`, `services`, `system_info` | 1s |
| **Docker** | `containers`, `images`, `compose_projects` | 5s |
| **Proxmox VE** | `node_telemetry`, `node_events`, `hardware_inventory`, `zfs_health`, `ceph_health` | 10s |
| **Sensors** | `temperature`, `fan`, `voltage` | 5s |
| **SMART** | `disk_health` | 10 min |
| **Network** | `network_interfaces`, `gateway`, `dns`, `public_ip`, `latency`, `packet_loss` | 5s |

### Capability-Based Design

The backend requests data by **capability**, not by plugin. Each plugin declares which capabilities it provides, and the Agent Core maps capabilities to plugins, serving cached data on demand. This decouples the agent's internal plugin structure from the backend's data model.

### Auto-Detection

The agent automatically detects its environment at startup — **zero configuration required**:

- **OS:** Debian, Ubuntu, Fedora, Arch, Proxmox, Raspbian, Alpine, and more
- **Host type:** Bare metal, VM (KVM/QEMU/VMware/VirtualBox/Hyper-V), hypervisor (Proxmox), container (Docker/LXC/K8s)
- **Platform:** Server, laptop, Raspberry Pi
- **Services:** Docker, lm-sensors, smartctl — only active plugins run

### Per-Plugin Poll Scheduling

Not everything runs every second:

- CPU, memory → **1 second**
- Temperature, network → **5 seconds**
- Proxmox node → **10 seconds**
- SMART health → **10 minutes**
- Public IP → **30 minutes**

### Shared Metric Cache

One system call feeds multiple consumers:

```
lm-sensors execution
       ↓
   Shared Cache
       ↓
  ┌────┼────┬────────┬──────────┐
  CPU  Temp  Alerts  Dashboard  Widgets
```

No duplicated system calls — one `sensors -j` execution serves the temperature widget, CPU card, alerts engine, and dashboard overview simultaneously.

---

## Events

The agent generates events for **local operating system and hardware** state changes:

| Event | Severity |
|-------|----------|
| CPU temperature high | warning / critical |
| SMART drive failure | critical |
| Fan stopped (0 RPM) | critical |
| ZFS pool degraded | critical |
| Ceph health warning | warning |
| Container unhealthy | critical |
| Container removed | warning |
| Gateway unreachable | critical |
| DNS resolution failed | critical |
| UPS battery low | critical |
| CPU usage sustained high | warning |
| Memory usage critical | critical |

The backend combines these with Proxmox events into a unified event timeline.

---

## Features

- **6 independent plugins** — Linux, Docker, Proxmox VE, Sensors, SMART, Network
- **Plugin isolation** — one plugin crash does not affect others
- **Auto-detection** — works on any Linux host without configuration
- **Capability-based API** — backend requests data by capability, not plugin
- **Per-plugin polling** — each plugin runs at its own optimal interval
- **Shared metric cache** — one system call, many consumers
- **State-change events** — CPU high, disk failing, container unhealthy, gateway down
- **Secure authentication** — API key via `X-Agent-Key` header, never over WebSocket
- **Delta reporting** — only freshly collected data is sent per cycle
- **Graceful degradation** — missing tools (smartctl, sensors) disable only that plugin
- **Cross-platform** — Debian, Ubuntu, Fedora, Arch, Proxmox, Raspbian, Alpine, Docker, LXC, K8s
- **Low resource usage** — < 1% CPU, < 60 MB RAM

---

## Installation

> **Coming in v3: a single static Go binary.** See
> [Go Agent v3 (alpha)](#go-agent-v3-alpha). The instructions below are for
> the Node.js agent (v2).

### Prerequisites

- Node.js ≥ 24 (the installer handles this automatically)
- Linux (any distribution)
- Network access to the Nexora Lab frontend proxy (`https://<dashboard-host>/api`, or explicit private-LAN HTTP)

### Quick Install (recommended)

```bash
# On each host (PVE0, debian02, etc.)
sudo ./install.sh --dashboard-url https://DASHBOARD_HOST/api \
  --api-key-file /secure/path/agent-api-key
```

### Manual Install

```bash
git clone https://github.com/johnvexcoder/nexora-agent.git /opt/homelab-agent
cd /opt/homelab-agent
sudo ./install.sh --dashboard-url https://DASHBOARD_HOST/api \
  --api-key-file /secure/path/agent-api-key
```

### Docker

```bash
git clone https://github.com/johnvexcoder/nexora-agent.git
cd nexora-agent
# Follow PRODUCTION.md to configure DASHBOARD_URL and the protected Agent key file.
docker compose config --quiet
docker compose up -d --build
```

### What the Installer Does

1. Detects your OS (Debian, Proxmox, Ubuntu, Fedora, Arch, Alpine)
2. Installs prerequisites: `git`, `curl`, `lm-sensors`, `vnstat`, `smartmontools`
3. Installs Node.js 24 if not present
4. Clones the agent to `/opt/homelab-agent`
5. Builds TypeScript (`npm ci` + `npx tsc`)
6. Creates `.env` with your dashboard URL and API key
7. Creates and starts the `homelab-agent` systemd service

### Verifying Installation

```bash
sudo systemctl status homelab-agent
sudo journalctl -u homelab-agent -f
```

The agent appears in your dashboard within **10–15 seconds** with status **online**.

---

## Go Agent v3 (alpha)

The Go agent in `cmd/` and `internal/` is a drop-in replacement for the
Node.js agent. It speaks the same protocol (v0 and v1), sends the same data
and reads the same environment variables, so both can report to one Core and
migration is reversible.

| | Node.js agent (v2) | Go agent (v3) |
|---|---|---|
| Runtime | Node.js 24 + `node_modules` | one static binary, no runtime |
| Install | clone a tag, `npm ci`, build | `.deb`, `.rpm`, `.apk`, Arch package or tarball |
| Init systems | systemd | systemd and OpenRC |
| Config | `/etc/homelab-agent/agent.env` | `/etc/nexora-agent/agent.env` (same variables) |
| State | `/var/lib/homelab-agent` | `/var/lib/nexora-agent` (same file formats) |

### Install

Create an enrollment token in the dashboard (Settings → Agents → Enroll a
host). The dashboard shows this command with the token filled in:

```bash
curl -fsSL https://github.com/johnvexcoder/nexora-agent/releases/latest/download/get.sh \
  | sudo NEXORA_ENROLL_TOKEN=nxe_xxx sh -s -- --dashboard-url https://core.lan/api
```

With an API key instead of a token, pass `NEXORA_API_KEY=hl_xxx`.

The installer picks the package for your distro and CPU, checks it against the
release `SHA256SUMS` and, if `cosign` is installed, checks the signature on
`SHA256SUMS`. It then installs the package, enrolls the host (or writes the
key file), and starts the service. Options: `--version`, `--token-file`,
`--api-key-file`, `--allow-insecure-http`, `--privileged`, `--docker`,
`--logs`, `--no-start`, `--tarball`, `--allow-unsigned`. Running it again on
an installed host upgrades the agent and adds the options you pass.

Packages: `.deb` (Debian, Ubuntu, Proxmox VE, Raspberry Pi OS), `.rpm`
(Fedora, RHEL, Rocky, Alma, openSUSE), `.apk` with OpenRC (Alpine) and
`.pkg.tar.zst` (Arch). There is a `.tar.gz` for everything else. Each comes
for `amd64`, `arm64`, `armv7`, `armv6`, `386` and `riscv64`. Fresh package
installs are never started automatically. Upgrades restart a running agent.
Removing the package keeps config and state; purging deletes them.

### Migrating from the Node.js agent

Installing the package on a host with `/etc/homelab-agent/agent.env` imports
its Core URL, intervals, key and node identity, so the host stays the same
node in the Core. Then switch services:

```bash
sudo systemctl disable --now homelab-agent
sudo systemctl enable --now nexora-agent
```

To roll back, reverse the two commands. Don't run both agents on one host:
they share a key and node identity.

### Commands and new settings

`nexora-agent run` (default), `enroll`, `diagnose` (never prints the key),
`healthcheck` and `version`. New variables: `PUBLIC_IP_CHECK=false` turns off
the public IP lookup; `MTLS`, `MTLS_URL`, `STREAM` and the `LOG_*` settings
are described below.

### Enrollment, mutual TLS and the live connection

`nexora-agent enroll` joins a host with a one-time token:

```bash
echo 'nxe_xxx' | sudo nexora-agent enroll --url https://core.lan/api --token-file -
sudo systemctl restart nexora-agent
```

The agent generates an ECDSA P-384 key pair. It sends the Core only the
public key and an HMAC made with the token, never the token itself. The Core
answers with a client certificate, its CA and an API key sealed with the
token, plus a proof the agent checks before trusting any of it. `enroll`
writes the key file and `agent.env`, and saves the key, certificate and the
pinned CA in the state directory (mode 0600, owned by `nexora-agent`). It
refuses to overwrite an existing enrollment unless you pass `--force`. Other
flags: `--config`, `--host-id`, `--host-name`, `--allow-insecure-http`;
`--token` and `NEXORA_ENROLL_TOKEN` also work.

Then the agent:

- **Uses mTLS first.** It connects to the Core's agent listener (the
  dashboard host on port 4443, or `MTLS_URL`), verifies the Core against the
  pinned CA, and authenticates with its certificate. The API key is not sent
  on that connection. If the listener can't be reached or refuses the
  certificate, the agent falls back to the API key on the dashboard URL and
  retries mTLS after a cooldown (1 minute, doubling to 15).
- **Keeps a live connection.** Reports and events go over a WebSocket when it
  is up and over HTTP otherwise. The Core uses it to ask for an immediate
  report or a new certificate. It only accepts those two commands.
- **Renews its certificate** 30 days before it expires (90-day certificates),
  or as soon as the dashboard asks for a rotation. Each renewal uses a new key
  pair. The Core renews a valid certificate only over mTLS, so a leaked API
  key can't be turned into one. If the listener is unreachable, the agent
  keeps reporting with its key and replaces the certificate once it expires.
- **Gets a certificate by itself** when it was set up with only an API key, so
  existing hosts move to mTLS after an upgrade. A Core too old to issue
  certificates is asked again once a day.

`MTLS=off` keeps the agent on its API key and `STREAM=off` on HTTP polling.
`nexora-agent diagnose` shows the certificate, whether the listener accepts
it, and the stream setting.

### Logs

The agent can send the host's systemd journal and container logs to the Core,
where the Logs page searches them. This is **off by default**: logs can contain
personal data and secrets that applications print. To turn it on, also on a
host that already runs the agent:

```bash
curl -fsSL https://github.com/johnvexcoder/nexora-agent/releases/latest/download/get.sh \
  | sudo sh -s -- --logs
```

That sets `LOG_SHIPPING=on` and installs the `journal.conf` drop-in, which lets
the agent read the system journal through the `systemd-journal` group.
Container logs come through the Docker or Podman socket and need `--docker` as
well. `nexora-agent diagnose` shows what each source sends or why it doesn't.

| Variable | Default | Description |
|----------|---------|-------------|
| `LOG_SHIPPING` | `off` | `on` (both sources), `journal`, `containers` or `off` |
| `LOG_EXCLUDE` | empty | Units and containers to leave out, separated by commas; `*` is a wildcard (`cron,test-*`) |
| `LOG_RATE_LIMIT` | `200` | Lines per second one unit or container may send, with bursts of ten times that. The rest is dropped and a note says how many. `0` = no limit |

- To keep one container's logs on the host, give it the label
  `nexora.logs=false`.
- Nothing is copied to disk. The agent remembers how far the Core has
  confirmed each source and waits while the Core is down, then catches up from
  the host's own logs, up to 24 hours back. Lines the host has rotated away by
  then are lost.
- A new host starts with its latest 1000 journal lines and 200 lines per
  container.
- Lines over 8 KB are cut. Terminal colours and control characters are removed.
- Alpine and other hosts without systemd have no journal: only container logs
  are sent. Containers whose log driver can't be read back (`syslog`, `none`)
  are skipped.
- It needs a Core with log support. An older one answers 404, and the agent
  asks again every 10 minutes.

### Security

The agent only makes outbound connections and never follows redirects. Its
mTLS connections trust only the CA pinned at enrollment. It
runs as the unprivileged `nexora-agent` user in a hardened systemd unit
(`systemd-analyze security`: 1.7). SMART and some sensors need root: opt in
per host with `get.sh --privileged` or the drop-in in
`/usr/share/nexora-agent/`. Docker data needs the `docker` group, which is
root-equivalent, so it is off unless you pass `--docker`. Reading the system
journal needs the `systemd-journal` group, off unless you pass `--logs`.

### What changed

Field names, units and shapes are unchanged. Values the Node.js agent got
wrong are now computed correctly:

- Collectors run concurrently, so a slow one no longer delays the others.
  Event checks don't disturb the CPU window.
- CPU % treats iowait as idle and doesn't count guest time twice.
- Network totals don't count a bridge and its port twice.
- `packetLoss` is now measured.
- Docker container stats work.
- Failing SMART drives are reported as failing instead of disappearing.
- Proxmox node, ZFS and Ceph fields are parsed correctly.
- Fan, ZFS error, UPS and SMART spare events can fire, and they clear when
  the problem goes away.
- Threshold events have a small dead-band, so a value sitting on a threshold
  doesn't flap.

### Building

```bash
make test       # go vet + race-enabled tests
make package    # every package for every architecture, in build/release
make release    # package + get.sh + SHA256SUMS
```

Pushing a `v3.*` tag builds, signs (keyless cosign) and drafts a GitHub
release.

---

## Setup Guide

### Step 1: Create an Agent Entry in the Dashboard

Log into your Nexora Lab dashboard at `http://DASHBOARD_IP:3000`, navigate to **Settings → Agents → New Agent**:

| Field | PVE0 Example | debian02 Example |
|-------|-------------|-----------------|
| Host ID | `pve0` | `debian02` |
| Host Name | `PVE0` | `debian02` |

**Save the API key shown on screen.** It is only displayed once. Format: `hl_...`

### Step 2: Install the Agent on Each Host

```bash
# PVE0 (Proxmox)
ssh root@PVE0_IP
sudo ./install.sh --dashboard-url http://192.168.1.31:3000/api \
  --api-key-file /secure/path/agent-api-key --allow-insecure-http

# debian02
ssh j0hn@debian02_IP
sudo ./install.sh --dashboard-url http://192.168.1.31:3000/api \
  --api-key-file /secure/path/agent-api-key --allow-insecure-http
```

### Step 3: Verify

```bash
sudo systemctl status homelab-agent
sudo journalctl -u homelab-agent -f
```

### What Each Host Reports

| Host | Plugins Active |
|------|---------------|
| **PVE0** (Proxmox) | Linux, Proxmox VE (node telemetry, ZFS, Ceph, UPS, HW inventory), Sensors, SMART, Network |
| **debian02** (Debian VM) | Linux, Docker (if installed), Sensors, SMART (if drives visible), Network |

---

## Configuration

All configuration happens via environment variables (set in `.env` or systemd environment):

| Variable | Default | Description |
|----------|---------|-------------|
| `DASHBOARD_URL` | *required* | Dashboard API URL (e.g. `https://nexora.home.arpa/api`) |
| `API_KEY` | *required* | Direct agent key; prefer `API_KEY_FILE` in production |
| `API_KEY_FILE` | empty | Root-readable secret file, re-read for every request to support rotation |
| `ALLOW_INSECURE_HTTP` | `false` | Explicitly permit plaintext HTTP to a trusted private LAN |
| `STATE_DIR` | `/var/lib/homelab-agent` | Durable pending-event queue directory |
| `POLL_INTERVAL` | `10000` | Global fallback poll interval (ms) |
| `EVENT_CHECK_INTERVAL` | `5000` | State-change check interval (ms) |
| `HOST_ID` | auto | Override host identifier |
| `HOST_NAME` | auto | Override display name |
| `DOCKER_SOCKET` | `/var/run/docker.sock` | Docker socket path |
| `LOG_LEVEL` | `info` | Log level: `debug`, `info`, `warn`, `error` |
| `LOG_SHIPPING`, `LOG_EXCLUDE`, `LOG_RATE_LIMIT` | `off`, empty, `200` | Send this host's logs to the Core. Go agent only, see [Logs](#logs) |
| `MAX_EVENTS_PER_REPORT` | `50` | Max events per report batch |
| `PROTOCOL_VERSION` | `0` | Wire protocol version. `0` = v0 implicit format (current Core). `1` = explicit v1 envelope (`payload` + `X-Protocol-Version`) — requires a Core that parses v1 |

---

## Security

- **API key authentication** — every request uses the `X-Agent-Key` header
- **One-way communication** — the agent only talks to the backend, never opens ports
- **No inbound connections** — the agent is purely outbound
- **Key rotation** — admins rotate keys from the dashboard; the old key stops working immediately
- **No secrets in code** — production installs read the API key from a mode `0600` secret file
- **Fail-closed transport** — non-loopback HTTP is refused unless explicitly allowed for a trusted LAN
- **Durable delivery** — pending events survive agent restarts and use idempotent IDs
- **Agent never does HTTP/auth/WebSocket** — only the Agent Core handles network communication

---

## Maintenance & Monitoring

### Local build & run

```bash
npm install
npm run build          # tsc → dist/
npm run typecheck      # run the TypeScript type checker
npm run dev            # run directly via tsx (no build step)
```

### Containerized deployment

```bash
docker compose up -d --build
docker compose logs -f homelab-agent
```

Requires the host root and Docker socket mounted (see `docker-compose.yml`). For SMART monitoring, pass through block devices (`--device /dev/sda:/dev/sda`); for Proxmox API access, run the agent on the Proxmox host directly.

### Checking active capabilities

```bash
curl -s http://localhost:4000/api/admin/agents -H "Authorization: Bearer YOUR_SESSION" | jq
```

---

## Troubleshooting

### Run a secret-safe diagnostic report

```bash
sudo -u nexora-agent ./dist/index.js --diagnose
# or, for a systemd install:
sudo /opt/homelab-agent/node_modules/.bin/tsx /opt/homelab-agent/src/index.ts --diagnose
```

`--diagnose` (TASK-034) prints a structured, operator-facing report covering the
most common failure areas — **connection**, **version** and **capabilities** —
then exits without starting the agent. It reports the dashboard scheme/host,
whether an API key is set (env or file), the agent/protocol versions, node
identity, enabled plugins, the capability list, and health state. It never
prints the API key or any secret.

### Agent not showing as online

1. Check the service and its logs:
   ```bash
   sudo systemctl status homelab-agent
   sudo journalctl -u homelab-agent -f
   ```
2. Verify the API key starts with the `hl_` discriminator. A key that does not
   start with `hl_` logs a startup warning and will be rejected by Core — re-issue
   the key from the dashboard. Invalid characters cause a fail-fast at startup.
3. Verify `DASHBOARD_URL` ends in `/api` and uses HTTPS (or `ALLOW_INSECURE_HTTP=true`
   only for a trusted private LAN). The agent refuses insecure HTTP to a
   non-loopback host otherwise.
4. Confirm the node identity is valid. An unsafe `HOST_ID` (control characters,
   quotes/backslashes, >128 chars) fails at startup with a clear message.

### Health keeps going stale

`STATE_DIR/health.json` records the last successful report. If the container
health probe or systemd unit reports stale state, the agent cannot reach the
Core — see the reconnect section in [docs/PROTOCOL.md](docs/PROTOCOL.md). The
agent backs off exponentially (up to 300 s) and re-registers after sustained
failures, so a temporary outage self-heals without operator action.

### Registration conflicts (409) / identity mismatch

A `409` from Core means the node identity is already claimed (e.g. a cloned VM).
A non-pinned identity rotates once automatically. If you pinned the identity with
`HOST_ID`, you must re-provision the Core agent row for that key.

### Capabilities missing

Only capabilities the host *actually supports* are advertised (TASK-026). Install
the relevant tool and restart: `lm-sensors` (temperature/fan/voltage), `smartctl`
(disk health), a package manager (packages), Docker (containers). `--diagnose`
shows which capabilities the agent currently reports.

### Key rotation

Replace the file pointed to by `API_KEY_FILE` (mode `0600`) — the new key takes
effect on the next request with no restart. An invalid rotated key fails that
request closed (it is never sent over the wire).

---

## Compatibility & Migration

### Wire protocol versioning

The agent speaks a **versioned** protocol to Core (TASK-027):

- **v0 (default, `PROTOCOL_VERSION=0`)** — the implicit flat format the current
  Core understands. Bodies are sent as-is with no `protocolVersion` field and no
  `X-Protocol-Version` header.
- **v1 (`PROTOCOL_VERSION=1`, opt-in)** — requests gain an `X-Protocol-Version: 1`
  header and the body is wrapped in a versioned envelope
  (`protocolVersion`, `agentVersion`, `nodeId`, `hostname`, `mac` when present,
  `timestamp`, `payload`). **Only enable v1 once your Core parses v1 envelopes.**
- **Automatic downgrade** — if the dashboard rejects a newer envelope shape
  (400/404/406/415/422/501), the agent downgrades once to v0 for the process
  lifetime. Auth failures (401/403) and server errors (5xx) never trigger a
  downgrade.

Set `PROTOCOL_VERSION` to a value this build cannot emit and the agent fails at
startup rather than mis-negotiating a format.

### Migrating from HomeLab-Agent

Nexora Agent is the evolution of HomeLab-Agent. Migration is intentionally
backward compatible:

- **Configuration is unchanged** — `DASHBOARD_URL`, `API_KEY`/`API_KEY_FILE`,
  `STATE_DIR`, plugin and protocol settings all carry over as-is.
- **Existing API keys stay valid** — the installer already enforced the
  `[A-Za-z0-9_-]` charset, so all installed keys validate cleanly; validation
  hardening added in TASK-029 does not invalidate any existing key.
- **State is preserved** — `STATE_DIR` (pending-event queue, node identity,
  health) is retained across installs; the installer archives a reviewed tag and
  never wipes configuration or state.
- **Node identity is stable** — the persisted node identity (TASK-028) survives
  restarts and renames; the agent adopts Core's canonical `hostId` and rotates a
  clone conflict automatically.
- **How to migrate:** back up `/etc/homelab-agent` (config + key) and
  `/var/lib/homelab-agent` (state), then install the reviewed Nexora tag with the
  same `--dashboard-url` and `--api-key-file`. The service comes up with the same
  identity and resumes reporting.

See [docs/PROTOCOL.md](docs/PROTOCOL.md) for the full protocol reference. The
cross-repository wire contract is shared with Nexora Lab in the workspace at
`docs/CORE-AGENT-PROTOCOL.md`.

---

## Adding a Plugin

1. Create `src/plugins/myplugin/index.ts`
2. Extend the `Plugin` base class:

```typescript
import { Plugin } from '../../core/plugin.js';
import type { PluginMeta, AgentEvent, CollectedMetrics } from '../../types/index.js';

export class MyPlugin extends Plugin {
  meta: PluginMeta = {
    id: 'linux',  // must match PluginId union in types/index.ts
    name: 'My Plugin',
    description: 'What it does',
    version: '1.0.0',
    capabilities: ['my_capability'],
    platform: 'linux',
    recommendedPollMs: 5000,
    recommendedEventMs: 10000,
  };

  async detect(): Promise<boolean> {
    // Return true if this plugin can run on this system
    return true;
  }

  async collect(): Promise<CollectedMetrics> {
    // Collect and return metrics
    return { myMetric: 42 };
  }

  async checkEvents(): Promise<AgentEvent[]> {
    // Return only NEW events (state changes since last check)
    return [];
  }
}
```

3. Register in `src/plugins/index.ts`:

```typescript
import { MyPlugin } from './myplugin/index.js';
registerPlugin(new MyPlugin());
```

4. Add your capability to the `Capability` type union in `src/types/index.ts`

That's it — the registry handles detection, scheduling, and caching automatically.

If your plugin declares multiple telemetry types and not every host supports
them all, override `probeCapabilities()` to return only the subset the host
actually supports. Never report an unsupported sensor as a zero reading —
drop it from `collect()` output and from the probed capability list instead.

---

## Extending

### Add a new capability

1. Add the capability string to the `Capability` type in `src/types/index.ts`
2. Add it to your plugin's `meta.capabilities` array
3. The backend can now request data by this capability

### Change polling intervals

Edit `recommendedPollMs` and `recommendedEventMs` in your plugin's `meta`. The Agent Core respects per-plugin intervals — no global tick rate forces everything to run at the same speed.

### Custom event thresholds

Use `observeThresholds()` from `src/core/event-engine.ts`:

```typescript
events.push(...observeThresholds('linux', 'cpu_high', cpuPercent, '%', 80, 95));
// Emits 'warning' at 80%, 'critical' at 95%
```

---

## Requirements

- **Node.js** ≥ 24
- **Linux** (any distribution)
- **Optional:** `lm-sensors` (temperature/fans), `smartctl` (SMART health), Docker (containers)

The agent gracefully degrades — if a tool is missing, only that plugin is disabled.

---

## Author & Credits

Built with care by **[John Vex Coder](https://github.com/johnvexcoder)** ✨

[![GitHub](https://img.shields.io/static/v1?style=for-the-badge&label=GitHub&message=@johnvexcoder&color=181717&logo=github&logoColor=white)](https://github.com/johnvexcoder)
[![Ko-Fi](https://img.shields.io/static/v1?style=for-the-badge&label=Support%20me&message=Ko-Fi&color=FF5E5B&logo=kofi&logoColor=white)](https://ko-fi.com/johnvexcoder)

**Part of the [Nexora Lab](https://github.com/johnvexcoder/nexora-lab) ecosystem** — the self-hosted infrastructure dashboard the agent feeds.

---

## License

This project is licensed under the **GNU General Public License v3.0 (GPL-3.0-or-later)**.

You are free to use, modify, and distribute it, provided all derivative works are also distributed under the GPLv3.

See the full text in the [LICENSE](LICENSE) file, or at [gnu.org/licenses/gpl-3.0.html](https://www.gnu.org/licenses/gpl-3.0.html).

---

<div align="center">
<p>Made with ❤️ for self-hosters.</p>
</div>
