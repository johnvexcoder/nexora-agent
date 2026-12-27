# Nexora Agent — Protocol

Status: active (versioned migration defined in the Nexora workspace spec)
Source of truth: `nexora-workspace/docs/CORE-AGENT-PROTOCOL.md`

## What the Agent sends

The Agent is strictly outbound. It talks to these endpoints under
`DASHBOARD_URL` (which must end in `/api`):

1. `POST /agent/register` — host identity + `capabilities[]` + enabled plugin ids. On success the dashboard echoes the canonical `hostId` in the response body; the agent adopts it when safe (see "Node identity").
2. `POST /agent/report` — telemetry. Full `AgentReport` on first boot, delta reports (only freshly collected `PluginData[]`) afterwards.
3. `POST /agent/events` — `{ hostId, events[] }` batches.
4. `POST /agent/logs` — batches of log lines. Go agent only, and only with `LOG_SHIPPING` on.

Every request carries:

```
X-Agent-Key: hl_{...}      # required auth, matches Core agents.api_key_hash
X-Agent-Version: 2.1.0     # agent software version (single-sourced, see below)
X-Protocol-Version: N      # ONLY when protocol version > 0 (v1 envelope)
```

The agent defaults to the **v0 implicit format** (no `protocolVersion` field, no
`X-Protocol-Version` header) so it keeps working against the current Core
deployment. v1 is opt-in via `PROTOCOL_VERSION=1` and must only be enabled once
the Core can parse v1 envelopes (see "Versioning"). The agent software version
is single-sourced in `src/core/protocol.ts` (imported from `package.json`).

### Report envelope (`AgentReport`, `src/types/index.ts`)

```ts
{
  hostInfo: HostInfo;                    // hostId, hostName, ip, os, kernel, arch, hostType, machineId, ...
  capabilities: Capability[];            // what data is available — only capabilities the host actually supports
  capabilityDetails?: CapabilityDetail[]; // explicit discovery: every probed capability + available flag + probedAt (additive, v0-safe)
  plugins: PluginData[];                 // { plugin, collectedAt, data: Record<string, unknown> }
  events: AgentEvent[];                  // usually [] on the report; events flush via /agent/events
  reportedAt: number;
  agentVersion: string;                  // "2.1.0", duplicated in X-Agent-Version header
}
```

The (optional) `capabilityDetails` field is an additive, backward-compatible
extension to the v0 report: existing Core deployments that do not read the
field keep working unchanged.

### Capability model

Plugins publish capabilities. The Core requests data by capability, never by
plugin, which decouples Core's data model from the Agent's internal plugin
layout. See `src/types/index.ts` for the authoritative `Capability` union:
`cpu`, `memory`, `swap`, `filesystem`, `processes`, `packages`, `services`,
`system_info`, `containers`, `images`, `compose_projects`, `node_telemetry`,
`node_events`, `hardware_inventory`, `zfs_health`, `ceph_health`,
`temperature`, `fan`, `voltage`, `disk_health`, `network_interfaces`,
`gateway`, `dns`, `public_ip`, `latency`, `packet_loss`.

**Explicit capability discovery (TASK-026).** At startup each enabled plugin
runs `probeCapabilities()` (`src/core/plugin.ts`), which returns only the
telemetry types the host actually supports:

- Linux: `swap` only when the host has swap space; `packages` only when a
  package manager (dpkg/rpm/pacman) is installed.
- Proxmox: `zfs_health` only when `zpool` reports pools; `ceph_health` only
  when `ceph status` responds.
- Sensors: `temperature`, `fan`, `voltage` probed independently from
  sysfs/lm-sensors inputs — a host with only temperature inputs must not
  claim fan or voltage.
- Network: `gateway`, `latency`, `packet_loss` only when a default route
  exists.

Effects on the protocol:
- `capabilities[]` lists only capabilities that are actually available
  (probed), so Core knows which telemetry types the host supports.
- `capabilityDetails[]` records every probed capability with an
  `available` boolean and `probedAt` timestamp, letting Core distinguish
  "host does not support this sensor" from "host supports it but there is no
  reading yet". It is included in the report envelope and the
  `/agent/register` body as an additive field.
- Plugins omit collected data for sources the host does not support instead
  of emitting zero-valued fields (e.g. no `fanCount: 0`, no `zfs: []`).

### Null semantics

Plugins represent a missing sensor as `null` or omit the field entirely. A
missing capability is distinct from a zero-valued metric. Plugins never
fabricate data; unsupported/absent hardware downgrades capability rather than
inventing readings.

Network `latency` and `packetLoss` are `null` when there is no default route
or no read was obtained — previously they fell back to `-1` / `100`, which
double as legitimate "no data" values and cannot be distinguished by context.

## Delivery guarantees

- Delta reporting: only freshly collected plugin data is transmitted; the Core merges deltas.
- Durable event queue: `STATE_DIR/pending-events.json`, atomic tmp+rename, mode `0600`, capped at 500 events; events are removed only after a 2xx `/agent/events` response.
- Exponential backoff with jitter (1 s → max 300 s, cap 10 failures) for reports and events. The backoff grows monotonically, so there is no tight reconnect loop.
- Self-healing reconnection (TASK-030): after `MAX_REPORT_FAILURES` (10) consecutive report failures the agent treats its registration as stale, drops it and re-registers on the next cycle — refreshing identity/key alignment after a long outage where the Core rotated the API key or re-provisioned the agent row. The demotion is still governed by the 300 s backoff, so it never tight-loops. A successful report resets the failure counter.
- Failed registration is retried on the next report cycle; an identity conflict (`409`) rotates a non-pinned identity once (see "Node identity").
- Log lines are not queued: `STATE_DIR/log-positions.json` holds the journal cursor and the time of each container's last line the Core confirmed. While a batch can't be delivered nothing more is read, and after an outage or restart reading resumes there, up to 24 h back. A lost acknowledgement means a batch is sent twice; the Core drops lines it already has.
- Health state persisted to `STATE_DIR/health.json`; `healthcheck.ts` fails when stale.

## Node identity (TASK-028)

The agent resolves its node identity once at startup and persists it to
`STATE_DIR/node-id.json` (mode `0600`, atomic tmp+rename), so a host keeps the
same identity across restarts even when its machine-id, hostname or MAC
address changes (renames, NIC replacement, container recreation).

Resolution order (first match wins):

1. **`HOST_ID` env** — operator pin. Authoritative while set and also
   persisted, so removing the variable later does not silently change the
   identity. Unsafe values (control characters, quotes/backslashes, >128
   chars) fail fast at startup.
2. **`STATE_DIR/node-id.json`** — identity persisted by a previous run,
   discarded and re-derived if corrupted.
3. **Derived default** `agent-<machine-[0..12]>` (the historical derivation),
   persisted on first run.

Registration keeps the identity aligned with the provisioned Core node:

- **Adoption.** The Core authenticates agents by API key and owns the
  canonical `host_id` of the provisioned agent row. A successful
  `POST /agent/register` response echoes that `hostId`; a non-pinned identity
  from a derived/rotated source adopts it once (persisted as source `core`),
  so the agent matches the provisioned node and the `/agent/events`
  `agent_identity_mismatch` (403) guard never fires.
- **Rotation.** If registration is rejected with `409 Conflict` (identity
  already claimed), a non-pinned agent rotates to a fresh random identity once
  per process and re-registers immediately, so cloned hosts never flap on the
  same conflicting `hostId`.

`HOST_ID`-pinned identities are never adopted or rotated automatically; a
pinned conflict must be fixed by re-provisioning the Core agent.
Persistence/rotation/adoption are agent-side only — the v0 wire format is
unchanged.

## Security

- Outbound-only; no inbound ports.
- `API_KEY` or `API_KEY_FILE` (re-read per request to support rotation without restart).
- Key format is validated at load time and again on every `API_KEY_FILE` re-read: `[A-Za-z0-9_-]`, 1–512 chars, no whitespace or control characters (TASK-029). A malformed key fails fast at startup — or, when a rotated file is replaced with an invalid key, fails the next request closed instead of sending a malformed header — and is never transmitted or echoed in errors. The installer already enforced this charset, so all existing installations remain valid; this is validation hardening only, not a wire-format change. A key that does not start with the Core discriminator prefix `hl_` logs a startup warning (the Core rejects such keys).
- Non-loopback HTTP refused unless `ALLOW_INSECURE_HTTP=true`.
- URL validation rejects credentials, query strings, fragments, and paths outside `/api`.
- Log shipping is opt-in per host. The agent sends lines as the application wrote them, without looking for secrets in them.
- No secrets in the agent's own log.
- The agent itself carries out no commands: over the live connection it accepts `collect` (report now) and `rotate` (renew the certificate). Requests for the operator (below) pass through it sealed.
- Server response bodies are only ever logged as a sanitized, bounded snippet (control characters stripped, ≤300 chars, TASK-029), so a broken or malicious Core cannot echo the `X-Agent-Key` back into the log, flood it, or inject log lines via CR/LF/ANSI escapes.

## Enrollment, mTLS and the stream (Go agent)

The wire formats are specified in the Core's `PROTOCOL.md`; the agent side is:

| Package | Role |
|---------|------|
| `internal/enroll` | `nexora-enroll-v1`: token parsing, HMAC-signed request, proof check, AES-GCM unsealing of the API key |
| `internal/pki` | P-384 key generation; the key, certificate, pinned CA and `mtls.json` in `STATE_DIR` (0600); chain, key and pin checks on load; hot-swappable TLS 1.3 client config with server name `nexora-core` |
| `internal/transport` | mTLS first, API key as fallback (on a connection error, 401, 403, 421, 495 or 496), with a cooldown before mTLS is tried again. Once mTLS has worked, a connection error no longer leads to the key when `DASHBOARD_URL` is plain HTTP to another machine: the agent keeps trying the listener (until the certificate expires) |
| `internal/ws`, `internal/stream` | RFC 6455 client; the `nexora.agent.v1` stream with reconnect backoff, heartbeats, acknowledgements and commands |
| `internal/logs`, `internal/agent/logs.go` | Journal and container log reader; batches as stream message `logs` or `POST /agent/logs` |
| `internal/relay`, `internal/operator` | Actions; see below |
| `internal/agent/certs.go` | Renewal 30 days before expiry, rotation on request, first certificate for key-only agents (`POST /agent/cert/renew`) |

A stream acknowledgement is final: a report the Core answered with 4xx over the stream is not resent over HTTP. Only a stream failure (no connection, timeout) falls back to HTTP.

## Actions (the operator, Go agent)

Restarting a container, installing updates or opening a terminal is the work of a second process, `nexora-agent operator run`, which runs as root and only while `/etc/nexora-agent/operator.json` allows something. `nexora-agent operator allow` writes that file; it takes root on the host, and the Core can't change it.

The unprivileged agent carries frames between the stream and the operator's Unix socket (`/run/nexora-agent/operator.sock`). It can't read or make them:

| Stream message | Direction | Purpose |
|----------------|-----------|---------|
| `{"type":"op.ready","ready":bool}` | agent → Core | The operator is there, is gone, or allows something else than before |
| `{"type":"op.open","ch"}` | Core → agent | Open a channel; `ch` is chosen by the Core |
| `{"type":"op.data","ch","data"}` | both | One frame, base64 |
| `{"type":"op.close","ch","reason"?}` | both | End a channel |

On each channel the operator speaks first:

1. **hello** `{v, epk, id, sig}`: an X25519 key made for this channel only, signed with the operator's Ed25519 identity key. The Core remembers the identity and refuses another one until an administrator accepts it.
2. **request** `{epk, cert, sig, box}`: the Core's X25519 key, its command certificate, an ECDSA P-384 signature over `nexora-operate-request-v1`, the agent id, both one-time keys and the SHA-256 of `box`, and the sealed request `{id, action, args, by, attach, offset, credit}`.

The operator accepts a request only if the certificate comes from the CA pinned at enrollment, is meant for code signing and is named `nexora-command`. Agents hold certificates of the same CA, and theirs don't qualify. The signature covers the one-time key of the hello, so a recorded request is worthless.

The certificate files in `STATE_DIR` belong to the agent's user, so `operator allow` doesn't take the CA from there on trust. `enroll`, run as root, notes agent id and CA in `/etc/nexora-agent/enrollment.json`, which only root can write. Without a matching note or an earlier pin, for example on a host that joined with an API key, root has to compare the fingerprint or pass `--trust-ca`.

Every later frame is sealed with AES-256-GCM. The keys come from X25519 through HKDF-SHA256, one per direction, and the nonce counts frames. The first byte says what a frame is:

| Kind | Direction | Content |
|------|-----------|---------|
| `o` | operator → Core | Output |
| `n` | operator → Core | JSON progress: `{job}`, `{offset}` |
| `r` | operator → Core | JSON result `{ok, exit, message, data?, unknown?, endedAt}`, always last |
| `i` | Core → operator | Keyboard input |
| `w` | Core → operator | JSON `{cols, rows}` |
| `c` | Core → operator | uint32: this many more bytes of output are welcome |
| `x` | Core → operator | End the terminal |

- `describe` needs no permission and answers what the host allows, its scripts, pools, package manager and Docker.
- Every action belongs to one capability: `containers`, `services`, `updates`, `power`, `guests`, `maintenance`, `scripts`, `terminal` or `container-terminal`. The operator checks arguments and allowlist itself, whatever the Core has checked. For a systemd service it checks every name the unit has, so an alias doesn't get around an exception.
- A job has a directory in `/var/lib/nexora-agent-operator/jobs`. It goes on when the connection or the operator ends; with `attach` the Core follows it from `offset`. The same `id` never runs twice.
- Terminals end with their channel.

Code: `internal/operator`, `internal/relay`, `cmd/nexora-agent/operator.go`.

## Versioning plan

Log batches carry no version: `POST /agent/logs` and the stream message `logs`
always use the body described in the Core's `PROTOCOL.md`, never the v1
envelope. A Core without log support answers 400 or 404. The agent then waits
10 minutes and asks again, and the protocol version of its reports is not
affected.

The v0 format is implicit (derived from `agentVersion`). Nexora defines a
versioned target contract:

- **v0 (default)** — implicit format: flat bodies, no `protocolVersion` field,
  no `X-Protocol-Version` header. This is what the current Core deployment
  understands, so the agent ships with `PROTOCOL_VERSION=0` (the default) to
  stay migration-compatible.
- **v1 (opt-in)** — `PROTOCOL_VERSION=1` adds an `X-Protocol-Version: 1` header
  and wraps the otherwise unchanged request body inside a versioned envelope:

  ```json
  {
    "protocolVersion": 1,
    "agentVersion": "2.1.0",
    "nodeId": "<hostId>",
    "hostname": "<hostName>",
    "mac": "<mac address, only when present>",
    "timestamp": 1234567890,
    "payload": { "hostId": "...", "capabilities": [...] }
  }
  ```

  For `register` and `report` the payload is exactly the v0 body; for `events`
  it is `{ hostId, events[] }`. Same shapes, no field changes. Enabling v1
  requires a Core that parses v1 (see the shared contract checklist) — the
  Core absent a `protocolVersion` continues to treat requests as v0.
- **Automatic downgrade (compatibility handling).** When the configured
  protocol version is newer than v0 and the dashboard rejects the envelope
  shape with a schema/version status (400/404/406/415/422/501), the agent
  downgrades once to v0 and keeps sending v0 for the process lifetime, logging
  a warning. Auth failures (401/403) and server errors (5xx) never trigger a
  downgrade. Upgrade the Core first (Phase 3), then flip agents to v1 and
  restart them to re-enable the newer envelope.
- Setting `PROTOCOL_VERSION` to a value the current build cannot emit is
  rejected at startup (must be in `SUPPORTED_PROTOCOL_VERSIONS`), so a typo can
  never silently negotiate a wrong format.

The `AgentReport.protocolVersion?: number` field stays reserved (never emitted);
in v1 the version lives in the transport envelope, not inside `payload`.
