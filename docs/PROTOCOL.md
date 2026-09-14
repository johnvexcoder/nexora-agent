# Nexora Agent — Protocol

Status: active (versioned migration defined in the Nexora workspace spec)
Source of truth: `nexora-workspace/docs/CORE-AGENT-PROTOCOL.md`

## What the Agent sends

The Agent is strictly outbound. It talks to exactly three endpoints under
`DASHBOARD_URL` (which must end in `/api`):

1. `POST /agent/register` — host identity + `capabilities[]` + enabled plugin ids.
2. `POST /agent/report` — telemetry. Full `AgentReport` on first boot, delta reports (only freshly collected `PluginData[]`) afterwards.
3. `POST /agent/events` — `{ hostId, events[] }` batches.

Every request carries:

```
X-Agent-Key: hl_{...}      # required auth, matches Core agents.api_key_hash
X-Agent-Version: 2.0.0     # agent software version (duplicated with agentVersion in report body)
```

There is currently **no numeric `protocolVersion`** — this is the v0 implicit format.

### Report envelope (`AgentReport`, `src/types/index.ts`)

```ts
{
  hostInfo: HostInfo;          // hostId, hostName, ip, os, kernel, arch, hostType, machineId, ...
  capabilities: Capability[];  // what data is available, capability-based
  plugins: PluginData[];       // { plugin, collectedAt, data: Record<string, unknown> }
  events: AgentEvent[];        // usually [] on the report; events flush via /agent/events
  reportedAt: number;
  agentVersion: string;        // "2.0.0", duplicated in X-Agent-Version header
}
```

### Capability model

Plugins publish capabilities. The Core requests data by capability, never by
plugin, which decouples Core's data model from the Agent's internal plugin
layout. See `src/types/index.ts` for the authoritative `Capability` union:
`cpu`, `memory`, `swap`, `filesystem`, `processes`, `packages`, `services`,
`system_info`, `containers`, `images`, `compose_projects`, `node_telemetry`,
`node_events`, `hardware_inventory`, `zfs_health`, `ceph_health`,
`temperature`, `fan`, `voltage`, `disk_health`, `network_interfaces`,
`gateway`, `dns`, `public_ip`, `latency`, `packet_loss`.

### Null semantics

Plugins represent a missing sensor as `null` or omit the field entirely. A
missing capability is distinct from a zero-valued metric. Plugins never
fabricate data; unaffordable/absent hardware downgrades capability rather than
inventing readings.

## Delivery guarantees

- Delta reporting: only freshly collected plugin data is transmitted; the Core merges deltas.
- Durable event queue: `STATE_DIR/pending-events.json`, atomic tmp+rename, mode `0600`, capped at 500 events; events are removed only after a 2xx `/agent/events` response.
- Exponential backoff with jitter (1 s → max 300 s, cap 10 failures) for reports and events.
- Failed registration is retried on the next report cycle.
- Health state persisted to `STATE_DIR/health.json`; `healthcheck.ts` fails when stale.

## Security

- Outbound-only; no inbound ports.
- `API_KEY` or `API_KEY_FILE` (re-read per request to support rotation without restart).
- Non-loopback HTTP refused unless `ALLOW_INSECURE_HTTP=true`.
- URL validation rejects credentials, query strings, fragments, and paths outside `/api`.
- No secrets in logs. No inbound command execution.

## Versioning plan

The v0 format is implicit (derived from `agentVersion`). Nexora defines a
versioned target contract:

- **v1** adds `protocolVersion: 1` to the envelope plus an `X-Protocol-Version: 1` header, and nests the existing body fields inside a `payload` object. Same shapes, no field changes.
- Adoption is incremental and backward-compatible: the Core accepts v0 for at least one major release after v1 ships, and must not break on requests without a `protocolVersion`.
- `AgentReport.protocolVersion?: number` is reserved in the type system (see `src/types/index.ts`). Sending it is a separate, later shipping step so existing Core deployments are untouched.

See `docs/CURRENT-AGENT-ARCHITECTURE.md` §5, §9, §12 for the audit notes that
motivate this contract.