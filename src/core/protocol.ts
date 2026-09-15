import pkg from '../../package.json' with { type: 'json' };

/**
 * Core ↔ Agent protocol versioning.
 *
 * The agent is strictly outbound and pushes JSON to the Core over HTTP(S).
 * The wire format is versioned; see the shared contract
 * (`nexora-workspace/docs/CORE-AGENT-PROTOCOL.md`) and `docs/PROTOCOL.md`:
 *
 *   v0 (default) — implicit format. Flat bodies, no `protocolVersion` field,
 *                  no `X-Protocol-Version` header. This is what the current
 *                  Core deployment understands.
 *   v1           — explicit envelope: top-level `protocolVersion`,
 *                  `agentVersion`, `nodeId`, `hostname`, `mac` (optional),
 *                  `timestamp`, with the old request body moved into
 *                  `payload`. Opt-in via PROTOCOL_VERSION=1 once the Core
 *                  can parse v1.
 *
 * The default stays v0 so a normal install keeps speaking the implicit
 * format the current Core expects (backward compatible during migration).
 */
export const PROTOCOL_V0 = 0;
export const PROTOCOL_V1 = 1;

/** Every protocol version this agent build can emit on the wire. */
export const SUPPORTED_PROTOCOL_VERSIONS: readonly number[] = [PROTOCOL_V0, PROTOCOL_V1];

/** Version used when PROTOCOL_VERSION is unset. */
export const DEFAULT_PROTOCOL_VERSION = PROTOCOL_V0;

/**
 * Agent software version. Single source — mirrored by `package.json`, which
 * is shipped next to `dist/` in every supported deployment (systemd install,
 * Docker image, dev checkout).
 */
export const AGENT_VERSION = pkg.version;

export function isSupportedProtocolVersion(version: number): boolean {
  return SUPPORTED_PROTOCOL_VERSIONS.includes(version);
}