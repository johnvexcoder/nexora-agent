// Package protocol holds the Core ↔ Agent wire types and versioning.
//
// The agent is outbound-only and pushes JSON over HTTP(S). Two wire formats
// exist:
//
//	v0 (default) implicit format: flat bodies, no protocolVersion field and
//	             no X-Protocol-Version header.
//	v1           the same body wrapped in an envelope with protocolVersion,
//	             agentVersion, nodeId, hostname, mac (optional), timestamp
//	             and payload. Opt-in with PROTOCOL_VERSION=1.
//
// Field names and shapes here must stay byte-compatible with the TypeScript
// agent (src/types/index.ts) so the Core can run both side by side.
package protocol

const (
	V0 = 0
	V1 = 1
	// Default is the version used when PROTOCOL_VERSION is unset.
	Default = V0
)

// Supported lists every version this build can emit, ascending.
var Supported = []int{V0, V1}

// IsSupported reports whether v can be emitted by this build.
func IsSupported(v int) bool {
	for _, s := range Supported {
		if s == v {
			return true
		}
	}
	return false
}

// HostInfo describes the host. Mirrors the TypeScript HostInfo.
type HostInfo struct {
	HostID        string `json:"hostId"`
	HostName      string `json:"hostName"`
	Hostname      string `json:"hostname"`
	MachineID     string `json:"machineId"`
	IP            string `json:"ip"`
	MAC           string `json:"mac"`
	OS            string `json:"os"`
	OSID          string `json:"osId"`
	OSVersion     string `json:"osVersion"`
	Kernel        string `json:"kernel"`
	Arch          string `json:"arch"`
	HostType      string `json:"hostType"`
	Hypervisor    string `json:"hypervisor"`
	Platform      string `json:"platform"`
	Manufacturer  string `json:"manufacturer"`
	Product       string `json:"product"`
	BIOS          string `json:"bios"`
	UptimeSeconds int64  `json:"uptimeSeconds"`
	VMID          string `json:"vmId,omitempty"`
	ParentIP      string `json:"parentIp,omitempty"`
	VirtType      string `json:"virtType,omitempty"`
}

// CapabilityDetail records one probed capability.
type CapabilityDetail struct {
	Capability string `json:"capability"`
	Plugin     string `json:"plugin"`
	Available  bool   `json:"available"`
	ProbedAt   int64  `json:"probedAt"`
}

// PluginData is one plugin's latest collection.
type PluginData struct {
	Plugin      string `json:"plugin"`
	CollectedAt int64  `json:"collectedAt"`
	Data        any    `json:"data"`
}

// Event is a state change detected by a plugin.
type Event struct {
	ID            string `json:"id"`
	Timestamp     int64  `json:"timestamp"`
	Severity      string `json:"severity"`
	Plugin        string `json:"plugin"`
	Resource      string `json:"resource"`
	Message       string `json:"message"`
	PreviousState string `json:"previousState"`
	CurrentState  string `json:"currentState"`
}

// Report is the POST /agent/report body.
type Report struct {
	HostInfo          HostInfo           `json:"hostInfo"`
	Capabilities      []string           `json:"capabilities"`
	CapabilityDetails []CapabilityDetail `json:"capabilityDetails,omitempty"`
	Plugins           []PluginData       `json:"plugins"`
	Events            []Event            `json:"events"`
	ReportedAt        int64              `json:"reportedAt"`
	AgentVersion      string             `json:"agentVersion"`
}

// Registration is the POST /agent/register body.
//
// The Core validates this body with a strict schema, so it carries only the
// fields that schema lists. In particular capabilityDetails is NOT sent here
// (the TypeScript agent sends it and the strict Core schema rejects the whole
// registration with 400); it travels on every report instead.
type Registration struct {
	AgentVersion string   `json:"agentVersion,omitempty"`
	HostID       string   `json:"hostId"`
	HostName     string   `json:"hostName"`
	IP           string   `json:"ip"`
	OS           string   `json:"os,omitempty"`
	OSID         string   `json:"osId,omitempty"`
	Kernel       string   `json:"kernel,omitempty"`
	Arch         string   `json:"arch,omitempty"`
	HostType     string   `json:"hostType,omitempty"`
	Hypervisor   string   `json:"hypervisor,omitempty"`
	Platform     string   `json:"platform,omitempty"`
	Manufacturer string   `json:"manufacturer,omitempty"`
	Product      string   `json:"product,omitempty"`
	MachineID    string   `json:"machineId,omitempty"`
	Capabilities []string `json:"capabilities"`
	Plugins      []string `json:"plugins"`
}

// EventBatch is the POST /agent/events body.
type EventBatch struct {
	HostID string  `json:"hostId"`
	Events []Event `json:"events"`
}

// Envelope wraps a v0 body for protocol v1 and later.
type Envelope struct {
	ProtocolVersion int    `json:"protocolVersion"`
	AgentVersion    string `json:"agentVersion"`
	NodeID          string `json:"nodeId"`
	Hostname        string `json:"hostname"`
	MAC             string `json:"mac,omitempty"`
	Timestamp       int64  `json:"timestamp"`
	Payload         any    `json:"payload"`
}

// Wrap returns payload unchanged for v0, or wrapped in an Envelope for v1+.
func Wrap(version int, agentVersion string, host HostInfo, payload any, timestamp int64) any {
	if version <= V0 {
		return payload
	}
	return Envelope{
		ProtocolVersion: version,
		AgentVersion:    agentVersion,
		NodeID:          host.HostID,
		Hostname:        host.HostName,
		MAC:             host.MAC,
		Timestamp:       timestamp,
		Payload:         payload,
	}
}
