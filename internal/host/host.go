// Package host detects the host's identity, OS, virtualisation and network
// facts that go into every report's hostInfo.
package host

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"math"
	"os"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/johnvexcoder/nexora-agent/internal/hostfs"
	"github.com/johnvexcoder/nexora-agent/internal/protocol"
	"github.com/johnvexcoder/nexora-agent/internal/sysx"
)

// Detect builds HostInfo. nodeID is the resolved identity; hostName
// overrides the display name when set (HOST_NAME).
func Detect(ctx context.Context, nodeID, hostName string) protocol.HostInfo {
	hn, _ := os.Hostname()
	if hostName == "" {
		hostName = hn
	}
	rel := sysx.OSRelease()
	kernel := Kernel()
	name := rel["NAME"]
	if name == "" {
		name = "Linux"
	}
	ver := rel["VERSION_ID"]
	if ver == "" {
		ver = kernel
	}
	virt := detectVirt(ctx)
	dmi := readDMI()
	hostType := classify(virt, dmi)

	ip, mac := primaryAddress()
	info := protocol.HostInfo{
		HostID:        nodeID,
		HostName:      hostName,
		Hostname:      hn,
		MachineID:     MachineID(),
		IP:            ip,
		MAC:           mac,
		OS:            name + " " + ver,
		OSID:          strings.ToLower(rel["ID"]),
		OSVersion:     ver,
		Kernel:        kernel,
		Arch:          sysx.NodeArch(runtime.GOARCH),
		HostType:      hostType,
		Hypervisor:    hypervisor(virt, dmi),
		Platform:      platform(dmi),
		Manufacturer:  first(dmi.boardVendor, dmi.sysVendor),
		Product:       first(dmi.boardName, dmi.productName),
		BIOS:          dmi.biosVersion,
		UptimeSeconds: UptimeSeconds(),
		VMID:          vmID(),
		ParentIP:      sysx.DefaultRoute().Gateway,
	}
	if virt != "none" {
		info.VirtType = virt
	}
	return info
}

// Kernel returns the running kernel release (uname -r).
func Kernel() string {
	if k := hostfs.ReadString("/proc/sys/kernel/osrelease"); k != "" {
		return k
	}
	return strings.TrimSpace(readFile("/proc/sys/kernel/osrelease"))
}

// UptimeSeconds is the host's uptime, floored.
func UptimeSeconds() int64 {
	f := strings.Fields(hostfs.ReadString("/proc/uptime"))
	if len(f) == 0 {
		return 0
	}
	v, ok := sysx.Number(f[0])
	if !ok {
		return 0
	}
	return int64(math.Floor(v))
}

// MachineID is the stable host fingerprint, computed exactly like the
// Node.js agent so the derived node identity matches on the same host:
// sha256("<machine-id|no-id>:<hostname>:<mac>")[:32].
func MachineID() string {
	id := hostfs.ReadString("/etc/machine-id")
	if id == "" {
		id = hostfs.ReadString("/var/lib/dbus/machine-id")
	}
	if id == "" {
		id = "no-id"
	}
	hn, _ := os.Hostname()
	sum := sha256.Sum256([]byte(id + ":" + hn + ":" + fingerprintMAC()))
	return hex.EncodeToString(sum[:])[:32]
}

// fingerprintMAC follows the Node.js agent: the first up interface (ifindex
// order) that isn't loopback, docker0, br-* or veth* and has a real MAC.
func fingerprintMAC() string {
	for _, it := range sysx.Interfaces() {
		if sysx.Virtual(it.Name) {
			continue
		}
		if it.MAC != "" {
			return it.MAC
		}
	}
	return ""
}

// primaryAddress picks the LAN IPv4 and MAC: the default-route interface
// first, then the first ordinary interface with an IPv4 address.
func primaryAddress() (string, string) {
	ifs := sysx.Interfaces()
	mac := fingerprintMAC()
	if r := sysx.DefaultRoute(); r.Iface != "" {
		for _, it := range ifs {
			if it.Name == r.Iface && len(it.IPv4) > 0 {
				if it.MAC != "" {
					mac = it.MAC
				}
				return it.IPv4[0], mac
			}
		}
	}
	for _, it := range ifs {
		if sysx.Virtual(it.Name) || strings.HasPrefix(it.Name, "pan") {
			continue
		}
		if len(it.IPv4) > 0 {
			return it.IPv4[0], mac
		}
	}
	return "127.0.0.1", mac
}

type dmiInfo struct {
	boardVendor, boardName, sysVendor, productName, biosVersion, chassisType string
}

func readDMI() dmiInfo {
	r := func(f string) string { return hostfs.ReadString("/sys/class/dmi/id/" + f) }
	return dmiInfo{
		boardVendor: r("board_vendor"),
		boardName:   r("board_name"),
		sysVendor:   r("sys_vendor"),
		productName: r("product_name"),
		biosVersion: r("bios_version"),
		chassisType: r("chassis_type"),
	}
}

// detectVirt returns systemd-detect-virt's answer ("none" on bare metal; it
// exits 1 in that case, which the Node.js agent mistook for a failure), or
// a best guess when the tool isn't installed (Alpine, Void, Gentoo).
func detectVirt(ctx context.Context) string {
	if sysx.Has("systemd-detect-virt") {
		res := sysx.Run(ctx, 5*time.Second, "systemd-detect-virt")
		if res.Err == nil && res.Stdout != "" {
			return strings.Fields(res.Stdout)[0]
		}
	}
	if exists("/.dockerenv") {
		return "docker"
	}
	if exists("/run/.containerenv") {
		return "podman"
	}
	cg := hostfs.ReadString("/proc/1/cgroup")
	switch {
	case strings.Contains(cg, "lxc"):
		return "lxc"
	case strings.Contains(cg, "docker"):
		return "docker"
	}
	if strings.Contains(hostfs.ReadString("/proc/cpuinfo"), " hypervisor") {
		vendor := strings.ToLower(hostfs.ReadString("/sys/class/dmi/id/sys_vendor"))
		switch {
		case strings.Contains(vendor, "qemu"):
			return "kvm"
		case strings.Contains(vendor, "vmware"):
			return "vmware"
		case strings.Contains(vendor, "microsoft"):
			return "microsoft"
		case strings.Contains(vendor, "innotek"):
			return "oracle"
		case strings.Contains(vendor, "xen"):
			return "xen"
		}
		return "vm-other"
	}
	return "none"
}

var vmVirt = map[string]bool{
	"kvm": true, "qemu": true, "oracle": true, "vmware": true, "microsoft": true, "xen": true,
	"bochs": true, "parallels": true, "bhyve": true, "amazon": true, "google": true, "zvm": true,
	"uml": true, "acrn": true, "powervm": true, "apple": true, "sre": true, "qnx": true, "vm-other": true,
	"hyperv": true, "virtualbox": true,
}

var containerVirt = map[string]bool{
	"lxc": true, "lxc-libvirt": true, "openvz": true, "docker": true, "podman": true,
	"systemd-nspawn": true, "rkt": true, "wsl": true, "proot": true, "pouch": true,
}

func isPVE() bool {
	return exists("/etc/pve") || exists("/var/lib/pve-manager") || exists("/usr/bin/pveversion")
}

func classify(virt string, d dmiInfo) string {
	if exists("/.dockerenv") || exists("/run/.containerenv") {
		return "container"
	}
	cg := hostfs.ReadString("/proc/1/cgroup")
	if strings.Contains(cg, "docker") || strings.Contains(cg, "kubepods") || strings.Contains(cg, "lxc") {
		return "container"
	}
	switch {
	case containerVirt[virt]:
		return "container"
	case vmVirt[virt]:
		return "vm"
	}
	if isPVE() {
		return "hypervisor"
	}
	p := strings.ToLower(d.productName + " " + d.sysVendor)
	for _, s := range []string{"kvm", "qemu", "vmware", "virtualbox", "hyper-v", "openstack", "virtual machine", "bochs"} {
		if strings.Contains(p, s) {
			return "vm"
		}
	}
	return "bare-metal"
}

func hypervisor(virt string, d dmiInfo) string {
	if virt != "" && virt != "none" {
		return virt
	}
	if exists("/etc/pve") {
		return "proxmox"
	}
	p := strings.ToLower(d.productName + " " + d.sysVendor)
	switch {
	case strings.Contains(p, "proxmox"):
		return "proxmox"
	case strings.Contains(p, "vmware"):
		return "vmware"
	case strings.Contains(p, "kvm"), strings.Contains(p, "qemu"):
		return "kvm"
	}
	return ""
}

func platform(d dmiInfo) string {
	if strings.Contains(strings.ToLower(hostfs.ReadString("/sys/firmware/devicetree/base/model")), "raspberry") {
		return "raspberry-pi"
	}
	p := strings.ToLower(d.productName)
	switch {
	case strings.Contains(p, "laptop"), strings.Contains(p, "notebook"):
		return "laptop"
	case strings.Contains(p, "virtualbox"):
		return "virtualbox"
	}
	// SMBIOS chassis types: 8 portable, 9 laptop, 10 notebook, 14 sub-notebook,
	// 31 convertible, 32 detachable.
	switch d.chassisType {
	case "8", "9", "10", "14", "31", "32":
		return "laptop"
	}
	return "server"
}

var digits = regexp.MustCompile(`^\d+$`)

// vmID looks for a VM identifier exposed by the hypervisor. Unlike the
// Node.js agent it never writes to the QEMU guest-agent channel.
func vmID() string {
	for _, d := range sysx.ReadDirNames("/sys/bus/virtio/devices") {
		if strings.HasPrefix(d, "virtio") {
			if s := hostfs.ReadString("/sys/bus/virtio/devices/" + d + "/serial"); digits.MatchString(s) {
				return s
			}
		}
	}
	for _, p := range []string{"/etc/pve/.vmid", "/sys/class/dmi/id/product_serial", "/proc/device-tree/vmid", "/proc/device-tree/vm-id", "/sys/class/dmi/id/chassis_asset_tag"} {
		if s := strings.Trim(hostfs.ReadString(p), "\x00"); digits.MatchString(s) {
			return s
		}
	}
	return ""
}

func exists(p string) bool {
	_, err := os.Stat(p)
	return err == nil || hostfs.Exists(p)
}

func readFile(p string) string {
	b, _ := os.ReadFile(p)
	return string(b)
}

func first(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
