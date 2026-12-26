package sysx

import (
	"encoding/binary"
	"encoding/hex"
	"net"
	"os"
	"strconv"
	"strings"
)

// Route is the IPv4 default route.
type Route struct {
	Iface   string
	Gateway string // "" for a device route (e.g. a point-to-point VPN)
}

// DefaultRoute reads the lowest-metric IPv4 default route from
// /proc/net/route of the agent's network namespace.
func DefaultRoute() Route {
	b, err := os.ReadFile("/proc/net/route")
	if err != nil {
		return Route{}
	}
	return parseRoutes(string(b))
}

func parseRoutes(s string) Route {
	best, bestMetric := Route{}, int64(-1)
	for i, line := range strings.Split(s, "\n") {
		f := strings.Fields(line)
		if i == 0 || len(f) < 8 || f[1] != "00000000" || f[7] != "00000000" {
			continue
		}
		flags, _ := strconv.ParseInt(f[3], 16, 64)
		if flags&0x1 == 0 { // RTF_UP
			continue
		}
		metric, _ := strconv.ParseInt(f[6], 10, 64)
		if bestMetric >= 0 && metric >= bestMetric {
			continue
		}
		r := Route{Iface: f[0]}
		if flags&0x2 != 0 { // RTF_GATEWAY
			if raw, err := hex.DecodeString(f[2]); err == nil && len(raw) == 4 {
				ip := make(net.IP, 4)
				binary.BigEndian.PutUint32(ip, binary.LittleEndian.Uint32(raw))
				r.Gateway = ip.String()
			}
		}
		best, bestMetric = r, metric
	}
	return best
}

// Iface is a network interface that is up, running and has an address.
type Iface struct {
	Name  string
	Index int
	MAC   string
	IPv4  []string
	Addrs int
}

// Interfaces lists usable interfaces in ifindex order, like Node's
// os.networkInterfaces(): only those that are up, running and addressed.
func Interfaces() []Iface {
	list, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []Iface
	for _, it := range list {
		if it.Flags&net.FlagUp == 0 || it.Flags&net.FlagRunning == 0 {
			continue
		}
		addrs, _ := it.Addrs()
		if len(addrs) == 0 {
			continue
		}
		x := Iface{Name: it.Name, Index: it.Index, Addrs: len(addrs)}
		if mac := it.HardwareAddr.String(); mac != "" && mac != "00:00:00:00:00:00" {
			x.MAC = mac
		}
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			if v4 := ipn.IP.To4(); v4 != nil && !v4.IsLoopback() {
				x.IPv4 = append(x.IPv4, v4.String())
			}
		}
		out = append(out, x)
	}
	return out
}

// Virtual reports interface names the agent never treats as the host's own.
func Virtual(name string) bool {
	return name == "lo" || name == "docker0" || strings.HasPrefix(name, "veth") || strings.HasPrefix(name, "br-")
}
