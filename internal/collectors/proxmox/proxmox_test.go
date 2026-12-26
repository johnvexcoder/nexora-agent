package proxmox

import (
	"context"
	"testing"
)

func TestParseZpool(t *testing.T) {
	pools := ParseZpoolList("rpool\t498216206336\t123456789012\t12\t24\tONLINE\ntank\t4000000000000\t3800000000000\t40\t95\tDEGRADED\nbad line\n")
	if len(pools) != 2 {
		t.Fatalf("%+v", pools)
	}
	if p := pools[0]; p.Name != "rpool" || p.SizeGb != 498.22 || p.UsedGb != 123.46 || p.FragPercent != 12 || p.CapacityPercent != 24 || p.Health != "ONLINE" {
		t.Fatalf("%+v", p)
	}
	status := `  pool: tank
 state: DEGRADED
config:

	NAME        STATE     READ WRITE CKSUM
	tank        DEGRADED     0     0     0
	  mirror-0  DEGRADED     0     0     0
	    sda     ONLINE       0     0     3
	    sdb     FAULTED      2     1     0  too many errors

errors: 1 data errors, use '-v' for a list
`
	if n := ParseZpoolErrors(status); n != 7 {
		t.Fatalf("errors %d", n)
	}
	if n := ParseZpoolErrors("errors: No known data errors\n"); n != 0 {
		t.Fatalf("clean %d", n)
	}
}

func TestParseCeph(t *testing.T) {
	c := ParseCeph(`{"health":{"status":"HEALTH_WARN"},"osdmap":{"num_osds":6},"pgmap":{"pgs_by_state":[{"state_name":"active+clean","count":120},{"state_name":"active+degraded","count":8}]}}`)
	if !c.Active || c.Health != "HEALTH_WARN" || c.OSDCount != 6 || c.PGStatus != "120 active+clean, 8 active+degraded" {
		t.Fatalf("%+v", c)
	}
	// Older releases nest the OSD map.
	if c := ParseCeph(`{"health":{"status":"HEALTH_OK"},"osdmap":{"osdmap":{"num_osds":3}}}`); c.OSDCount != 3 || c.PGStatus != "unknown" {
		t.Fatalf("%+v", c)
	}
	if c := ParseCeph("not json"); c.Active || c.Health != "parse_error" {
		t.Fatalf("%+v", c)
	}
}

func TestParseUPS(t *testing.T) {
	u := ParseUPS("battery.charge: 87\nbattery.runtime: 1520\ndevice.model: Back-UPS ES 700G\nups.load: 23\nups.status: OL CHRG\n")
	if !u.Connected || u.Model != "Back-UPS ES 700G" || u.Status != "OL CHRG" || u.BatteryPercent != 87 || u.LoadPercent != 23 || u.RuntimeSec != 1520 {
		t.Fatalf("%+v", u)
	}
}

func TestEventsTransitionBothWays(t *testing.T) {
	p := New()
	hot := 85.0
	p.last = &sample{cpu: &hot, fans: []Fan{{"it87/fan1", 1200}}, zfs: []Pool{{Name: "tank", Health: "ONLINE"}}, ups: UPS{Connected: true, Status: "OL", BatteryPercent: 100}}
	if ev, _ := p.CheckEvents(context.Background()); len(ev) != 0 {
		t.Fatalf("first sight %+v", ev)
	}
	cool := 50.0
	p.last = &sample{cpu: &cool, fans: []Fan{{"it87/fan1", 0}}, zfs: []Pool{{Name: "tank", Health: "DEGRADED", Errors: 2}}, ups: UPS{Connected: true, Status: "OB DISCHRG", BatteryPercent: 20}}
	ev, _ := p.CheckEvents(context.Background())
	got := map[string]string{}
	for _, e := range ev {
		got[e.Resource] = e.CurrentState
	}
	want := map[string]string{"node_cpu_temp": "normal", "fan:it87/fan1": "stopped", "zfs:tank": "DEGRADED", "zfs_errors:tank": "errors", "ups_battery": "low", "ups_status": "OB DISCHRG"}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: %q want %q (all %v)", k, got[k], v, got)
		}
	}
}
