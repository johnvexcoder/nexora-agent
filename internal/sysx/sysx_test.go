package sysx

import (
	"encoding/json"
	"math"
	"testing"
)

func TestRoundMatchesJavaScript(t *testing.T) {
	cases := []struct {
		in   float64
		d    int
		want float64
	}{
		{2.5, 0, 3}, {-2.5, 0, -2}, {1.005, 2, 1}, // JS: Math.round(100.49999999999999) = 100
		{-0.0001, 1, 0}, {42.25, 1, 42.3}, {math.NaN(), 1, 0},
	}
	for _, c := range cases {
		got := Round(c.in, c.d)
		if got != c.want || (got == 0 && math.Signbit(got)) {
			t.Errorf("Round(%v,%d)=%v want %v", c.in, c.d, got, c.want)
		}
	}
}

func TestUnescape(t *testing.T) {
	if got := Unescape(`/mnt/my\040disk\011x`); got != "/mnt/my disk\tx" {
		t.Fatalf("got %q", got)
	}
	if got := Unescape(`/trailing\04`); got != `/trailing\04` {
		t.Fatalf("short escape must be kept: %q", got)
	}
}

func TestNodeArch(t *testing.T) {
	for in, want := range map[string]string{"amd64": "x64", "386": "ia32", "arm64": "arm64", "ppc64le": "ppc64", "mipsle": "mipsel", "riscv64": "riscv64"} {
		if got := NodeArch(in); got != want {
			t.Errorf("%s → %s want %s", in, got, want)
		}
	}
}

func TestParseRoutesPicksLowestMetricGateway(t *testing.T) {
	routes := "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n" +
		"wlp59s0\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\n" +
		"enp0s31f6\t00000000\t0100000A\t0003\t0\t0\t100\t00000000\t0\t0\t0\n" +
		"enp0s31f6\t0000000A\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n"
	r := parseRoutes(routes)
	if r.Gateway != "10.0.0.1" || r.Iface != "enp0s31f6" {
		t.Fatalf("%+v", r)
	}
	if r := parseRoutes("Iface\tDestination\n"); r.Gateway != "" {
		t.Fatalf("no default route: %+v", r)
	}
}

func TestObjectKeepsOrder(t *testing.T) {
	var o Object
	o.Set("z", 1)
	o.Set("a", []int{})
	o.Set("m", nil)
	b, _ := json.Marshal(o)
	if string(b) != `{"z":1,"a":[],"m":null}` {
		t.Fatalf("%s", b)
	}
	kv, err := DecodeOrdered([]byte(`{"b":1,"a":{"x":2}}`))
	if err != nil || len(kv) != 2 || kv[0].Key != "b" || kv[1].Key != "a" {
		t.Fatalf("%v %v", kv, err)
	}
}
