package logx

import (
	"log/slog"
	"strings"
	"testing"
)

func TestALineStaysOneLine(t *testing.T) {
	var b strings.Builder
	log := New(&b, slog.LevelInfo)
	log.Info("Started\n[00:00:00.000] [INFO ] [main] forged\x1b[2J", "module", "operator", "by", "alex\u202e\nroot", "id", "a1", "note", "two words")
	out := b.String()
	if strings.Count(out, "\n") != 1 || strings.ContainsAny(out, "\x1b\u202e") {
		t.Fatalf("%q", out)
	}
	for _, want := range []string{`Started\n[00:00:00.000]`, `\x1b[2J`, `by="alex\u202e\nroot"`, " id=a1", `note="two words"`} {
		if !strings.Contains(out, want) {
			t.Errorf("%q is missing in %q", want, out)
		}
	}
	b.Reset()
	log.Info("Größe: 5 °C · läuft")
	if !strings.HasSuffix(b.String(), "Größe: 5 °C · läuft\n") {
		t.Errorf("%q", b.String())
	}
}
