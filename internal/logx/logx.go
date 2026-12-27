// Package logx is a compact slog handler producing the same line format as
// the TypeScript agent: "[HH:MM:SS.mmm] [LEVEL] [module] message key=value".
package logx

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// Handler writes one human-readable line per record.
type Handler struct {
	mu    *sync.Mutex
	w     io.Writer
	level slog.Leveler
	attrs []slog.Attr
}

// New returns a logger writing to w at level.
func New(w io.Writer, level slog.Leveler) *slog.Logger {
	return slog.New(&Handler{mu: &sync.Mutex{}, w: w, level: level})
}

func (h *Handler) Enabled(_ context.Context, l slog.Level) bool { return l >= h.level.Level() }

func (h *Handler) WithAttrs(as []slog.Attr) slog.Handler {
	n := *h
	n.attrs = append(append([]slog.Attr(nil), h.attrs...), as...)
	return &n
}

func (h *Handler) WithGroup(string) slog.Handler { return h }

// oneLine writes line breaks, terminal escapes and invisible characters out.
// Names and messages from elsewhere end up in these lines, and must neither
// forge a line of their own nor steer the terminal of whoever reads them.
func oneLine(s string) string {
	if !strings.ContainsFunc(s, unprintable) && utf8.ValidString(s) {
		return s
	}
	var b strings.Builder
	for _, r := range s {
		if unprintable(r) {
			q := strconv.QuoteRune(r)
			b.WriteString(q[1 : len(q)-1])
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func unprintable(r rune) bool { return !strconv.IsPrint(r) }

func (h *Handler) Handle(_ context.Context, r slog.Record) error {
	module := "agent"
	var extra []string
	add := func(a slog.Attr) bool {
		if a.Key == "module" {
			module = a.Value.String()
			return true
		}
		v := a.Value.String()
		if v == "" || strings.ContainsFunc(v, func(r rune) bool { return r == ' ' || r == '"' || !strconv.IsPrint(r) }) {
			v = strconv.Quote(v)
		}
		extra = append(extra, a.Key+"="+v)
		return true
	}
	for _, a := range h.attrs {
		add(a)
	}
	r.Attrs(add)

	lvl := r.Level.String()
	if r.Level == slog.LevelWarn {
		lvl = "WARN"
	}
	var b strings.Builder
	t := r.Time
	if t.IsZero() {
		t = time.Now()
	}
	fmt.Fprintf(&b, "[%s] [%-5s] [%s] %s", t.UTC().Format("15:04:05.000"), lvl, module, oneLine(r.Message))
	if len(extra) > 0 {
		b.WriteByte(' ')
		b.WriteString(strings.Join(extra, " "))
	}
	b.WriteByte('\n')
	h.mu.Lock()
	defer h.mu.Unlock()
	_, err := io.WriteString(h.w, b.String())
	return err
}
