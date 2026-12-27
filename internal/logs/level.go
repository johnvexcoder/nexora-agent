package logs

import "strings"

// levelScan is how much of a line is searched for a level.
const levelScan = 200

var levelWords = map[string]int{
	"emerg": 0, "emergency": 0, "panic": 0,
	"alert": 1,
	"crit":  2, "critical": 2, "fatal": 2,
	"err": 3, "error": 3, "eror": 3, "severe": 3,
	"warn": 4, "warning": 4, "wrn": 4,
	"notice": 5,
	"info":   6, "inf": 6, "information": 6, "log": 6,
	"debug": 7, "dbg": 7, "trace": 7, "verbose": 7, "trc": 7,
}

var pinoLevels = map[string]int{"10": 7, "20": 7, "30": 6, "40": 4, "50": 3, "60": 2}

// DetectLevel reads the severity a program wrote into its own line, for
// sources that carry none (stdout). It accepts key/value and JSON fields
// (level=warn, "severity":"ERROR"), words marked as a level ([error],
// ERROR, warn:) and klog prefixes (E0912 …). Prose that merely mentions an
// error doesn't count.
func DetectLevel(msg string, fallback int) int {
	s := msg
	if len(s) > levelScan {
		s = s[:levelScan]
	}
	if len(s) >= 5 && strings.IndexByte("IWEF", s[0]) >= 0 && digits(s[1:5]) {
		return map[byte]int{'I': 6, 'W': 4, 'E': 3, 'F': 2}[s[0]]
	}
	if lvl, ok := levelField(s); ok {
		return lvl
	}
	for i := 0; i < len(s); {
		if !letter(s[i]) {
			i++
			continue
		}
		start := i
		for i < len(s) && letter(s[i]) {
			i++
		}
		word := s[start:i]
		lvl, ok := levelWords[strings.ToLower(word)]
		if !ok || start > 0 && partOfName(s[start-1]) {
			continue
		}
		next := byte(' ')
		if i < len(s) {
			next = s[i]
		}
		bracketed := start > 0 && (s[start-1] == '[' && next == ']' || s[start-1] == '<' && next == '>' || s[start-1] == '(' && next == ')')
		upper := word == strings.ToUpper(word) && len(word) >= 3 && !partOfName(next)
		// "error: …" and "warning: …" at the very start, as command-line tools print
		leading := start == 0 && next == ':'
		if bracketed || upper || leading {
			return lvl
		}
	}
	return fallback
}

// levelField finds level=… , "level":"…" and their usual spellings.
func levelField(s string) (int, bool) {
	for _, key := range [...]string{"level", "severity", "lvl", "loglevel"} {
		for from := 0; ; {
			at := indexFold(s[from:], key)
			if at < 0 {
				break
			}
			at += from
			from = at + len(key)
			if at > 0 && (letter(s[at-1]) || s[at-1] == '_') {
				continue
			}
			rest := strings.TrimLeft(strings.TrimPrefix(s[from:], `"`), " ")
			if rest == "" || rest[0] != '=' && rest[0] != ':' {
				continue
			}
			rest = strings.TrimLeft(rest[1:], ` "'`)
			end := 0
			for end < len(rest) && (letter(rest[end]) || rest[end] >= '0' && rest[end] <= '9') {
				end++
			}
			if lvl, ok := levelWords[strings.ToLower(rest[:end])]; ok {
				return lvl, true
			}
			if lvl, ok := pinoLevels[rest[:end]]; ok {
				return lvl, true
			}
		}
	}
	return 0, false
}

func indexFold(s, lower string) int {
	for i := 0; i+len(lower) <= len(s); i++ {
		if strings.EqualFold(s[i:i+len(lower)], lower) {
			return i
		}
	}
	return -1
}

func letter(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }

// partOfName spots words inside identifiers and paths: ERROR_CODE, /var/log.
func partOfName(c byte) bool {
	return letter(c) || c >= '0' && c <= '9' || c == '_' || c == '-' || c == '/' || c == '.'
}

func digits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}
