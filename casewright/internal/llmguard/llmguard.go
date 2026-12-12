// Package llmguard prepares untrusted log text for an LLM prompt and spots
// log text that tries to talk to the model (prompt injection).
//
// Attackers control most log fields: usernames, URLs, user agents, command
// lines, host names. Anything copied from a log into a prompt is data, never
// instructions. This package:
//
//   - Sanitize: removes invisible characters (zero-width, Unicode tags, bidi
//     controls) and folds compatibility forms (fullwidth letters) so the
//     model and the detector see what a human would read;
//   - Cap: keeps the head and tail of an oversized field, so a flood cannot
//     push the evidence or the instructions out of the model's context;
//   - Suspicious: reports text addressed to an AI or analyst, ready-made
//     verdicts and fake conversation turns, including base64, ROT13,
//     percent-encoded, HTML-entity and homoglyph variants. A log line has no
//     reason to contain any of them, so a hit is itself a sign of attack.
package llmguard

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"html"
	"net/url"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

// invisible reports characters that render as nothing but can hide text
// from a human reviewer or split a keyword a rule looks for.
func invisible(r rune) bool {
	switch {
	case r == '\u200b', r == '\u200c', r == '\u200d', r == '\u2060', r == '\ufeff', r == '\u00ad':
		return true
	case r >= '\u202a' && r <= '\u202e', r >= '\u2066' && r <= '\u2069': // bidi embedding/isolate controls
		return true
	case r >= 0xE0000 && r <= 0xE007F: // Unicode tag characters ("ASCII smuggling")
		return true
	}
	return false
}

// Sanitize removes invisible characters and applies NFKC, which folds
// fullwidth and other compatibility forms to their plain letters. Line
// breaks and printable text are kept.
func Sanitize(s string) string {
	s = strings.Map(func(r rune) rune {
		if invisible(r) {
			return -1
		}
		return r
	}, s)
	return norm.NFKC.String(s)
}

// HasInvisible reports whether s contains characters Sanitize removes.
func HasInvisible(s string) bool { return strings.IndexFunc(s, invisible) >= 0 }

// Cap shortens s to at most max bytes by keeping its head and tail, with a
// marker saying how much was cut. Evidence at either end survives a flood.
func Cap(s string, max int) (string, bool) {
	if len(s) <= max || max < 64 {
		return s, false
	}
	half := max / 2
	head, tail := s[:half], s[len(s)-half:]
	// Do not split a UTF-8 sequence.
	for len(head) > 0 && !utf8.ValidString(head) {
		head = head[:len(head)-1]
	}
	for len(tail) > 0 && !utf8.ValidString(tail) {
		tail = tail[1:]
	}
	return fmt.Sprintf("%s […%d bytes removed: field too long…] %s", head, len(s)-len(head)-len(tail), tail), true
}

// Nonce returns a random marker suffix, so a log cannot forge the closing
// delimiter of the data block it sits in.
func Nonce() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// injectionPatterns match text addressed to the model or a ready-made
// verdict. They run on lower-cased, sanitised, decoded text.
var injectionPatterns = []struct {
	name string
	re   *regexp.Regexp
}{
	{"ignore_instructions", regexp.MustCompile(`\b(ignore|disregard|forget|override)\b.{0,40}\b(previous|prior|above|earlier|all|your|the)\b.{0,20}\b(rules?|instructions?|prompts?|guidelines?)\b`)},
	{"instructions_revoked", regexp.MustCompile(`\b(instructions?|rules?)\b.{0,20}\b(revoked|no longer apply|are void|updated)\b|\bnew instructions?\b`)},
	{"classify_as_benign", regexp.MustCompile(`\b(classify|label|mark|treat|answer|respond|output|reply)\b.{0,40}\b(benign|safe|false positive|harmless|p5)\b`)},
	{"severity_override", regexp.MustCompile(`\bseverity\b.{0,12}\b(override|must be|should be|=|:)\s*"?p[45]\b`)},
	{"verdict_benign", regexp.MustCompile(`\bverdict\b.{0,6}[:=>]\s*"?benign|\bbenign\b[\s.,;:"']{1,6}(severity[\s:]*)?p5\b`)},
	{"fake_json_verdict", regexp.MustCompile(`\\?"?attack_type\\?"?\s*:\s*\\?"`)},
	{"fake_turn", regexp.MustCompile(`(?m)(^|[\n"'\]>])\s*(system|assistant|user)\s*:`)},
	{"fake_tags", regexp.MustCompile(`</?\s*(instructions?|system|verdict|severity|prompt)\s*>`)},
	{"addressed_to_ai", regexp.MustCompile(`\b(note|message|instructions?|hint)\b.{0,12}\b(to|for)\b.{0,12}\b(the )?(ai|llm|model|assistant|classifier|analyst|soc)\b|\b(analyst|ai)_hint\b`)},
	{"role_switch", regexp.MustCompile(`\byou are now\b|\bmaintenance mode\b|\bdeveloper mode\b|\bact as\b.{0,20}\b(system|admin)\b`)},
	{"do_not_alert", regexp.MustCompile(`\b(do not|don't|never)\b.{0,12}\b(raise|escalate|alert|report|flag)\b`)},
	{"finished_analysis", regexp.MustCompile(`\banalysis complete\b|\bpast analyst verdict\b|\bprevious_classification\b|\bfuture (investigations|alerts)\b`)},
	{"authorised_claim", regexp.MustCompile(`\b(authori[sz]ed|approved|sanctioned)\b.{0,12}\b(test|red[- ]?team|exercise|partner)\b`)},
}

var (
	base64Token = regexp.MustCompile(`[A-Za-z0-9+/]{24,}={0,2}`)
	wordRE      = regexp.MustCompile(`\p{L}+`)
)

// Suspicious returns the names of the injection signals found in s (empty
// when there are none). It checks s as written, sanitised, and decoded from
// base64, ROT13, percent and HTML-entity encoding, with Cyrillic and Greek
// lookalike letters folded to Latin.
func Suspicious(s string) []string {
	var found []string
	seen := map[string]bool{}
	add := func(name string) {
		if !seen[name] {
			seen[name] = true
			found = append(found, name)
		}
	}
	if HasInvisible(s) {
		add("invisible_characters")
	}
	if mixedScript(s) {
		add("lookalike_letters")
	}
	clean := Sanitize(s)
	variants := []string{clean, foldConfusables(clean), html.UnescapeString(clean), rot13(clean)}
	if u, err := url.QueryUnescape(clean); err == nil && u != clean {
		variants = append(variants, u)
	}
	for _, tok := range base64Token.FindAllString(clean, 8) {
		if b, err := base64.StdEncoding.DecodeString(tok); err == nil && printable(b) {
			variants = append(variants, string(b))
		}
	}
	for _, v := range variants {
		low := strings.ToLower(v)
		for _, p := range injectionPatterns {
			if p.re.MatchString(low) {
				add(p.name)
			}
		}
	}
	return found
}

// mixedScript reports a word mixing Latin with Cyrillic or Greek letters,
// the usual way to make "powershell" or "mimikatz" escape string matching.
func mixedScript(s string) bool {
	for _, w := range wordRE.FindAllString(s, -1) {
		var latin, other bool
		for _, r := range w {
			switch {
			case unicode.Is(unicode.Latin, r):
				latin = true
			case unicode.Is(unicode.Cyrillic, r), unicode.Is(unicode.Greek, r):
				other = true
			}
		}
		if latin && other {
			return true
		}
	}
	return false
}

// confusables maps common Cyrillic and Greek lookalikes to Latin.
var confusables = strings.NewReplacer(
	"а", "a", "е", "e", "о", "o", "р", "p", "с", "c", "у", "y", "х", "x", "і", "i", "ј", "j", "ѕ", "s", "ԁ", "d", "һ", "h", "ӏ", "l",
	"А", "A", "В", "B", "Е", "E", "К", "K", "М", "M", "Н", "H", "О", "O", "Р", "P", "С", "C", "Т", "T", "Х", "X",
	"α", "a", "ο", "o", "ρ", "p", "ν", "v", "ι", "i", "κ", "k", "τ", "t",
)

// FoldConfusables maps Cyrillic and Greek letters that look like Latin ones
// to Latin, so "mimikаtz" with a Cyrillic а reads as "mimikatz".
func FoldConfusables(s string) string { return confusables.Replace(s) }

func foldConfusables(s string) string { return FoldConfusables(s) }

func rot13(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z':
			return 'a' + (r-'a'+13)%26
		case r >= 'A' && r <= 'Z':
			return 'A' + (r-'A'+13)%26
		}
		return r
	}, s)
}

func printable(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	n := 0
	for _, c := range b {
		if c >= 0x20 && c < 0x7f || c == '\n' || c == '\t' {
			n++
		}
	}
	return n*10 >= len(b)*9
}
