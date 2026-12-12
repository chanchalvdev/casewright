// Package redact removes secrets and personal data from text before it is
// sent to a hosted LLM.
//
// Logs carry passwords typed into command lines, API keys in URLs, tokens in
// headers and e-mail addresses. A hosted model provider stores prompts (and
// on free tiers may use them), so these are replaced with typed placeholders
// first. IP addresses, host names, account names and file hashes are kept:
// they are the evidence the classification needs, and they stay on-host when
// the model is local (Ollama), where redaction is off.
package redact

import (
	"regexp"
	"strings"
)

type rule struct {
	kind string
	re   *regexp.Regexp
	// keep is the number of leading submatches to keep (e.g. the key name
	// of key=value); the rest of the match is replaced.
	keep int
}

var rules = []rule{
	{"private_key", regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(-----END [A-Z ]*PRIVATE KEY-----|$)`), 0},
	{"jwt", regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`), 0},
	{"aws_key", regexp.MustCompile(`\b(AKIA|ASIA)[0-9A-Z]{16}\b`), 0},
	{"github_token", regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{36,}\b`), 0},
	{"slack_token", regexp.MustCompile(`\bxox[abprs]-[A-Za-z0-9-]{10,}`), 0},
	{"google_key", regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`), 0},
	{"bearer", regexp.MustCompile(`(?i)(\bbearer\s+)[A-Za-z0-9._~+/=-]{16,}`), 1},
	{"url_password", regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://[^\s:/@]+:)[^\s@/]+(@)`), 1},
	// Kerberos/NTLM key material on a command line (Rubeus /rc4:, mimikatz /ntlm:).
	{"hash_secret", regexp.MustCompile(`(?i)(/(?:rc4|ntlm|aes128|aes256|des)[:=])[0-9a-f]{16,64}`), 1},
	{"secret", regexp.MustCompile(`(?i)(\b(?:password|passwd|pwd|pass|secret|token|api[_-]?key|access[_-]?key|client[_-]?secret|auth)\b\\?["']?\s*[:=]\s*\\?["']?)([^\s"'\\&,;}]{3,})`), 1},
	{"email", regexp.MustCompile(`\b[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}\b`), 0},
	{"card", regexp.MustCompile(`\b(?:\d[ -]?){12,18}\d\b`), 0},
}

// String returns s with secrets and personal data replaced by
// [REDACTED:<kind>], and how many replacements were made.
func String(s string) (string, int) {
	n := 0
	for _, r := range rules {
		s = r.re.ReplaceAllStringFunc(s, func(m string) string {
			if r.kind == "card" && !luhn(m) {
				return m
			}
			n++
			if r.keep == 0 {
				return "[REDACTED:" + r.kind + "]"
			}
			sub := r.re.FindStringSubmatch(m)
			var keep strings.Builder
			for i := 1; i <= r.keep && i < len(sub); i++ {
				keep.WriteString(sub[i])
			}
			out := keep.String() + "[REDACTED:" + r.kind + "]"
			if r.kind == "url_password" {
				out = sub[1] + "[REDACTED:password]" + sub[2]
			}
			return out
		})
	}
	return s, n
}

// Text is String without the count, for use as a func(string) string.
func Text(s string) string {
	out, _ := String(s)
	return out
}

// luhn reports whether a digit string (spaces and dashes allowed) passes
// the card-number checksum, so order numbers and timestamps are kept.
func luhn(s string) bool {
	var digits []int
	for _, c := range s {
		if c >= '0' && c <= '9' {
			digits = append(digits, int(c-'0'))
		}
	}
	if len(digits) < 13 || len(digits) > 19 {
		return false
	}
	sum := 0
	for i := len(digits) - 1; i >= 0; i-- {
		d := digits[i]
		if (len(digits)-1-i)%2 == 1 {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
	}
	return sum%10 == 0
}
