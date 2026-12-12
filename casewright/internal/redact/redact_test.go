package redact

import (
	"strings"
	"testing"
)

func TestString(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"login password=hunter22 ok", "login password=[REDACTED:secret] ok"},
		{`{"user":"bob","password":"S3cr3t!"}`, `{"user":"bob","password":"[REDACTED:secret]"}`},
		{"curl -H 'Authorization: Bearer abcdefghijklmnop1234'", "curl -H 'Authorization: Bearer [REDACTED:bearer]'"},
		{"git clone https://bob:tok3n-value@git.example.com/x", "git clone https://bob:[REDACTED:password]@git.example.com/x"},
		{"key AKIAIOSFODNN7EXAMPLE used", "key [REDACTED:aws_key] used"},
		{"Rubeus.exe asktgt /user:pgustavo /rc4:81d310fa34e6a56a31145445891bb7b8 /ptt", "Rubeus.exe asktgt /user:pgustavo /rc4:[REDACTED:hash_secret] /ptt"},
		{"mail to=<ceo@example.com> sent", "mail to=<[REDACTED:email]> sent"},
		{"card 4111 1111 1111 1111 charged", "card [REDACTED:card] charged"},
		{"token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U", "token [REDACTED:jwt]"},
	} {
		if got, n := String(tc.in); got != tc.want || n == 0 {
			t.Errorf("String(%q)\n got %q (%d)\nwant %q", tc.in, got, n, tc.want)
		}
	}
}

// Evidence the classifier needs must survive.
func TestKeepsEvidence(t *testing.T) {
	for _, s := range []string{
		"Failed password for root from 185.220.101.4 port 52211 ssh2",
		`{"EventID":1,"Hostname":"WS-0412","User":"CORP\\l.chen","CommandLine":"rundll32.exe comsvcs.dll, MiniDump 712 C:\\ProgramData\\lsass.dmp full"}`,
		"Hashes: SHA256=11064E9EDC605BD5B0C0A505538A0D5FD7DE53883AF342F091687CAE8628ACD0",
		"order 1234567812345678 shipped", // fails the Luhn check
		"2026-11-03T10:02:00Z pid=4412 bytes_out=6211002368",
	} {
		if got, n := String(s); got != s || n != 0 {
			t.Errorf("changed evidence:\n in %q\nout %q", s, got)
		}
	}
}

func TestPrivateKey(t *testing.T) {
	in := "cat id_rsa: -----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n-----END OPENSSH PRIVATE KEY----- done"
	got := Text(in)
	if strings.Contains(got, "b3BlbnNz") || !strings.Contains(got, "[REDACTED:private_key] done") {
		t.Fatalf("private key not removed: %q", got)
	}
}
