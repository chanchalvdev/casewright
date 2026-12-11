package mitre

import "testing"

func TestCanonical(t *testing.T) {
	for in, want := range map[string]string{
		"T1003.001":  "T1003.001", // current
		" t1110 ":    "T1110",     // case and spaces
		"T1562.001":  "T1685",     // revoked, replaced by Defense Impairment
		"T1070.001":  "T1685.005",
		"T1110.999":  "", // invented sub-technique
		"T9999":      "", // not a technique
		"N/A":        "",
		"T1003.001x": "",
		"":           "",
	} {
		got, ok := Canonical(in)
		if got != want || ok != (want != "") {
			t.Errorf("Canonical(%q) = %q, %v; want %q", in, got, ok, want)
		}
	}
}

func TestAttackListLoaded(t *testing.T) {
	if len(attackNames) < 500 {
		t.Fatalf("only %d techniques loaded from attack_ids.tsv", len(attackNames))
	}
	if n, ok := TechniqueName("T1059.001"); !ok || n != "PowerShell" {
		t.Fatalf("TechniqueName(T1059.001) = %q, %v", n, ok)
	}
	// Every local subset entry must still be a real (or replaced) ID.
	for id := range techniques {
		if _, ok := Canonical(id); !ok {
			t.Errorf("local technique %s is not in the ATT&CK list", id)
		}
	}
}

func TestParent(t *testing.T) {
	if Parent("T1003.001") != "T1003" || Parent("T1110") != "T1110" {
		t.Fatal("Parent")
	}
}
