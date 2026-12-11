package response

import (
	"testing"

	"github.com/chanchalvdev/casewright/casewright/internal/models"
)

func TestParseProtected(t *testing.T) {
	p, err := ParseProtected([]string{"203.0.113.1", "198.51.100.0/24", "svc-backup", "DC01", "2001:db8::/32"})
	if err != nil {
		t.Fatal(err)
	}
	for v, want := range map[string]bool{
		"203.0.113.1": true, "198.51.100.77": true, "::ffff:203.0.113.1": true, "2001:db8::5": true,
		"CORP\\svc-backup": true, "svc-backup@corp.example": true, "dc01.corp.example": true, "dc01": true,
		"203.0.113.2": false, "alice": false, "dc02": false, "": false,
	} {
		if got := p.Contains(v); got != want {
			t.Errorf("Contains(%q) = %v, want %v", v, got, want)
		}
	}
	if _, err := ParseProtected([]string{"10.0.0.0/99"}); err == nil {
		t.Error("bad CIDR accepted")
	}
	var none *Protected
	if none.Contains("8.8.8.8") || none.Len() != 0 {
		t.Error("nil Protected must protect nothing")
	}
}

func TestProtectedAssetsAreNeverContained(t *testing.T) {
	fx := newFixture(t)
	// A forged brute force "from" a public DNS resolver: protected by default.
	dns := bruteForce
	dns.Event.Raw = "sshd: Failed password for root from 8.8.8.8 port 22"
	if _, acts := fx.observe(t, dns); len(acts) != 0 {
		t.Fatalf("default protected resolver proposed: %+v", acts)
	}
	// A configured asset.
	p, _ := ParseProtected([]string{"185.220.101.4"})
	fx = newFixture(t)
	fx.eng.SetProtected(p)
	if _, acts := fx.observe(t, bruteForce); len(acts) != 0 {
		t.Fatalf("configured protected IP proposed: %+v", acts)
	}
}

func TestReviewAlertsNeverProposeContainment(t *testing.T) {
	fx := newFixture(t)
	ev := bruteForce
	ev.NeedsReview, ev.ReviewReason = true, "possible prompt injection"
	if _, acts := fx.observe(t, ev); len(acts) != 0 {
		t.Fatalf("unverified alert proposed containment: %+v", acts)
	}
	// Notifications still go out.
	p1 := alert("vssadmin delete shadows /all", "fs02", "Shadow copy deletion", "Impact", "T1490", models.SeverityP1)
	p1.NeedsReview = true
	if _, acts := fx.observe(t, p1); len(acts) == 0 || containment(acts[0].Type) {
		t.Fatalf("review alert should still notify: %+v", acts)
	}
}
