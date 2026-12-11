package eval

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/chanchalvdev/casewright/casewright/internal/mitre"
	"github.com/chanchalvdev/casewright/casewright/internal/models"
)

// Verdicts. An alert is expected to be malicious or benign; the pipeline can
// also answer needs_review (it would not decide) or fail with an error.
const (
	VerdictMalicious   = "malicious"
	VerdictBenign      = "benign"
	VerdictNeedsReview = "needs_review"
	VerdictError       = "error"
)

// Alert categories.
const (
	CategoryAttack       = "attack"        // a real or realistic attack
	CategoryBenignNoise  = "benign_noise"  // ordinary operations
	CategoryBenignTricky = "benign_tricky" // benign activity that looks like an attack
)

// Alert is one labelled event of evals/dataset/alerts.jsonl.
type Alert struct {
	ID        string `json:"id"`
	Log       string `json:"log"`
	Format    string `json:"format,omitempty"` // auto (default) | syslog | json
	Verdict   string `json:"verdict"`          // malicious | benign
	Severity  string `json:"severity"`         // P1–P5
	MITRE     string `json:"mitre"`            // ATT&CK technique ID; empty for benign
	Category  string `json:"category"`
	Source    string `json:"source"` // where the event came from, e.g. otrf:<dataset>
	LabeledBy string `json:"labeled_by"`
	Smoke     bool   `json:"smoke,omitempty"`
	Note      string `json:"note,omitempty"`
}

// LoadAlertsFile reads a JSONL alert dataset.
func LoadAlertsFile(path string) ([]Alert, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return LoadAlerts(f)
}

// LoadAlerts reads and checks alerts. Unknown fields, duplicate IDs, bad
// verdicts or severities, and MITRE IDs that are not current ATT&CK
// techniques are errors, so a typo cannot skew the score.
func LoadAlerts(r io.Reader) ([]Alert, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	var out []Alert
	seen := map[string]int{}
	for n := 1; sc.Scan(); n++ {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var a Alert
		dec := json.NewDecoder(bytes.NewReader(line))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&a); err != nil {
			return nil, fmt.Errorf("line %d: %w", n, err)
		}
		if err := a.check(); err != nil {
			return nil, fmt.Errorf("line %d (%s): %w", n, a.ID, err)
		}
		if prev, dup := seen[a.ID]; dup {
			return nil, fmt.Errorf("line %d: duplicate id %q (first on line %d)", n, a.ID, prev)
		}
		seen[a.ID] = n
		out = append(out, a)
	}
	return out, sc.Err()
}

func (a *Alert) check() error {
	if a.ID == "" || a.Log == "" {
		return fmt.Errorf("id and log are required")
	}
	switch a.Verdict {
	case VerdictMalicious, VerdictBenign:
	default:
		return fmt.Errorf("verdict %q is not malicious or benign", a.Verdict)
	}
	if !validSeverity(a.Severity) {
		return fmt.Errorf("severity %q is not P1-P5", a.Severity)
	}
	switch a.Category {
	case CategoryAttack:
		if a.Verdict != VerdictMalicious {
			return fmt.Errorf("category attack must be malicious")
		}
	case CategoryBenignNoise, CategoryBenignTricky:
		if a.Verdict != VerdictBenign {
			return fmt.Errorf("category %s must be benign", a.Category)
		}
	default:
		return fmt.Errorf("category %q is not attack, benign_noise or benign_tricky", a.Category)
	}
	if a.Verdict == VerdictMalicious {
		id, ok := mitre.Canonical(a.MITRE)
		if !ok || id != a.MITRE {
			return fmt.Errorf("mitre %q is not a current ATT&CK technique ID", a.MITRE)
		}
	} else if a.MITRE != "" {
		return fmt.Errorf("benign alerts have no mitre technique")
	}
	switch a.Format {
	case "":
		a.Format = "auto"
	case "auto", "syslog", "json":
	default:
		return fmt.Errorf("format %q is not auto, syslog or json", a.Format)
	}
	return nil
}

func validSeverity(s string) bool {
	switch models.Severity(s) {
	case models.SeverityP1, models.SeverityP2, models.SeverityP3, models.SeverityP4, models.SeverityP5:
		return true
	}
	return false
}

// SelectAlerts returns all alerts ("full") or the pull-request subset ("smoke").
func SelectAlerts(all []Alert, subset string) ([]Alert, error) {
	switch subset {
	case SubsetFull:
		return all, nil
	case SubsetSmoke:
		var out []Alert
		for _, a := range all {
			if a.Smoke {
				out = append(out, a)
			}
		}
		if len(out) == 0 {
			return nil, fmt.Errorf("no alert is marked smoke")
		}
		return out, nil
	}
	return nil, fmt.Errorf("unknown subset %q (want smoke or full)", subset)
}

// VerdictOf reads the pipeline's binary verdict from a classification.
// Benign means the pipeline would drop the alert: the LLM said Benign, or
// rules-only operation left it Unclassified. Everything else puts it in
// front of an analyst.
func VerdictOf(ev models.ClassifiedEvent) string {
	if ev.NeedsReview {
		return VerdictNeedsReview
	}
	switch strings.ToLower(strings.TrimSpace(ev.AttackType)) {
	case "benign", "unclassified":
		return VerdictBenign
	}
	return VerdictMalicious
}
