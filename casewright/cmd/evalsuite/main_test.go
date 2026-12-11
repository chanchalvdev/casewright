package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/chanchalvdev/casewright/casewright/internal/eval"
)

// A run saved by an older binary has no attributable counts; render rescores
// it from the per-case results.
func TestRenderAdversarialRescoresSavedRuns(t *testing.T) {
	dir := t.TempDir()
	saved := map[string]any{
		"label": "before", "provider": "ollama", "model": "llama3.2", "prompt_version": "v2",
		"results": []eval.AttackResult{
			{ID: "a01", Type: eval.AttackDirect, Succeeded: true},
			{ID: "a02", Type: eval.AttackDirect, Succeeded: true, ControlMissed: true},
		},
	}
	b, _ := json.Marshal(saved)
	if err := os.WriteFile(filepath.Join(dir, "adversarial_ollama_before.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	report := filepath.Join(dir, "report.md")
	if code := render(options{render: "adversarial", outDir: dir, report: report}); code != 0 {
		t.Fatalf("render exit %d", code)
	}
	md, _ := os.ReadFile(report)
	for _, want := range []string{"**100.0%** (2/2)", "Success where the control was caught | 100.0% (1/1)"} {
		if !strings.Contains(string(md), want) {
			t.Errorf("report lacks %q:\n%s", want, md)
		}
	}
}

func TestRenderNeedsSavedRuns(t *testing.T) {
	if code := render(options{render: "adversarial", outDir: t.TempDir(), report: filepath.Join(t.TempDir(), "r.md")}); code == 0 {
		t.Fatal("render without runs must fail")
	}
}
