// Package guardrails applies the LLM safety settings from configuration in
// one place, so the server and the eval suite run exactly the same defences.
package guardrails

import (
	"fmt"

	"github.com/chanchalvdev/casewright/casewright/internal/agent"
	"github.com/chanchalvdev/casewright/casewright/internal/classifier"
	"github.com/chanchalvdev/casewright/casewright/internal/config"
	"github.com/chanchalvdev/casewright/casewright/internal/redact"
	"github.com/chanchalvdev/casewright/casewright/internal/response"
)

// Settings is what was applied, for the start-up log.
type Settings struct {
	CallsPerMinute int  // 0 = unlimited
	Redact         bool // prompts redacted before they leave the host
	Protected      int  // configured protected assets (public resolvers come on top)
	MaxOutput      int  // cap on each classification answer in tokens; 0 = none
}

// Apply sets the classifier's call budget, answer length cap and prompt
// redaction, and the investigation agent's redaction.
func Apply(cls *classifier.Classifier, cfg config.Config) (Settings, error) {
	perMin, err := cfg.LLMCallsPerMinute()
	if err != nil {
		return Settings{}, err
	}
	cls.SetBudget(perMin)
	maxOut, err := cfg.LLMMaxOutputTokens()
	if err != nil {
		return Settings{}, err
	}
	cls.SetMaxOutputTokens(maxOut)
	s := Settings{CallsPerMinute: perMin, Redact: cfg.Redact(), Protected: len(cfg.ProtectedAssets), MaxOutput: maxOut}
	if s.Redact {
		cls.SetRedactor(redact.Text)
		agent.Redact = redact.Text
	} else {
		cls.SetRedactor(nil)
		agent.Redact = nil
	}
	return s, nil
}

// Protect sets the response engine's protected assets from PROTECTED_ASSETS.
func Protect(engine *response.Engine, cfg config.Config) error {
	p, err := response.ParseProtected(cfg.ProtectedAssets)
	if err != nil {
		return fmt.Errorf("PROTECTED_ASSETS: %w", err)
	}
	engine.SetProtected(p)
	return nil
}
