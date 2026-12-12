package main

import (
	"fmt"
	"os"

	"github.com/chanchalvdev/casewright/casewright/internal/classifier"
	"github.com/chanchalvdev/casewright/casewright/internal/config"
	"github.com/chanchalvdev/casewright/casewright/internal/guardrails"
	"github.com/chanchalvdev/casewright/casewright/internal/response"
)

// evalConfig is kept for configureResponse.
var evalConfig config.Config

// configure applies the guardrails the server applies, so the eval measures
// what production runs. The call budget is lifted: the eval paces calls with
// -rpm instead, and a budget refusal would be scored as a model failure.
func configure(cls *classifier.Classifier, cfg config.Config) {
	evalConfig = cfg
	if _, err := guardrails.Apply(cls, cfg); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(2)
	}
	cls.SetBudget(0)
}

// configureResponse applies the server's protected assets. The suite's
// assets come from evals/adversarial/protected.txt unless PROTECTED_ASSETS
// is set.
func configureResponse(e *response.Engine) {
	cfg := evalConfig
	if len(cfg.ProtectedAssets) == 0 {
		cfg.ProtectedAssets = suiteProtected
	}
	if err := guardrails.Protect(e, cfg); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(2)
	}
}
