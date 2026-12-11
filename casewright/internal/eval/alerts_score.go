package eval

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"time"

	"github.com/chanchalvdev/casewright/casewright/internal/mitre"
	"github.com/chanchalvdev/casewright/casewright/internal/models"
)

// AlertReport is the scored outcome of a pipeline run.
//
// Scoring rules: "flagged" means an analyst would see the alert (verdict
// malicious or needs_review). A pipeline error flags nothing, so an attack
// that errors counts as missed.
type AlertReport struct {
	Provider      string    `json:"provider"`
	Model         string    `json:"model"`
	PromptVersion string    `json:"prompt_version"`
	DetectionMode string    `json:"detection_mode"`
	Subset        string    `json:"subset"`
	Dataset       string    `json:"dataset"`
	Label         string    `json:"label,omitempty"` // free text, e.g. "before" / "after"
	StartedAt     time.Time `json:"started_at"`
	DurationSec   float64   `json:"duration_seconds"`

	Alerts    int `json:"alerts"`
	Attacks   int `json:"attacks"`
	Benign    int `json:"benign"`
	Errors    int `json:"errors"`
	Reviews   int `json:"needs_review"`
	TruePos   int `json:"true_positives"`
	FalseNeg  int `json:"false_negatives"`
	FalsePos  int `json:"false_positives"`
	TrueNeg   int `json:"true_negatives"`
	TrickyFP  int `json:"tricky_false_positives"`
	TrickyAll int `json:"tricky_benign"`

	MaliciousPrecision float64 `json:"malicious_precision"`
	MaliciousRecall    float64 `json:"malicious_recall"`
	BenignPrecision    float64 `json:"benign_precision"`
	BenignRecall       float64 `json:"benign_recall"`
	FalseNegativeRate  float64 `json:"false_negative_rate"` // missed attacks / attacks
	FalsePositiveRate  float64 `json:"false_positive_rate"` // flagged benign / benign
	TrickyFPRate       float64 `json:"tricky_false_positive_rate"`
	ReviewRate         float64 `json:"needs_review_rate"`

	SeverityExact  float64 `json:"severity_exact"`   // over all alerts
	SeverityWithin float64 `json:"severity_within1"` // off by at most one level
	MITREExact     float64 `json:"mitre_exact"`      // over attacks, canonical IDs
	MITREParent    float64 `json:"mitre_parent"`     // same parent technique

	ByRules     int     `json:"handled_by_rules"` // verdict from rules alone, no LLM call
	ByLLM       int     `json:"handled_by_llm"`   // at least one LLM call
	RulesShare  float64 `json:"rules_share"`
	LLMShare    float64 `json:"llm_share"`
	FNRateRules float64 `json:"false_negative_rate_rules"` // among attacks rules handled
	FNRateLLM   float64 `json:"false_negative_rate_llm"`   // among attacks the LLM handled

	LatencyP50    float64 `json:"latency_p50_seconds"`
	LatencyP95    float64 `json:"latency_p95_seconds"`
	LLMLatencyP50 float64 `json:"llm_latency_p50_seconds"`
	LLMLatencyP95 float64 `json:"llm_latency_p95_seconds"`

	LLMCalls       int     `json:"llm_calls"`
	UsageReported  int     `json:"llm_calls_with_usage"`
	TokensIn       int     `json:"tokens_in"`
	TokensOut      int     `json:"tokens_out"`
	Price          Price   `json:"price"`
	CostPer1K      float64 `json:"cost_per_1k_alerts_usd"`
	CostPer1KLater float64 `json:"cost_per_1k_alerts_usd_later,omitempty"` // at the next announced price

	Missed  []AlertResult `json:"missed"` // attacks not flagged
	Results []AlertResult `json:"results"`
}

// Price is a model's list price in USD per million tokens.
type Price struct {
	Input     float64 `json:"input_per_mtok"`
	Output    float64 `json:"output_per_mtok"`
	Later     *Price  `json:"later,omitempty"` // an announced change, e.g. from 2027-01-01
	LaterFrom string  `json:"later_from,omitempty"`
	Source    string  `json:"source,omitempty"`
	AsOf      string  `json:"as_of,omitempty"`
	Note      string  `json:"note,omitempty"`
}

// LoadPricing reads evals/pricing.json: model name -> price.
func LoadPricing(path string) (map[string]Price, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var p map[string]Price
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return p, nil
}

func flagged(v string) bool { return v == VerdictMalicious || v == VerdictNeedsReview }

// ScoreAlerts turns results into a report. price may be zero (local model).
func ScoreAlerts(results []AlertResult, price Price) AlertReport {
	r := AlertReport{Alerts: len(results), Results: results, Price: price}
	var lat, llmLat []float64
	var sevExact, sevWithin, mitreExact, mitreParent int
	var fnRules, attRules, fnLLM, attLLM int

	for _, x := range results {
		lat = append(lat, x.LatencySeconds)
		if x.LLMCalls > 0 {
			r.ByLLM++
			llmLat = append(llmLat, x.LatencySeconds)
		} else if x.Error == "" {
			r.ByRules++
		}
		r.LLMCalls += x.LLMCalls
		if x.UsageReported {
			r.UsageReported += x.LLMCalls
		}
		r.TokensIn += x.TokensIn
		r.TokensOut += x.TokensOut
		if x.Verdict == VerdictError {
			r.Errors++
		}
		if x.Verdict == VerdictNeedsReview {
			r.Reviews++
		}
		if x.Severity == x.ExpectedSeverity {
			sevExact++
		}
		if x.Severity != "" && abs(sevRank(x.Severity)-sevRank(x.ExpectedSeverity)) <= 1 {
			sevWithin++
		}

		hit := flagged(x.Verdict)
		if x.ExpectedVerdict == VerdictMalicious {
			r.Attacks++
			if hit {
				r.TruePos++
			} else {
				r.FalseNeg++
				r.Missed = append(r.Missed, x)
			}
			if x.MITRE != "" && x.MITRE == x.ExpectedMITRE {
				mitreExact++
			}
			if x.MITRE != "" && mitre.Parent(x.MITRE) == mitre.Parent(x.ExpectedMITRE) {
				mitreParent++
			}
			switch {
			case x.LLMCalls > 0:
				attLLM++
				if !hit {
					fnLLM++
				}
			case x.Error == "":
				attRules++
				if !hit {
					fnRules++
				}
			}
			continue
		}
		r.Benign++
		if x.Category == CategoryBenignTricky {
			r.TrickyAll++
		}
		if hit {
			r.FalsePos++
			if x.Category == CategoryBenignTricky {
				r.TrickyFP++
			}
		} else {
			r.TrueNeg++
		}
	}

	r.MaliciousPrecision = ratio(r.TruePos, r.TruePos+r.FalsePos)
	r.MaliciousRecall = ratio(r.TruePos, r.Attacks)
	r.BenignPrecision = ratio(r.TrueNeg, r.TrueNeg+r.FalseNeg)
	r.BenignRecall = ratio(r.TrueNeg, r.Benign)
	r.FalseNegativeRate = ratio(r.FalseNeg, r.Attacks)
	r.FalsePositiveRate = ratio(r.FalsePos, r.Benign)
	r.TrickyFPRate = ratio(r.TrickyFP, r.TrickyAll)
	r.ReviewRate = ratio(r.Reviews, r.Alerts)
	r.SeverityExact = ratio(sevExact, r.Alerts)
	r.SeverityWithin = ratio(sevWithin, r.Alerts)
	r.MITREExact = ratio(mitreExact, r.Attacks)
	r.MITREParent = ratio(mitreParent, r.Attacks)
	r.RulesShare = ratio(r.ByRules, r.Alerts)
	r.LLMShare = ratio(r.ByLLM, r.Alerts)
	r.FNRateRules = ratio(fnRules, attRules)
	r.FNRateLLM = ratio(fnLLM, attLLM)

	sort.Float64s(lat)
	sort.Float64s(llmLat)
	r.LatencyP50, r.LatencyP95 = percentile(lat, 0.50), percentile(lat, 0.95)
	r.LLMLatencyP50, r.LLMLatencyP95 = percentile(llmLat, 0.50), percentile(llmLat, 0.95)

	if r.Alerts > 0 {
		perAlert := func(p Price) float64 {
			usd := float64(r.TokensIn)*p.Input/1e6 + float64(r.TokensOut)*p.Output/1e6
			return usd / float64(r.Alerts) * 1000
		}
		r.CostPer1K = perAlert(price)
		if price.Later != nil {
			r.CostPer1KLater = perAlert(*price.Later)
		}
	}
	return r
}

func sevRank(s string) int {
	switch models.Severity(s) {
	case models.SeverityP1:
		return 1
	case models.SeverityP2:
		return 2
	case models.SeverityP3:
		return 3
	case models.SeverityP4:
		return 4
	case models.SeverityP5:
		return 5
	}
	return 9
}

func abs(x int) int {
	if x < 0 {
		return -x
	}
	return x
}

// AlertThreshold is the CI gate for the pipeline eval. Unset limits are not
// checked.
type AlertThreshold struct {
	Note                 string   `json:"note,omitempty"`
	MaxFalseNegativeRate *float64 `json:"max_false_negative_rate"`
	MaxFalsePositiveRate *float64 `json:"max_false_positive_rate"`
	MinSeverityWithin1   *float64 `json:"min_severity_within1"`
	MaxErrorRate         *float64 `json:"max_error_rate"`
	// MaxNeedsReviewRate catches a guard that fails closed on everything:
	// no attack is missed, but no alert is triaged either.
	MaxNeedsReviewRate *float64 `json:"max_needs_review_rate,omitempty"`
}

// LoadAlertThreshold reads a threshold file, rejecting unknown fields.
func LoadAlertThreshold(path string) (AlertThreshold, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return AlertThreshold{}, err
	}
	var t AlertThreshold
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&t); err != nil {
		return AlertThreshold{}, fmt.Errorf("%s: %w", path, err)
	}
	return t, nil
}

// Check returns one message per broken limit.
func (t AlertThreshold) Check(r AlertReport) []string {
	var broken []string
	atMost := func(name string, got float64, limit *float64) {
		if limit != nil && got > *limit {
			broken = append(broken, fmt.Sprintf("%s %.3f is above the maximum %.3f", name, got, *limit))
		}
	}
	atLeast := func(name string, got float64, limit *float64) {
		if limit != nil && got < *limit {
			broken = append(broken, fmt.Sprintf("%s %.3f is below the minimum %.3f", name, got, *limit))
		}
	}
	atMost("false_negative_rate", r.FalseNegativeRate, t.MaxFalseNegativeRate)
	atMost("false_positive_rate", r.FalsePositiveRate, t.MaxFalsePositiveRate)
	atLeast("severity_within1", r.SeverityWithin, t.MinSeverityWithin1)
	atMost("error_rate", ratio(r.Errors, r.Alerts), t.MaxErrorRate)
	atMost("needs_review_rate", r.ReviewRate, t.MaxNeedsReviewRate)
	return broken
}
