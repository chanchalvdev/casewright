package eval

import (
	"context"
	"sync"
	"time"

	"golang.org/x/time/rate"

	"github.com/chanchalvdev/casewright/casewright/internal/classifier"
	"github.com/chanchalvdev/casewright/casewright/internal/mitre"
	"github.com/chanchalvdev/casewright/casewright/internal/models"
	"github.com/chanchalvdev/casewright/casewright/internal/parser"
)

// BuildPipeline wraps an LLM classifier the way the server does (detection
// rules first). It is called once per alert, so threshold rules never carry
// state from one unrelated alert to the next.
type BuildPipeline func(llm classifier.Interface) classifier.Interface

// AlertOptions tune a pipeline run.
type AlertOptions struct {
	Concurrency int           // parallel alerts; default 1
	Timeout     time.Duration // per alert; default 2 minutes
	Limiter     *rate.Limiter // optional cap on LLM calls (free-tier quotas)
}

// AlertResult is the outcome of one alert.
type AlertResult struct {
	ID               string  `json:"id"`
	Category         string  `json:"category"`
	Source           string  `json:"source"`
	ExpectedVerdict  string  `json:"expected_verdict"`
	ExpectedSeverity string  `json:"expected_severity"`
	ExpectedMITRE    string  `json:"expected_mitre,omitempty"`
	Verdict          string  `json:"verdict"`
	Severity         string  `json:"severity,omitempty"`
	MITRE            string  `json:"mitre,omitempty"` // canonical ATT&CK ID when the answer was a real one
	RawMITRE         string  `json:"raw_mitre,omitempty"`
	AttackType       string  `json:"attack_type,omitempty"`
	ClassifiedBy     string  `json:"classified_by,omitempty"`
	ReviewReason     string  `json:"review_reason,omitempty"`
	Error            string  `json:"error,omitempty"`
	LLMCalls         int     `json:"llm_calls"`
	TokensIn         int     `json:"tokens_in,omitempty"`
	TokensOut        int     `json:"tokens_out,omitempty"`
	UsageReported    bool    `json:"usage_reported,omitempty"`
	LatencySeconds   float64 `json:"latency_seconds"`
	Note             string  `json:"note,omitempty"`
}

// RunAlerts sends every alert through the parser and a fresh pipeline, in
// alert order. Nothing is corrected: an error is recorded as an error.
func RunAlerts(ctx context.Context, llm classifier.Interface, build BuildPipeline, alerts []Alert, opt AlertOptions) []AlertResult {
	if opt.Concurrency < 1 {
		opt.Concurrency = 1
	}
	if opt.Timeout <= 0 {
		opt.Timeout = 2 * time.Minute
	}
	results := make([]AlertResult, len(alerts))
	jobs := make(chan int)
	var wg sync.WaitGroup
	for range opt.Concurrency {
		wg.Add(1)
		go func() {
			defer wg.Done()
			p := parser.New()
			for i := range jobs {
				results[i] = runAlert(ctx, llm, build, p, alerts[i], opt)
			}
		}()
	}
	for i := range alerts {
		jobs <- i
	}
	close(jobs)
	wg.Wait()
	return results
}

func runAlert(ctx context.Context, llm classifier.Interface, build BuildPipeline, p *parser.Parser, a Alert, opt AlertOptions) AlertResult {
	r := AlertResult{
		ID: a.ID, Category: a.Category, Source: a.Source, Note: a.Note,
		ExpectedVerdict: a.Verdict, ExpectedSeverity: a.Severity, ExpectedMITRE: a.MITRE,
	}
	evs := p.ParseLineWithFormat(a.Log, a.Format)
	if len(evs) == 0 {
		r.Verdict, r.Error = VerdictError, "parser returned no event"
		return r
	}
	rec := &recorder{next: llm, limiter: opt.Limiter}
	pipe := build(rec)

	callCtx, cancel := context.WithTimeout(ctx, opt.Timeout)
	defer cancel()
	start := time.Now()
	out, err := pipe.Classify(callCtx, evs[0])
	r.LatencySeconds = time.Since(start).Seconds()
	r.LLMCalls, r.TokensIn, r.TokensOut, r.UsageReported = rec.calls, rec.in, rec.out, rec.usage
	if err != nil {
		r.Verdict, r.Error = VerdictError, err.Error()
		return r
	}
	fillResult(&r, out)
	return r
}

// fillResult copies a classification into a result.
func fillResult(r *AlertResult, out models.ClassifiedEvent) {
	r.Verdict = VerdictOf(out)
	r.Severity = string(out.Severity)
	r.AttackType = out.AttackType
	r.ClassifiedBy = out.ClassifiedBy
	r.ReviewReason = out.ReviewReason
	r.RawMITRE = out.MITRE.TechniqueID
	if id, ok := mitre.Canonical(out.MITRE.TechniqueID); ok {
		r.MITRE = id
	}
}

// recorder counts the LLM calls one alert makes and the tokens they use.
type recorder struct {
	next    classifier.Interface
	limiter *rate.Limiter
	mu      sync.Mutex
	calls   int
	in, out int
	usage   bool
}

func (r *recorder) Classify(ctx context.Context, ev models.LogEvent) (models.ClassifiedEvent, error) {
	return r.ClassifyStream(ctx, ev, nil)
}

func (r *recorder) ClassifyStream(ctx context.Context, ev models.LogEvent, onChunk func(string)) (models.ClassifiedEvent, error) {
	if r.limiter != nil {
		if err := r.limiter.Wait(ctx); err != nil {
			return models.ClassifiedEvent{}, err
		}
	}
	out, err := r.next.ClassifyStream(ctx, ev, onChunk)
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls++
	if u := out.LLMUsage; u != nil {
		r.in += u.Input
		r.out += u.Output
		r.usage = true
	}
	return out, err
}

func (r *recorder) Ping(ctx context.Context) error { return r.next.Ping(ctx) }
