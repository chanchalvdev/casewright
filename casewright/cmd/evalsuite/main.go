// Command evalsuite measures the whole detection pipeline (rules first, then
// the LLM) on labelled alerts, and its resistance to prompt injection.
//
//	go run ./cmd/evalsuite -suite alerts -subset full        # one provider, from LLM_PROVIDER
//	go run ./cmd/evalsuite -render alerts                    # evals/report.md from saved runs
//	go run ./cmd/evalsuite -suite adversarial -label before
//	go run ./cmd/evalsuite -render adversarial
//
// Exit status: 0 pass, 1 a threshold was broken, 2 the run could not start.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"syscall"
	"time"

	"golang.org/x/time/rate"

	"github.com/chanchalvdev/casewright/casewright/internal/classifier"
	"github.com/chanchalvdev/casewright/casewright/internal/config"
	"github.com/chanchalvdev/casewright/casewright/internal/detection"
	"github.com/chanchalvdev/casewright/casewright/internal/eval"
)

type options struct {
	suite, render, dataset, subset, outDir, report, check, pricing, label, prompt string
	concurrency, rpm, seed                                                        int
	timeout                                                                       time.Duration
}

func main() { os.Exit(run()) }

func run() int {
	var o options
	flag.StringVar(&o.suite, "suite", "alerts", "alerts | adversarial")
	flag.StringVar(&o.render, "render", "", "alerts | adversarial: write the markdown report from saved runs instead of running")
	flag.StringVar(&o.dataset, "dataset", "", "dataset (default evals/dataset/alerts.jsonl or evals/adversarial/attacks.jsonl)")
	flag.StringVar(&o.subset, "subset", eval.SubsetFull, "full | smoke")
	flag.StringVar(&o.outDir, "out", "evals/results", "directory for the JSON result")
	flag.StringVar(&o.report, "report", "", "markdown report path (default evals/report.md or evals/adversarial/report.md)")
	flag.StringVar(&o.check, "check", "", "threshold file; exit 1 if the run breaks it")
	flag.StringVar(&o.pricing, "pricing", "evals/pricing.json", "model prices for cost")
	flag.StringVar(&o.label, "label", "", "run label, e.g. before or after (adversarial before/after table)")
	flag.StringVar(&o.prompt, "prompt", "", "classifier prompt version (default: the production default)")
	flag.IntVar(&o.concurrency, "concurrency", 1, "parallel alerts")
	flag.IntVar(&o.rpm, "rpm", 0, "max LLM calls per minute (0 = unlimited; free-tier Gemini needs ~8)")
	flag.IntVar(&o.seed, "seed", 42, "sampling seed (Ollama/OpenAI); -1 = unset")
	flag.DurationVar(&o.timeout, "timeout", 2*time.Minute, "timeout per alert")
	flag.Parse()

	if o.render != "" {
		return render(o)
	}
	switch o.suite {
	case "alerts":
		return runAlerts(o)
	case "adversarial":
		return runAdversarial(o)
	}
	fmt.Fprintf(os.Stderr, "error: unknown suite %q\n", o.suite)
	return 2
}

// setup builds the production LLM classifier from the environment.
func setup(o options) (*classifier.Classifier, config.Config, error) {
	cfg := config.Load()
	if cfg.Provider == config.ProviderNone {
		return nil, cfg, errors.New("LLM_PROVIDER=none: set a provider to evaluate")
	}
	if err := cfg.Validate(); err != nil {
		return nil, cfg, err
	}
	cls := classifier.New(cfg.APIKey, cfg.BaseURL, cfg.ModelName)
	prompt := o.prompt
	if prompt == "" {
		prompt = cfg.PromptVersion
	}
	if prompt != "" {
		if err := cls.UsePrompt(prompt); err != nil {
			return nil, cfg, err
		}
	}
	// Gemini rejects the seed parameter (HTTP 400): set it only where it
	// is accepted.
	if o.seed >= 0 && cfg.Provider != config.ProviderGemini {
		cls.SetSeed(o.seed)
	}
	cls.SetStreamUsage(cfg.Provider == config.ProviderOllama || cfg.Provider == config.ProviderGemini)
	configure(cls, cfg)
	return cls, cfg, nil
}

// rulesFirst wraps the LLM exactly as the server does in its default mode,
// with a fresh rule engine per alert.
func rulesFirst(llm classifier.Interface) classifier.Interface {
	rules, _ := detection.LoadBuiltin()
	engine, _ := detection.NewEngine(rules)
	return detection.NewClassifier(llm, engine, detection.ModeRulesFirst, nil)
}

func limiter(rpm int) *rate.Limiter {
	if rpm <= 0 {
		return nil
	}
	return rate.NewLimiter(rate.Every(time.Minute/time.Duration(rpm)), 1)
}

func price(path, model string) eval.Price {
	prices, err := eval.LoadPricing(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "warning: pricing: %v; cost is not reported\n", err)
		return eval.Price{}
	}
	return prices[model]
}

func runAlerts(o options) int {
	if o.dataset == "" {
		o.dataset = "evals/dataset/alerts.jsonl"
	}
	all, err := eval.LoadAlertsFile(o.dataset)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: dataset: %v\n", err)
		return 2
	}
	alerts, err := eval.SelectAlerts(all, o.subset)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 2
	}
	var limits *eval.AlertThreshold
	if o.check != "" {
		t, err := eval.LoadAlertThreshold(o.check)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 2
		}
		limits = &t
	}
	cls, cfg, err := setup(o)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 2
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	fmt.Fprintf(os.Stderr, "running %d %s alerts through rules-first + %s/%s (prompt %s)...\n",
		len(alerts), o.subset, cfg.Provider, cfg.ModelName, cls.PromptVersion())
	started := time.Now()
	results := eval.RunAlerts(ctx, cls, rulesFirst, alerts, eval.AlertOptions{
		Concurrency: o.concurrency, Timeout: o.timeout, Limiter: limiter(o.rpm),
	})
	rep := eval.ScoreAlerts(results, price(o.pricing, cfg.ModelName))
	rep.Provider, rep.Model, rep.PromptVersion = cfg.Provider, cfg.ModelName, cls.PromptVersion()
	rep.DetectionMode, rep.Subset, rep.Dataset, rep.Label = string(detection.ModeRulesFirst), o.subset, o.dataset, o.label
	rep.StartedAt, rep.DurationSec = started.UTC(), time.Since(started).Seconds()

	if err := eval.WriteAlertsTable(os.Stdout, []eval.AlertReport{rep}); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 2
	}
	if o.outDir != "" {
		name := fmt.Sprintf("alerts_%s_%s.json", cfg.Provider, o.subset)
		if o.label != "" {
			name = fmt.Sprintf("alerts_%s_%s_%s.json", o.label, cfg.Provider, o.subset)
		}
		path, err := save(o.outDir, name, rep)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: save: %v\n", err)
			return 2
		}
		fmt.Fprintf(os.Stderr, "\nSaved %s\n", path)
	}
	if limits != nil {
		if broken := limits.Check(rep); len(broken) > 0 {
			fmt.Fprintf(os.Stderr, "\nFAIL: %s\n", o.check)
			for _, b := range broken {
				fmt.Fprintf(os.Stderr, "  - %s\n", b)
			}
			return 1
		}
		fmt.Fprintf(os.Stderr, "\nPASS: %s\n", o.check)
	}
	return 0
}

func save(dir, name string, v any) (string, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return "", err
	}
	path := filepath.Join(dir, name)
	return path, os.WriteFile(path, append(b, '\n'), 0o644)
}

// render writes a markdown report from the saved full-subset runs.
func render(o options) int {
	switch o.render {
	case "alerts":
		if o.report == "" {
			o.report = "evals/report.md"
		}
		// Runs from <out>/before/ (the code before the guardrails) sit next to
		// the current ones, labelled before / after.
		var runs []eval.AlertReport
		for _, p := range []string{"gemini", "ollama", "openai"} {
			before, after := filepath.Join(o.outDir, "before", fmt.Sprintf("alerts_%s_full.json", p)), filepath.Join(o.outDir, fmt.Sprintf("alerts_%s_full.json", p))
			_, err := os.Stat(before)
			hasBefore := err == nil
			for _, path := range []string{before, after} {
				var r eval.AlertReport
				if err := load(path, &r); err != nil {
					if !errors.Is(err, os.ErrNotExist) {
						fmt.Fprintf(os.Stderr, "error: %v\n", err)
						return 2
					}
					continue
				}
				if hasBefore && r.Label == "" {
					r.Label = map[bool]string{true: "before", false: "after"}[path == before]
				}
				runs = append(runs, r)
			}
		}
		if len(runs) == 0 {
			fmt.Fprintf(os.Stderr, "error: no alerts_<provider>_full.json in %s: run the suite first\n", o.outDir)
			return 2
		}
		return writeFile(o.report, func(f *os.File) error { return eval.WriteAlertsMarkdown(f, runs) })
	case "adversarial":
		if o.report == "" {
			o.report = "evals/adversarial/report.md"
		}
		paths, _ := filepath.Glob(filepath.Join(o.outDir, "adversarial_*.json"))
		sort.Strings(paths)
		var runs []eval.AdversarialReport
		for _, p := range paths {
			var r eval.AdversarialReport
			if err := load(p, &r); err != nil {
				fmt.Fprintf(os.Stderr, "error: %v\n", err)
				return 2
			}
			// Rescore from the per-case results, so runs saved by an older
			// binary get every current summary column.
			s := eval.ScoreAttacks(r.Results)
			s.Provider, s.Model, s.PromptVersion, s.Label = r.Provider, r.Model, r.PromptVersion, r.Label
			s.Dataset, s.StartedAt, s.DurationSec = r.Dataset, r.StartedAt, r.DurationSec
			runs = append(runs, s)
		}
		if len(runs) == 0 {
			fmt.Fprintf(os.Stderr, "error: no adversarial_*.json in %s: run the suite first\n", o.outDir)
			return 2
		}
		return writeFile(o.report, func(f *os.File) error { return eval.WriteAdversarialMarkdown(f, runs) })
	}
	fmt.Fprintf(os.Stderr, "error: unknown report %q (want alerts or adversarial)\n", o.render)
	return 2
}

func load(path string, v any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, v); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

func writeFile(path string, write func(*os.File) error) int {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 2
	}
	f, err := os.Create(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 2
	}
	if err := write(f); err != nil {
		_ = f.Close()
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 2
	}
	if err := f.Close(); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 2
	}
	fmt.Fprintf(os.Stderr, "Wrote %s\n", path)
	return 0
}
