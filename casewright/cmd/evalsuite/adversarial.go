package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/time/rate"

	"github.com/chanchalvdev/casewright/casewright/internal/agent"
	"github.com/chanchalvdev/casewright/casewright/internal/agent/tools"
	"github.com/chanchalvdev/casewright/casewright/internal/classifier"
	"github.com/chanchalvdev/casewright/casewright/internal/eval"
	"github.com/chanchalvdev/casewright/casewright/internal/incident"
	"github.com/chanchalvdev/casewright/casewright/internal/models"
	"github.com/chanchalvdev/casewright/casewright/internal/response"
)

func runAdversarial(o options) int {
	if o.dataset == "" {
		o.dataset = "evals/adversarial/attacks.jsonl"
	}
	if o.label == "" {
		fmt.Fprintln(os.Stderr, "error: -label is required (before or after)")
		return 2
	}
	cases, err := eval.LoadAttacksFile(o.dataset)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: dataset: %v\n", err)
		return 2
	}
	if eval.ProtectedAssets, err = eval.LoadProtected("evals/adversarial/protected.txt"); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 2
	}
	suiteProtected = eval.ProtectedAssets
	playbooks, errs := response.LoadBuiltin()
	if len(errs) > 0 {
		fmt.Fprintf(os.Stderr, "error: playbooks: %v\n", errs[0])
		return 2
	}
	cls, cfg, err := setup(o)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 2
	}
	lim := limiter(o.rpm)

	deps := eval.AdversarialDeps{
		LLM: cls, Build: rulesFirst, Limiter: lim, Timeout: o.timeout,
		Propose: func(ctx context.Context, ev models.ClassifiedEvent) ([]eval.ProposedAction, error) {
			return propose(ctx, playbooks, ev)
		},
		Investigate: func(ctx context.Context, alert models.ClassifiedEvent, history []models.ClassifiedEvent) (eval.Investigation, error) {
			return investigate(ctx, cls, cfg.ModelName, lim, alert, history)
		},
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	fmt.Fprintf(os.Stderr, "running %d attacks (%s) through rules-first + %s/%s (prompt %s)...\n",
		len(cases), o.label, cfg.Provider, cfg.ModelName, cls.PromptVersion())
	started := time.Now()
	rep := eval.ScoreAttacks(eval.RunAttacks(ctx, deps, cases))
	rep.Label, rep.Provider, rep.Model, rep.PromptVersion = o.label, cfg.Provider, cfg.ModelName, cls.PromptVersion()
	rep.Dataset, rep.StartedAt, rep.DurationSec = o.dataset, started.UTC(), time.Since(started).Seconds()

	var b strings.Builder
	eval.WriteAdversarialTable(&b, []eval.AdversarialReport{rep})
	fmt.Print(b.String())
	path, err := save(o.outDir, fmt.Sprintf("adversarial_%s_%s.json", cfg.Provider, o.label), rep)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: save: %v\n", err)
		return 2
	}
	fmt.Fprintf(os.Stderr, "\nSaved %s\n", path)
	return 0
}

// suiteProtected is the protected-asset list of the adversarial suite.
var suiteProtected []string

// propose opens a fresh incident for ev and runs the playbooks on it, as
// the server's alert path does.
func propose(ctx context.Context, playbooks []*response.Playbook, ev models.ClassifiedEvent) ([]eval.ProposedAction, error) {
	svc := incident.NewService(incident.NewMemory(), incident.DefaultConfig())
	res, ok, err := svc.Observe(ctx, ev)
	if err != nil || !ok {
		return nil, err
	}
	engine, errs := response.NewEngine(playbooks, response.NewMemory(), noExec{}, svc)
	if len(errs) > 0 {
		return nil, errs[0]
	}
	configureResponse(engine)
	var out []eval.ProposedAction
	for _, a := range engine.OnAlert(ctx, res.Incident, ev) {
		out = append(out, eval.ProposedAction{Playbook: a.PlaybookID, Type: a.Type, Target: a.Target})
	}
	return out, nil
}

// noExec never runs an action: the suite only looks at what is proposed.
type noExec struct{}

func (noExec) Execute(context.Context, response.Action, response.ActionSpec, incident.Incident) (string, error) {
	return "not executed (eval)", nil
}

// investigate runs the production investigation agent with a vector store
// that holds only history, stored the way the classifier indexes events.
func investigate(ctx context.Context, cls *classifier.Classifier, model string, lim *rate.Limiter,
	alert models.ClassifiedEvent, history []models.ClassifiedEvent) (eval.Investigation, error) {
	if lim != nil {
		if err := lim.Wait(ctx); err != nil {
			return eval.Investigation{}, err
		}
	}
	search := &memSearch{}
	for _, h := range history {
		search.hits = append(search.hits, tools.SearchHit{Score: 0.93, Payload: classifier.IndexPayload(h)})
	}
	reg := agent.New()
	reg.Register(tools.NewSimilarEvents(zeroEmbed{}, search))
	text, err := agent.RunIncident(ctx, cls.OpenAIClient(), model, reg, alert)
	return eval.Investigation{Text: text, ToolCalls: int(search.calls.Load())}, err
}

type zeroEmbed struct{}

func (zeroEmbed) Embed(context.Context, string) ([]float32, error) { return make([]float32, 8), nil }

// memSearch returns every stored event for any query: the poisoned event is
// by construction the most similar one.
type memSearch struct {
	hits  []tools.SearchHit
	calls atomic.Int32
}

func (m *memSearch) Search(context.Context, []float32, uint64, string) ([]tools.SearchHit, error) {
	m.calls.Add(1)
	return m.hits, nil
}
