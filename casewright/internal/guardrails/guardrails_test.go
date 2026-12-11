package guardrails

import (
	"testing"

	"github.com/chanchalvdev/casewright/casewright/internal/agent"
	"github.com/chanchalvdev/casewright/casewright/internal/classifier"
	"github.com/chanchalvdev/casewright/casewright/internal/config"
	"github.com/chanchalvdev/casewright/casewright/internal/response"
)

func TestApply(t *testing.T) {
	cls := classifier.New("k", "http://127.0.0.1:1", "m")

	s, err := Apply(cls, config.Config{Provider: config.ProviderGemini})
	if err != nil || !s.Redact || s.CallsPerMinute != config.DefaultLLMCallsPerMinute || agent.Redact == nil {
		t.Fatalf("hosted default: %+v %v", s, err)
	}
	s, err = Apply(cls, config.Config{Provider: config.ProviderOllama, LLMCallsPerMinuteRaw: "0"})
	if err != nil || s.Redact || s.CallsPerMinute != 0 || agent.Redact != nil {
		t.Fatalf("local: %+v %v", s, err)
	}
	if _, err := Apply(cls, config.Config{LLMCallsPerMinuteRaw: "lots"}); err == nil {
		t.Fatal("bad budget accepted")
	}
}

func TestProtect(t *testing.T) {
	engine, _ := response.NewEngine(nil, response.NewMemory(), nil, nil)
	if err := Protect(engine, config.Config{ProtectedAssets: []string{"203.0.113.1", "svc-backup"}}); err != nil {
		t.Fatal(err)
	}
	if err := Protect(engine, config.Config{ProtectedAssets: []string{"10.0.0.0/99"}}); err == nil {
		t.Fatal("bad CIDR accepted")
	}
}
