package classifier

import (
	"context"
	"testing"
	"time"

	"github.com/chanchalvdev/casewright/casewright/internal/models"
)

func syslogEvent(ts time.Time, pid, msg string) models.LogEvent {
	return models.LogEvent{
		Raw:       "<34>1 " + ts.Format(time.RFC3339) + " web01 sshd " + pid + " - " + msg,
		Message:   msg,
		Source:    "syslog",
		Hostname:  "web01",
		AppName:   "sshd",
		ProcID:    pid,
		Timestamp: ts,
		Fields:    map[string]string{"source.ip": "203.0.113.9", "process.pid": pid},
	}
}

func TestCacheReusesAnswerForRepeatedEvent(t *testing.T) {
	srv, bodies := recordingServer(t, validClassification)
	c := newTestClassifier(srv)
	c.SetCache(100, time.Hour)

	t0 := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	first, err := c.Classify(context.Background(), syslogEvent(t0, "100", "Failed password for root from 203.0.113.9"))
	if err != nil {
		t.Fatal(err)
	}
	// Same line, later timestamp and new PID: must not reach the model again.
	ev2 := syslogEvent(t0.Add(5*time.Second), "101", "Failed password for root from 203.0.113.9")
	second, err := c.Classify(context.Background(), ev2)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(bodies()); n != 1 {
		t.Fatalf("LLM calls = %d, want 1 (second event should be a cache hit)", n)
	}
	if second.AttackType != first.AttackType || second.Severity != first.Severity {
		t.Errorf("cached verdict %s/%s differs from first %s/%s", second.AttackType, second.Severity, first.AttackType, first.Severity)
	}
	if second.Event.ProcID != "101" {
		t.Errorf("cached result carries the old event (pid %s), want the new one", second.Event.ProcID)
	}
	if second.LLMUsage != nil {
		t.Errorf("cache hit reported token usage %+v, want none", second.LLMUsage)
	}

	// A different message is a different event.
	if _, err := c.Classify(context.Background(), syslogEvent(t0, "102", "Accepted password for root from 203.0.113.9")); err != nil {
		t.Fatal(err)
	}
	if n := len(bodies()); n != 2 {
		t.Fatalf("LLM calls = %d, want 2 after a new message", n)
	}
}

func TestCacheHitSkipsBudget(t *testing.T) {
	srv, bodies := recordingServer(t, validClassification)
	c := newTestClassifier(srv)
	c.SetCache(100, time.Hour)
	c.SetBudget(1)

	ev := sampleEvent()
	for i := range 3 {
		if _, err := c.Classify(context.Background(), ev); err != nil {
			t.Fatalf("call %d: %v (cache hits must not spend the budget)", i, err)
		}
	}
	if n := len(bodies()); n != 1 {
		t.Fatalf("LLM calls = %d, want 1", n)
	}
}

func TestCacheSkipsUnparseableAnswers(t *testing.T) {
	srv, bodies := recordingServer(t, "not json")
	c := newTestClassifier(srv)
	c.SetCache(100, time.Hour)

	for range 2 {
		ev, err := c.Classify(context.Background(), sampleEvent())
		if err != nil || !ev.NeedsReview {
			t.Fatalf("want needs-review result, got %+v, %v", ev, err)
		}
	}
	if n := len(bodies()); n != 2 {
		t.Fatalf("LLM calls = %d, want 2: a broken answer must be retried, not cached", n)
	}
}

func TestCacheOffByDefault(t *testing.T) {
	srv, bodies := recordingServer(t, validClassification)
	c := newTestClassifier(srv)
	for range 2 {
		if _, err := c.Classify(context.Background(), sampleEvent()); err != nil {
			t.Fatal(err)
		}
	}
	if n := len(bodies()); n != 2 {
		t.Fatalf("LLM calls = %d, want 2 without SetCache", n)
	}
}

func TestVerdictCacheEvictsAndExpires(t *testing.T) {
	now := time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC)
	vc := newVerdictCache(2, time.Minute)
	vc.now = func() time.Time { return now }
	a := models.LLMAnalysis{AttackType: "Brute Force"}

	vc.put("a", a, nil)
	vc.put("b", a, nil)
	vc.get("a") // a is now most recent; b is evicted next
	vc.put("c", a, nil)
	if _, _, ok := vc.get("b"); ok {
		t.Error("least recently used entry b was not evicted")
	}
	if _, _, ok := vc.get("a"); !ok {
		t.Error("recently used entry a was evicted")
	}

	now = now.Add(2 * time.Minute)
	if _, _, ok := vc.get("c"); ok {
		t.Error("expired entry c was returned")
	}
}

func TestCacheKey(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	base := syslogEvent(t0, "1", "Failed password for root")
	key := func(ev models.LogEvent) string { return cacheKey("m", "v3", ev) }

	if key(base) != key(syslogEvent(t0.Add(time.Hour), "2", "Failed password for root")) {
		t.Error("timestamp and PID changed the key")
	}
	otherHost := base
	otherHost.Hostname = "db01"
	otherIP := syslogEvent(t0, "1", "Failed password for root")
	otherIP.Fields["source.ip"] = "198.51.100.7"
	for name, ev := range map[string]models.LogEvent{"hostname": otherHost, "source.ip": otherIP} {
		if key(ev) == key(base) {
			t.Errorf("a different %s gave the same key", name)
		}
	}
	if cacheKey("other-model", "v3", base) == key(base) || cacheKey("m", "v2", base) == key(base) {
		t.Error("model or prompt version not part of the key")
	}

	// Non-syslog sources key on the whole raw line.
	j1 := models.LogEvent{Source: "json", Raw: `{"msg":"x","user":"a"}`, Message: "x"}
	j2 := models.LogEvent{Source: "json", Raw: `{"msg":"x","user":"b"}`, Message: "x"}
	if key(j1) == key(j2) {
		t.Error("JSON events with different raw lines share a key")
	}
}

func TestMaxOutputTokensSentOnlyWhenSet(t *testing.T) {
	srv, bodies := recordingServer(t, validClassification)
	c := newTestClassifier(srv)
	if _, err := c.Classify(context.Background(), sampleEvent()); err != nil {
		t.Fatal(err)
	}
	c.SetMaxOutputTokens(512)
	if _, err := c.Classify(context.Background(), sampleEvent()); err != nil {
		t.Fatal(err)
	}
	b := bodies()
	if _, ok := b[0]["max_tokens"]; ok {
		t.Errorf("max_tokens sent without a cap: %v", b[0]["max_tokens"])
	}
	if got := b[1]["max_tokens"]; got != float64(512) {
		t.Errorf("max_tokens = %v, want 512", got)
	}
}
