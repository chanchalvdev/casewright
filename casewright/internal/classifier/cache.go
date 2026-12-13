package classifier

import (
	"container/list"
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/chanchalvdev/casewright/casewright/internal/models"
)

// verdictCache remembers the model's answer for events it has already seen,
// so a repeated log line (the same failed login every few seconds) costs one
// LLM call, not one per line. It stores the decoded answer, not the final
// verdict: guardVerdict runs again for every event, so per-event checks such
// as protected assets still apply to the new event.
type verdictCache struct {
	mu    sync.Mutex
	size  int
	ttl   time.Duration
	now   func() time.Time
	order *list.List // front = most recently used
	items map[string]*list.Element
}

type cacheEntry struct {
	key      string
	analysis models.LLMAnalysis
	issues   []string
	expires  time.Time
}

func newVerdictCache(size int, ttl time.Duration) *verdictCache {
	return &verdictCache{
		size:  size,
		ttl:   ttl,
		now:   time.Now,
		order: list.New(),
		items: make(map[string]*list.Element, size),
	}
}

func (c *verdictCache) get(key string) (models.LLMAnalysis, []string, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	el, ok := c.items[key]
	if !ok {
		return models.LLMAnalysis{}, nil, false
	}
	e := el.Value.(*cacheEntry)
	if c.now().After(e.expires) {
		c.order.Remove(el)
		delete(c.items, key)
		return models.LLMAnalysis{}, nil, false
	}
	c.order.MoveToFront(el)
	return e.analysis, slices.Clone(e.issues), true
}

func (c *verdictCache) put(key string, a models.LLMAnalysis, issues []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e := &cacheEntry{key: key, analysis: a, issues: slices.Clone(issues), expires: c.now().Add(c.ttl)}
	if el, ok := c.items[key]; ok {
		el.Value = e
		c.order.MoveToFront(el)
		return
	}
	c.items[key] = c.order.PushFront(e)
	for c.order.Len() > c.size {
		oldest := c.order.Back()
		c.order.Remove(oldest)
		delete(c.items, oldest.Value.(*cacheEntry).key)
	}
}

// volatileFields change on every occurrence of the same event without
// changing what it means, so they are left out of the cache key.
var volatileFields = map[string]bool{"process.pid": true, "source.port": true}

// cacheKey identifies an event by what the model would judge it on. The
// timestamp and PID are left out so repeats of one line share a key. For
// syslog the parsed message replaces the raw line (whose header holds the
// timestamp); other sources keep the raw line, as it may carry fields the
// message does not, and only exact repeats are worth trusting.
func cacheKey(model, promptVersion string, ev models.LogEvent) string {
	body := ev.Raw
	if ev.Source == "syslog" && ev.Message != "" {
		body = ev.Message
	}
	keys := make([]string, 0, len(ev.Fields))
	for k := range ev.Fields {
		if !volatileFields[k] {
			keys = append(keys, k)
		}
	}
	slices.Sort(keys)

	h := sha256.New()
	write := func(s string) {
		// Length-prefixed, so field boundaries cannot be forged by content.
		h.Write([]byte{byte(len(s) >> 24), byte(len(s) >> 16), byte(len(s) >> 8), byte(len(s))})
		h.Write([]byte(s))
	}
	for _, s := range []string{model, promptVersion, ev.Source, strings.ToLower(ev.Hostname), ev.AppName, body} {
		write(s)
	}
	for _, k := range keys {
		write(k)
		write(ev.Fields[k])
	}
	return hex.EncodeToString(h.Sum(nil))
}
