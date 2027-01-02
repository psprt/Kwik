package llm

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"sync"
	"time"
)

// Provider identifies a recognized LLM API dialect.
type Provider string

const (
	ProviderUnknown   Provider = "unknown"
	ProviderOpenAI    Provider = "openai"
	ProviderAnthropic Provider = "anthropic"
	ProviderGemini    Provider = "gemini"
	ProviderOllama    Provider = "ollama"
)

// Config configures the semantic LLM API observer and optional failover retries.
type Config struct {
	Enabled         bool     `json:"enabled"`
	MaxCalls        int      `json:"max_calls,omitempty"`
	FailoverEnabled bool     `json:"failover_enabled,omitempty"`
	FailoverRetries int      `json:"failover_retries,omitempty"`
	ExtraHosts      []string `json:"extra_hosts,omitempty"`
}

// Call records telemetry for a single observed LLM API request.
type Call struct {
	ID               uint64    `json:"id"`
	Timestamp        time.Time `json:"timestamp"`
	Provider         Provider  `json:"provider"`
	Host             string    `json:"host"`
	Path             string    `json:"path"`
	Model            string    `json:"model"`
	Stream           bool      `json:"stream"`
	Status           int       `json:"status"`
	PromptTokens     int64     `json:"prompt_tokens"`
	CompletionTokens int64     `json:"completion_tokens"`
	TotalTokens      int64     `json:"total_tokens"`
	EstimatedCostUSD float64   `json:"estimated_cost_usd"`
	TTFTMs           float64   `json:"ttft_ms"`
	DurationMs       float64   `json:"duration_ms"`
	TokensPerSec     float64   `json:"tokens_per_sec"`
	RateLimited      bool      `json:"rate_limited"`
	Retried          int       `json:"retried,omitempty"`
}

// ProviderStats aggregates metrics for a single LLM provider.
type ProviderStats struct {
	Requests         uint64  `json:"requests"`
	PromptTokens     int64   `json:"prompt_tokens"`
	CompletionTokens int64   `json:"completion_tokens"`
	EstimatedCostUSD float64 `json:"estimated_cost_usd"`
	RateLimited      uint64  `json:"rate_limited"`
}

// ModelStats aggregates metrics for a single model identifier.
type ModelStats struct {
	Requests         uint64  `json:"requests"`
	PromptTokens     int64   `json:"prompt_tokens"`
	CompletionTokens int64   `json:"completion_tokens"`
	EstimatedCostUSD float64 `json:"estimated_cost_usd"`
}

// Stats summarizes cumulative LLM traffic observed by the gateway.
type Stats struct {
	Enabled          bool                      `json:"enabled"`
	FailoverEnabled  bool                      `json:"failover_enabled"`
	FailoverRetries  int                       `json:"failover_retries"`
	Requests         uint64                    `json:"requests"`
	RateLimited      uint64                    `json:"rate_limited"`
	Retries          uint64                    `json:"retries"`
	PromptTokens     int64                     `json:"prompt_tokens"`
	CompletionTokens int64                     `json:"completion_tokens"`
	TotalTokens      int64                     `json:"total_tokens"`
	EstimatedCostUSD float64                   `json:"estimated_cost_usd"`
	AvgTTFTMs        float64                   `json:"avg_ttft_ms"`
	AvgTokensPerSec  float64                   `json:"avg_tokens_per_sec"`
	ByProvider       map[string]*ProviderStats `json:"by_provider"`
	ByModel          map[string]*ModelStats    `json:"by_model"`
}

// Observer tracks LLM API calls, token usage, TTFT, throughput, and estimated USD cost.
type Observer struct {
	mu              sync.RWMutex
	enabled         bool
	failoverEnabled bool
	failoverRetries int
	extraHosts      []string
	maxCalls        int
	nextID          uint64
	calls           []Call

	requests         uint64
	rateLimited      uint64
	retries          uint64
	promptTokens     int64
	completionTokens int64
	estimatedCostUSD float64
	ttftSum          float64
	ttftCount        uint64
	tpsSum           float64
	tpsCount         uint64
	byProvider       map[string]*ProviderStats
	byModel          map[string]*ModelStats
}

// New constructs an Observer from Config.
func New(cfg Config) *Observer {
	o := &Observer{
		byProvider: make(map[string]*ProviderStats),
		byModel:    make(map[string]*ModelStats),
	}
	o.Apply(cfg)
	return o
}

// Apply updates configuration while preserving accumulated metrics.
func (o *Observer) Apply(cfg Config) {
	maxCalls := cfg.MaxCalls
	if maxCalls <= 0 {
		maxCalls = 200
	}
	retries := cfg.FailoverRetries
	if retries <= 0 {
		retries = 2
	}
	if retries > 5 {
		retries = 5
	}
	extra := make([]string, 0, len(cfg.ExtraHosts))
	for _, h := range cfg.ExtraHosts {
		h = strings.ToLower(strings.TrimSpace(h))
		if h != "" {
			extra = append(extra, h)
		}
	}
	o.mu.Lock()
	o.enabled = cfg.Enabled
	o.failoverEnabled = cfg.FailoverEnabled
	o.failoverRetries = retries
	o.extraHosts = extra
	o.maxCalls = maxCalls
	if len(o.calls) > maxCalls {
		o.calls = append([]Call(nil), o.calls[len(o.calls)-maxCalls:]...)
	}
	o.mu.Unlock()
}

// Enabled reports whether semantic LLM observation is active.
func (o *Observer) Enabled() bool {
	if o == nil {
		return false
	}
	o.mu.RLock()
	defer o.mu.RUnlock()
	return o.enabled
}

// FailoverPolicy returns whether retry/failover on 429/529/503 is active and the max retry count.
func (o *Observer) FailoverPolicy() (bool, int) {
	if o == nil {
		return false, 0
	}
	o.mu.RLock()
	defer o.mu.RUnlock()
	if !o.enabled || !o.failoverEnabled {
		return false, 0
	}
	return true, o.failoverRetries
}

// DetectProvider classifies a host+path pair into an LLM API dialect.
func (o *Observer) DetectProvider(host, path string) Provider {
	h := strings.ToLower(strings.TrimSpace(host))
	if idx := strings.IndexByte(h, ':'); idx > 0 {
		h = h[:idx]
	}
	p := strings.ToLower(path)

	switch {
	case strings.Contains(h, "anthropic.com") || strings.HasPrefix(p, "/v1/messages"):
		return ProviderAnthropic
	case strings.Contains(h, "generativelanguage.googleapis.com") || strings.Contains(p, ":generatecontent") || strings.Contains(p, ":streamgeneratecontent"):
		return ProviderGemini
	case strings.Contains(h, "ollama") || strings.HasPrefix(p, "/api/chat") || strings.HasPrefix(p, "/api/generate"):
		return ProviderOllama
	case strings.Contains(h, "openai.com") ||
		strings.Contains(h, "openrouter.ai") ||
		strings.Contains(h, "groq.com") ||
		strings.Contains(h, "deepseek.com") ||
		strings.Contains(h, "together.xyz") ||
		strings.Contains(h, "fireworks.ai") ||
		strings.Contains(h, "x.ai") ||
		strings.HasPrefix(p, "/v1/chat/completions") ||
		strings.HasPrefix(p, "/v1/responses") ||
		strings.HasPrefix(p, "/v1/completions"):
		return ProviderOpenAI
	}
	if o != nil {
		o.mu.RLock()
		extra := o.extraHosts
		o.mu.RUnlock()
		for _, eh := range extra {
			if h == eh || strings.HasSuffix(h, "."+eh) {
				return ProviderOpenAI
			}
		}
	}
	return ProviderUnknown
}

// ParseRequestMeta extracts model name and stream flag from an LLM JSON request body.
func ParseRequestMeta(body []byte) (model string, stream bool) {
	if len(body) == 0 {
		return "", false
	}
	var m struct {
		Model  string `json:"model"`
		Stream bool   `json:"stream"`
	}
	if err := json.Unmarshal(body, &m); err != nil {
		return "", false
	}
	return m.Model, m.Stream
}

// ParseResponseUsage extracts prompt/completion token counts and model name from a JSON or SSE response.
func ParseResponseUsage(provider Provider, body []byte) (model string, promptTokens, completionTokens int64) {
	if len(body) == 0 {
		return "", 0, 0
	}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) > 0 && trimmed[0] == '{' {
		return parseJSONUsage(provider, trimmed)
	}
	return parseSSEUsage(provider, body)
}

func parseJSONUsage(provider Provider, body []byte) (string, int64, int64) {
	switch provider {
	case ProviderAnthropic:
		var r struct {
			Model string `json:"model"`
			Usage struct {
				InputTokens  int64 `json:"input_tokens"`
				OutputTokens int64 `json:"output_tokens"`
			} `json:"usage"`
		}
		if json.Unmarshal(body, &r) == nil {
			return r.Model, r.Usage.InputTokens, r.Usage.OutputTokens
		}
	case ProviderGemini:
		var r struct {
			ModelVersion  string `json:"modelVersion"`
			UsageMetadata struct {
				PromptTokenCount     int64 `json:"promptTokenCount"`
				CandidatesTokenCount int64 `json:"candidatesTokenCount"`
			} `json:"usageMetadata"`
		}
		if json.Unmarshal(body, &r) == nil {
			return r.ModelVersion, r.UsageMetadata.PromptTokenCount, r.UsageMetadata.CandidatesTokenCount
		}
	case ProviderOllama:
		var r struct {
			Model           string `json:"model"`
			PromptEvalCount int64  `json:"prompt_eval_count"`
			EvalCount       int64  `json:"eval_count"`
		}
		if json.Unmarshal(body, &r) == nil {
			return r.Model, r.PromptEvalCount, r.EvalCount
		}
	default:
		var r struct {
			Model string `json:"model"`
			Usage struct {
				PromptTokens     int64 `json:"prompt_tokens"`
				CompletionTokens int64 `json:"completion_tokens"`
				InputTokens      int64 `json:"input_tokens"`
				OutputTokens     int64 `json:"output_tokens"`
			} `json:"usage"`
		}
		if json.Unmarshal(body, &r) == nil {
			pt := r.Usage.PromptTokens
			if pt == 0 {
				pt = r.Usage.InputTokens
			}
			ct := r.Usage.CompletionTokens
			if ct == 0 {
				ct = r.Usage.OutputTokens
			}
			return r.Model, pt, ct
		}
	}
	return "", 0, 0
}

func parseSSEUsage(provider Provider, body []byte) (string, int64, int64) {
	var model string
	var pt, ct int64
	sc := bufio.NewScanner(bytes.NewReader(body))
	sc.Buffer(make([]byte, 0, 4096), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		payload := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if payload == "" || payload == "[DONE]" || payload[0] != '{' {
			continue
		}
		data := []byte(payload)
		switch provider {
		case ProviderAnthropic:
			var ev struct {
				Type    string `json:"type"`
				Message struct {
					Model string `json:"model"`
					Usage struct {
						InputTokens  int64 `json:"input_tokens"`
						OutputTokens int64 `json:"output_tokens"`
					} `json:"usage"`
				} `json:"message"`
				Usage struct {
					InputTokens  int64 `json:"input_tokens"`
					OutputTokens int64 `json:"output_tokens"`
				} `json:"usage"`
			}
			if json.Unmarshal(data, &ev) == nil {
				if ev.Message.Model != "" {
					model = ev.Message.Model
				}
				if ev.Message.Usage.InputTokens > pt {
					pt = ev.Message.Usage.InputTokens
				}
				if ev.Message.Usage.OutputTokens > ct {
					ct = ev.Message.Usage.OutputTokens
				}
				if ev.Usage.InputTokens > pt {
					pt = ev.Usage.InputTokens
				}
				if ev.Usage.OutputTokens > ct {
					ct = ev.Usage.OutputTokens
				}
			}
		default:
			m, p, c := parseJSONUsage(provider, data)
			if m != "" {
				model = m
			}
			if p > pt {
				pt = p
			}
			if c > ct {
				ct = c
			}
		}
	}
	return model, pt, ct
}

// EstimateCostUSD estimates request cost using conservative per-1M token list pricing.
// Returns 0 for unknown/local models (e.g., Ollama).
func EstimateCostUSD(model string, promptTokens, completionTokens int64) float64 {
	m := strings.ToLower(strings.TrimSpace(model))
	var inPerM, outPerM float64
	switch {
	case strings.Contains(m, "claude") && strings.Contains(m, "opus"):
		inPerM, outPerM = 15.0, 75.0
	case strings.Contains(m, "claude") && strings.Contains(m, "sonnet"):
		inPerM, outPerM = 3.0, 15.0
	case strings.Contains(m, "claude") && strings.Contains(m, "haiku"):
		inPerM, outPerM = 0.80, 4.0
	case strings.Contains(m, "gpt-4o-mini"):
		inPerM, outPerM = 0.15, 0.60
	case strings.Contains(m, "gpt-4o"):
		inPerM, outPerM = 2.50, 10.0
	case strings.Contains(m, "gpt-4.1-mini"):
		inPerM, outPerM = 0.40, 1.60
	case strings.Contains(m, "gpt-4.1"):
		inPerM, outPerM = 2.00, 8.00
	case strings.Contains(m, "o3-mini") || strings.Contains(m, "o1-mini"):
		inPerM, outPerM = 1.10, 4.40
	case strings.Contains(m, "gemini") && strings.Contains(m, "pro"):
		inPerM, outPerM = 1.25, 10.0
	case strings.Contains(m, "gemini") && strings.Contains(m, "flash"):
		inPerM, outPerM = 0.15, 0.60
	case strings.Contains(m, "deepseek-reasoner") || strings.Contains(m, "deepseek-r1"):
		inPerM, outPerM = 0.55, 2.19
	case strings.Contains(m, "deepseek"):
		inPerM, outPerM = 0.27, 1.10
	default:
		return 0
	}
	return (float64(promptTokens)*inPerM + float64(completionTokens)*outPerM) / 1_000_000.0
}

// IsFailoverStatus reports whether an HTTP status warrants failover retry.
func IsFailoverStatus(code int) bool {
	return code == 429 || code == 529 || code == 503
}

// Record stores an observed Call and updates aggregate counters.
func (o *Observer) Record(c Call) Call {
	if o == nil {
		return c
	}
	if c.Timestamp.IsZero() {
		c.Timestamp = time.Now().UTC()
	}
	c.TotalTokens = c.PromptTokens + c.CompletionTokens
	if c.EstimatedCostUSD == 0 && c.TotalTokens > 0 {
		c.EstimatedCostUSD = EstimateCostUSD(c.Model, c.PromptTokens, c.CompletionTokens)
	}
	if c.DurationMs > 0 && c.CompletionTokens > 0 && c.TokensPerSec == 0 {
		c.TokensPerSec = float64(c.CompletionTokens) / (c.DurationMs / 1000.0)
	}
	if c.Status == 429 || c.Status == 529 {
		c.RateLimited = true
	}
	if c.Model == "" {
		c.Model = "unknown"
	}

	o.mu.Lock()
	o.nextID++
	c.ID = o.nextID
	o.requests++
	if c.RateLimited {
		o.rateLimited++
	}
	if c.Retried > 0 {
		o.retries += uint64(c.Retried)
	}
	o.promptTokens += c.PromptTokens
	o.completionTokens += c.CompletionTokens
	o.estimatedCostUSD += c.EstimatedCostUSD
	if c.TTFTMs > 0 {
		o.ttftSum += c.TTFTMs
		o.ttftCount++
	}
	if c.TokensPerSec > 0 {
		o.tpsSum += c.TokensPerSec
		o.tpsCount++
	}
	provKey := string(c.Provider)
	ps := o.byProvider[provKey]
	if ps == nil {
		ps = &ProviderStats{}
		o.byProvider[provKey] = ps
	}
	ps.Requests++
	ps.PromptTokens += c.PromptTokens
	ps.CompletionTokens += c.CompletionTokens
	ps.EstimatedCostUSD += c.EstimatedCostUSD
	if c.RateLimited {
		ps.RateLimited++
	}
	ms := o.byModel[c.Model]
	if ms == nil {
		ms = &ModelStats{}
		o.byModel[c.Model] = ms
	}
	ms.Requests++
	ms.PromptTokens += c.PromptTokens
	ms.CompletionTokens += c.CompletionTokens
	ms.EstimatedCostUSD += c.EstimatedCostUSD

	o.calls = append(o.calls, c)
	if len(o.calls) > o.maxCalls {
		o.calls = append([]Call(nil), o.calls[len(o.calls)-o.maxCalls:]...)
	}
	o.mu.Unlock()
	return c
}

// WrapStream wraps an io.ReadCloser to measure TTFT, total duration, and parse token usage on EOF/Close.
func (o *Observer) WrapStream(rc io.ReadCloser, base Call, start time.Time) io.ReadCloser {
	if o == nil || rc == nil {
		return rc
	}
	return &streamTracker{
		obs:   o,
		rc:    rc,
		base:  base,
		start: start,
	}
}

type streamTracker struct {
	obs      *Observer
	rc       io.ReadCloser
	base     Call
	start    time.Time
	firstAt  time.Time
	buf      bytes.Buffer
	bufCap   int
	recorded sync.Once
}

func (st *streamTracker) Read(p []byte) (int, error) {
	n, err := st.rc.Read(p)
	if n > 0 {
		if st.firstAt.IsZero() {
			st.firstAt = time.Now()
		}
		const maxCap = 2 << 20 // 2 MiB capture cap for usage parsing
		if st.buf.Len() < maxCap {
			rem := maxCap - st.buf.Len()
			if n < rem {
				st.buf.Write(p[:n])
			} else {
				st.buf.Write(p[:rem])
			}
		}
	}
	if err == io.EOF {
		st.finish()
	}
	return n, err
}

func (st *streamTracker) Close() error {
	err := st.rc.Close()
	st.finish()
	return err
}

func (st *streamTracker) finish() {
	st.recorded.Do(func() {
		now := time.Now()
		c := st.base
		c.DurationMs = float64(now.Sub(st.start).Microseconds()) / 1000.0
		if !st.firstAt.IsZero() {
			c.TTFTMs = float64(st.firstAt.Sub(st.start).Microseconds()) / 1000.0
		}
		model, pt, ct := ParseResponseUsage(c.Provider, st.buf.Bytes())
		if c.Model == "" && model != "" {
			c.Model = model
		}
		c.PromptTokens = pt
		c.CompletionTokens = ct
		st.obs.Record(c)
	})
}

// Stats returns a snapshot of aggregated LLM telemetry.
func (o *Observer) Stats() Stats {
	if o == nil {
		return Stats{
			ByProvider: map[string]*ProviderStats{},
			ByModel:    map[string]*ModelStats{},
		}
	}
	o.mu.RLock()
	defer o.mu.RUnlock()
	byProv := make(map[string]*ProviderStats, len(o.byProvider))
	for k, v := range o.byProvider {
		cp := *v
		byProv[k] = &cp
	}
	byMod := make(map[string]*ModelStats, len(o.byModel))
	for k, v := range o.byModel {
		cp := *v
		byMod[k] = &cp
	}
	var avgTTFT, avgTPS float64
	if o.ttftCount > 0 {
		avgTTFT = o.ttftSum / float64(o.ttftCount)
	}
	if o.tpsCount > 0 {
		avgTPS = o.tpsSum / float64(o.tpsCount)
	}
	return Stats{
		Enabled:          o.enabled,
		FailoverEnabled:  o.failoverEnabled,
		FailoverRetries:  o.failoverRetries,
		Requests:         o.requests,
		RateLimited:      o.rateLimited,
		Retries:          o.retries,
		PromptTokens:     o.promptTokens,
		CompletionTokens: o.completionTokens,
		TotalTokens:      o.promptTokens + o.completionTokens,
		EstimatedCostUSD: o.estimatedCostUSD,
		AvgTTFTMs:        avgTTFT,
		AvgTokensPerSec:  avgTPS,
		ByProvider:       byProv,
		ByModel:          byMod,
	}
}

// Calls returns recent LLM calls (newest first), capped at limit.
func (o *Observer) Calls(limit int) []Call {
	if o == nil {
		return nil
	}
	if limit <= 0 {
		limit = 50
	}
	o.mu.RLock()
	defer o.mu.RUnlock()
	n := len(o.calls)
	if n == 0 {
		return []Call{}
	}
	if limit > n {
		limit = n
	}
	out := make([]Call, 0, limit)
	for i := n - 1; i >= n-limit; i-- {
		out = append(out, o.calls[i])
	}
	return out
}
