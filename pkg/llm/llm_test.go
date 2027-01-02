package llm

import (
	"io"
	"strings"
	"testing"
	"time"
)

func TestDetectProviderAndJSONUsage(t *testing.T) {
	obs := New(Config{Enabled: true, FailoverEnabled: true, FailoverRetries: 2})
	if p := obs.DetectProvider("api.openai.com:443", "/v1/chat/completions"); p != ProviderOpenAI {
		t.Fatalf("got %s", p)
	}
	if p := obs.DetectProvider("api.anthropic.com", "/v1/messages"); p != ProviderAnthropic {
		t.Fatalf("got %s", p)
	}
	if p := obs.DetectProvider("generativelanguage.googleapis.com", "/v1beta/models/gemini-2.5-flash:generateContent"); p != ProviderGemini {
		t.Fatalf("got %s", p)
	}
	if p := obs.DetectProvider("127.0.0.1:11434", "/api/chat"); p != ProviderOllama {
		t.Fatalf("got %s", p)
	}

	m, pt, ct := ParseResponseUsage(ProviderOpenAI, []byte(`{"model":"gpt-4o-mini","usage":{"prompt_tokens":1000,"completion_tokens":500}}`))
	if m != "gpt-4o-mini" || pt != 1000 || ct != 500 {
		t.Fatalf("unexpected openai usage: %s %d %d", m, pt, ct)
	}
	cost := EstimateCostUSD(m, pt, ct)
	if cost <= 0 {
		t.Fatalf("expected positive cost, got %f", cost)
	}

	m, pt, ct = ParseResponseUsage(ProviderAnthropic, []byte(`{"model":"claude-3-5-sonnet","usage":{"input_tokens":200,"output_tokens":300}}`))
	if m != "claude-3-5-sonnet" || pt != 200 || ct != 300 {
		t.Fatalf("unexpected anthropic usage: %s %d %d", m, pt, ct)
	}
}

func TestSSEStreamTracking(t *testing.T) {
	obs := New(Config{Enabled: true})
	sse := strings.Join([]string{
		`data: {"model":"gpt-4o","choices":[{"delta":{"content":"hi"}}]}`,
		``,
		`data: {"model":"gpt-4o","usage":{"prompt_tokens":120,"completion_tokens":40}}`,
		``,
		`data: [DONE]`,
		``,
	}, "\n")
	start := time.Now().Add(-50 * time.Millisecond)
	rc := obs.WrapStream(io.NopCloser(strings.NewReader(sse)), Call{
		Provider: ProviderOpenAI,
		Host:     "api.openai.com",
		Path:     "/v1/chat/completions",
		Stream:   true,
		Status:   200,
	}, start)
	if _, err := io.ReadAll(rc); err != nil {
		t.Fatal(err)
	}
	_ = rc.Close()

	st := obs.Stats()
	if st.Requests != 1 || st.PromptTokens != 120 || st.CompletionTokens != 40 || st.TotalTokens != 160 {
		t.Fatalf("unexpected stats: %+v", st)
	}
	if st.EstimatedCostUSD <= 0 || st.AvgTTFTMs <= 0 {
		t.Fatalf("expected cost and ttft > 0: %+v", st)
	}
	calls := obs.Calls(5)
	if len(calls) != 1 || calls[0].Model != "gpt-4o" {
		t.Fatalf("unexpected calls: %+v", calls)
	}
}
