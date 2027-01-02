package dlp

import (
	"strings"
	"testing"
)

func TestScannerRedactSecretsAndPII(t *testing.T) {
	s := New(Config{
		Enabled: true,
		Mode:    ModeRedact,
	})
	body := []byte(`{"msg":"key=sk-proj-1234567890abcdefghij123456 mail=alice@example.com phone=13812345678"}`)
	res := s.ScanRequest("api.openai.com", "POST", "/v1/chat/completions", body)
	if !res.Matched || !res.Redacted || res.Blocked {
		t.Fatalf("unexpected result: %+v", res)
	}
	got := string(res.Body)
	if strings.Contains(got, "sk-proj-1234567890") {
		t.Fatalf("openai key leaked: %s", got)
	}
	if !strings.Contains(got, "[REDACTED:OPENAI_KEY]") || !strings.Contains(got, "[REDACTED:EMAIL]") || !strings.Contains(got, "[REDACTED:CN_PHONE]") {
		t.Fatalf("missing redaction placeholders: %s", got)
	}
	st := s.Stats()
	if st.Hits != 1 || st.Redacted != 1 || st.ByRule["openai_api_key"] != 1 {
		t.Fatalf("unexpected stats: %+v", st)
	}
	evs := s.Events(10)
	if len(evs) != 1 || evs[0].Action != "redact" {
		t.Fatalf("unexpected events: %+v", evs)
	}
}

func TestScannerBlockAndAllowHost(t *testing.T) {
	s := New(Config{
		Enabled:    true,
		Mode:       ModeBlock,
		AllowHosts: []string{"*.internal.local"},
	})
	awsBody := []byte(`AWS_KEY=AKIAIOSFODNN7EXAMPLE`)
	res := s.ScanRequest("upload.example.com", "POST", "/v1", awsBody)
	if !res.Blocked || len(res.Findings) == 0 {
		t.Fatalf("expected block, got %+v", res)
	}
	allowed := s.ScanRequest("vault.internal.local", "POST", "/v1", awsBody)
	if allowed.Matched || allowed.Blocked {
		t.Fatalf("expected allowlisted host to bypass, got %+v", allowed)
	}
}

func TestScannerLuhnCreditCard(t *testing.T) {
	s := New(Config{Enabled: true, Mode: ModeAudit})
	invalid := s.ScanRequest("example.com", "POST", "/pay", []byte("card 4111-1111-1111-1112"))
	if invalid.Matched {
		t.Fatalf("expected invalid luhn to be ignored: %+v", invalid)
	}
	valid := s.ScanRequest("example.com", "POST", "/pay", []byte("card 4111-1111-1111-1111"))
	if !valid.Matched || valid.Blocked || valid.Redacted {
		t.Fatalf("expected valid luhn audit hit, got %+v", valid)
	}
}

func TestScannerCustomRule(t *testing.T) {
	r, ok := ParseRuleLine(`corp_secret=CORP-[0-9]{6}`)
	if !ok {
		t.Fatal("failed to parse custom rule")
	}
	s := New(Config{
		Enabled:         true,
		Mode:            ModeRedact,
		DisableBuiltins: true,
		CustomPatterns:  []Rule{r},
	})
	res := s.ScanRequest("api.example.com", "POST", "/x", []byte("token=CORP-123456"))
	if !res.Redacted || string(res.Body) != "token=[REDACTED:CORP_SECRET]" {
		t.Fatalf("unexpected custom redaction: %+v %q", res, string(res.Body))
	}
}
