package ai

import (
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestParseResultPlainJSON(t *testing.T) {
	raw := `{"malicious":true,"attack_type":"php_webshell","risk_level":"critical","confidence":95,"indicators":["eval","base64_decode"],"remediation":"quarantine file","summary":"obfuscated webshell"}`
	res, err := parseResult([]byte(raw))
	if err != nil {
		t.Fatalf("parseResult: %v", err)
	}
	if !res.Malicious || res.AttackType != "php_webshell" || res.RiskLevel != RiskCritical || res.Confidence != 95 {
		t.Fatalf("unexpected result: %+v", res)
	}
}

func TestParseResultWithFencesAndProse(t *testing.T) {
	raw := "Here is my analysis:\n```json\n{\n \"malicious\": false,\n \"attack_type\": \"benign\",\n \"risk_level\": \"info\",\n \"confidence\": 20,\n \"indicators\": [],\n \"remediation\": \"none\",\n \"summary\": \"looks like a normal template\"\n}\n```\nHope that helps!"
	res, err := parseResult([]byte(raw))
	if err != nil {
		t.Fatalf("parseResult: %v", err)
	}
	if res.Malicious || res.RiskLevel != RiskInfo {
		t.Fatalf("unexpected result: %+v", res)
	}
}

func TestParseResultClampsAndInfersRisk(t *testing.T) {
	// confidence out of range, risk_level garbage -> inferred from malicious+confidence
	raw := `{"malicious":true,"attack_type":"backdoor","risk_level":"spicy","confidence":250,"indicators":["x"],"remediation":"y","summary":"z"}`
	res, err := parseResult([]byte(raw))
	if err != nil {
		t.Fatalf("parseResult: %v", err)
	}
	if res.Confidence != 100 {
		t.Fatalf("confidence not clamped: %d", res.Confidence)
	}
	if res.RiskLevel != RiskCritical { // malicious + high confidence
		t.Fatalf("risk not inferred: %s", res.RiskLevel)
	}
}

func TestParseResultNoJSON(t *testing.T) {
	const secret = "sensitive-provider-response-sentinel"
	_, err := parseResult([]byte("I cannot help with that. " + secret))
	if err == nil {
		t.Fatal("expected error when no JSON present")
	}
	if strings.Contains(err.Error(), secret) || err.Error() != "model response contains no JSON object" {
		t.Fatalf("unsafe or ambiguous no-JSON error: %v", err)
	}
}

func TestParseResultInvalidJSONUsesSyntheticError(t *testing.T) {
	const secret = "sensitive-provider-response-sentinel"
	raw := []byte(`{"malicious":"` + secret + `","confidence":}`)
	_, err := parseResult(raw)
	if err == nil {
		t.Fatal("expected invalid JSON error")
	}
	if strings.Contains(err.Error(), secret) || err.Error() != "model response JSON is invalid" {
		t.Fatalf("unsafe or ambiguous invalid-JSON error: %v", err)
	}
}

func TestParseResultBoundsAndCleansUntrustedFields(t *testing.T) {
	indicators := make([]string, maxResultIndicators+8)
	for i := range indicators {
		indicators[i] = "indicator\x00\n" + strings.Repeat("x", maxResultIndicatorBytes+64)
	}
	raw, err := json.Marshal(Result{
		Malicious:   true,
		AttackType:  "WebShell\n*[operator](https://evil.invalid)",
		RiskLevel:   RiskHigh,
		Confidence:  80,
		Indicators:  indicators,
		Remediation: "rotate\x00\n" + strings.Repeat("r", maxResultRemediationBytes+64),
		Summary:     "summary\x00\n" + strings.Repeat("s", maxResultSummaryBytes+64),
	})
	if err != nil {
		t.Fatalf("marshal fixture: %v", err)
	}

	res, err := parseResult(raw)
	if err != nil {
		t.Fatalf("parseResult: %v", err)
	}
	if len(res.Indicators) > maxResultIndicators {
		t.Fatalf("indicators=%d, want <=%d", len(res.Indicators), maxResultIndicators)
	}
	for _, field := range append([]string{res.AttackType, res.Remediation, res.Summary}, res.Indicators...) {
		if strings.ContainsAny(field, "\x00\r\n") || !utf8.ValidString(field) {
			t.Fatalf("untrusted control/invalid UTF-8 survived: %q", field)
		}
	}
	if len(res.AttackType) > maxResultAttackTypeBytes || len(res.Summary) > maxResultSummaryBytes || len(res.Remediation) > maxResultRemediationBytes {
		t.Fatalf("result fields exceed caps: type=%d summary=%d remediation=%d",
			len(res.AttackType), len(res.Summary), len(res.Remediation))
	}
	for _, indicator := range res.Indicators {
		if len(indicator) > maxResultIndicatorBytes {
			t.Fatalf("indicator exceeds cap: %d", len(indicator))
		}
	}
}

func TestParseResultRejectsOversizedResponse(t *testing.T) {
	raw := []byte(`{"malicious":true,"summary":"` + strings.Repeat("x", maxModelResponseBytes) + `"}`)
	if _, err := parseResult(raw); err == nil {
		t.Fatal("oversized model response must be rejected")
	}
}

func TestSanitizeModelTextDoesNotScanUnboundedTail(t *testing.T) {
	const maxBytes = 32
	raw := strings.Repeat(" ", maxBytes*4) + "UNBOUNDED_TAIL_SENTINEL"
	if got := SanitizeModelText(raw, maxBytes); got != "" {
		t.Fatalf("sanitizer scanned beyond raw-input budget: %q", got)
	}
}

func TestSanitizeModelTextInputLimitPreservesUTF8(t *testing.T) {
	const maxBytes = 8
	raw := strings.Repeat(" ", maxBytes*4-1) + "界" + "UNBOUNDED_TAIL_SENTINEL"
	got := SanitizeModelText(raw, maxBytes)
	if got != "" || !utf8.ValidString(got) {
		t.Fatalf("unsafe UTF-8 boundary result: %q", got)
	}
}

func TestExtractJSONObjectIgnoresBracesInStrings(t *testing.T) {
	in := `prefix {"summary":"has a } brace and { inside","confidence":1} suffix`
	got := extractJSONObject(in)
	want := `{"summary":"has a } brace and { inside","confidence":1}`
	if got != want {
		t.Fatalf("extractJSONObject=%q want %q", got, want)
	}
}

func TestBuildUserPromptIncludesContext(t *testing.T) {
	p := buildUserPrompt(Finding{
		FilePath: "/www/site/x.php",
		Language: "php",
		Snippet:  "eval($_POST['c']);",
		RuleHits: []string{"php_eval_post"},
	})
	for _, want := range []string{"/www/site/x.php", "php", "php_eval_post", "eval($_POST['c']);"} {
		if !contains(p, want) {
			t.Fatalf("prompt missing %q:\n%s", want, p)
		}
	}
}

func contains(s, sub string) bool {
	return len(sub) == 0 || (len(s) >= len(sub) && indexOf(s, sub) >= 0)
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
