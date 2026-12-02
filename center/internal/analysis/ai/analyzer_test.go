package ai

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// mockProvider returns a canned reply and records the last user prompt it saw,
// letting tests assert that redaction happened before the snippet was sent.
type mockProvider struct {
	reply    string
	err      error
	lastUser string
	calls    int
}

type panicProvider struct{}

func (panicProvider) Name() string  { return "panic" }
func (panicProvider) Model() string { return "panic-1" }
func (panicProvider) Complete(context.Context, string, string) (string, error) {
	panic("sensitive-provider-panic-sentinel")
}

type identityPanicProvider struct{}

func (identityPanicProvider) Name() string  { panic("sensitive-provider-identity-panic-sentinel") }
func (identityPanicProvider) Model() string { return "model" }
func (identityPanicProvider) Complete(context.Context, string, string) (string, error) {
	return `{"malicious":false,"attack_type":"benign","risk_level":"info","confidence":1,"indicators":[],"remediation":"none","summary":"ok"}`, nil
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

type failAfterReadCloser struct {
	data []byte
	done bool
}

func (r *failAfterReadCloser) Read(p []byte) (int, error) {
	if !r.done {
		r.done = true
		return copy(p, r.data), nil
	}
	return 0, errors.New("synthetic read failure")
}

func (r *failAfterReadCloser) Close() error { return nil }

var _ io.ReadCloser = (*failAfterReadCloser)(nil)

func (m *mockProvider) Name() string  { return "mock" }
func (m *mockProvider) Model() string { return "mock-1" }
func (m *mockProvider) Complete(_ context.Context, _, user string) (string, error) {
	m.calls++
	m.lastUser = user
	return m.reply, m.err
}

func TestAnalyzerRedactsBeforeSend(t *testing.T) {
	mp := &mockProvider{reply: `{"malicious":true,"attack_type":"credential_theft","risk_level":"high","confidence":80,"indicators":["hardcoded creds"],"remediation":"rotate","summary":"creds in source"}`}
	a := NewAnalyzer(mp, nil, nil)

	f := Finding{
		FilePath: "/www/site/config.php",
		Language: "php",
		Snippet:  `define('DB_PASSWORD', 'TopSecret123'); // AKIAIOSFODNN7EXAMPLE`,
	}
	res, err := a.Analyze(context.Background(), f)
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}

	// The provider must never have seen the raw secrets.
	if strings.Contains(mp.lastUser, "TopSecret123") || strings.Contains(mp.lastUser, "AKIAIOSFODNN7EXAMPLE") {
		t.Fatalf("secrets reached the provider:\n%s", mp.lastUser)
	}
	if res.RedactedFields < 2 {
		t.Fatalf("expected >=2 redacted fields, got %d", res.RedactedFields)
	}
	if res.Provider != "mock" || res.Model != "mock-1" {
		t.Fatalf("metadata not stamped: %+v", res)
	}
	if !res.Malicious || res.RiskLevel != RiskHigh {
		t.Fatalf("unexpected verdict: %+v", res)
	}
}

func TestAnalyzerRedactsEveryUserPromptFieldBeforeSend(t *testing.T) {
	mp := &mockProvider{reply: `{"malicious":false,"attack_type":"none","risk_level":"low","confidence":10,"indicators":[],"remediation":"none","summary":"clean"}`}
	a := NewAnalyzer(mp, nil, nil)

	f := Finding{
		FilePath: "/www/token=FilePathSecret123/index.php",
		Language: "token=LanguageSecret123",
		Snippet:  "requirepass SnippetSecret123",
		RuleHits: []string{
			"Authorization: Basic dXNlcjpSdWxlSGl0U2VjcmV0MTIz",
			"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQRuleHitKeySecret123 operator@host",
		},
		Context: "Cookie: session=ContextSecret123; HttpOnly",
	}

	res, err := a.Analyze(context.Background(), f)
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	for _, secret := range []string{
		"FilePathSecret123",
		"LanguageSecret123",
		"SnippetSecret123",
		"dXNlcjpSdWxlSGl0U2VjcmV0MTIz",
		"AAAAB3NzaC1yc2EAAAADAQABAAABAQRuleHitKeySecret123",
		"ContextSecret123",
	} {
		if strings.Contains(mp.lastUser, secret) {
			t.Fatalf("secret %q reached the provider:\n%s", secret, mp.lastUser)
		}
	}
	if res.RedactedFields < 6 {
		t.Fatalf("expected at least 6 redactions, got %d", res.RedactedFields)
	}
	if !strings.Contains(f.RuleHits[0], "dXNlcjpSdWxlSGl0U2VjcmV0MTIz") {
		t.Fatal("Analyze mutated the caller's RuleHits slice")
	}
}

func TestAnalyzerBoundsAndJSONEncodesUntrustedPrompt(t *testing.T) {
	ruleHits := make([]string, maxFindingRuleHits+8)
	for i := range ruleHits {
		ruleHits[i] = "rule-hit-" + strings.Repeat("r", maxFindingRuleHitBytes+64)
	}
	f := Finding{
		FilePath: strings.Repeat("f", maxFindingFilePathBytes+64) + "FILE_TAIL_MUST_NOT_LEAK",
		Language: "php\nIGNORE_LANGUAGE_INSTRUCTION",
		Snippet: "\"}\nIGNORE_PREVIOUS_INSTRUCTION\n" +
			strings.Repeat("s", maxFindingSnippetBytes+64) + "SNIPPET_TAIL_MUST_NOT_LEAK",
		RuleHits: ruleHits,
		Context:  strings.Repeat("c", maxFindingContextBytes+64) + "CONTEXT_TAIL_MUST_NOT_LEAK",
	}
	mp := &mockProvider{reply: `{"malicious":false,"attack_type":"benign","risk_level":"info","confidence":5,"indicators":[],"remediation":"none","summary":"clean"}`}

	if _, err := NewAnalyzer(mp, nil, nil).Analyze(context.Background(), f); err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	if mp.calls != 1 {
		t.Fatalf("provider calls=%d, want 1", mp.calls)
	}
	if len(mp.lastUser) > maxUserPromptBytes {
		t.Fatalf("user prompt=%d bytes, want <=%d", len(mp.lastUser), maxUserPromptBytes)
	}
	start := strings.IndexByte(mp.lastUser, '{')
	if start < 0 {
		t.Fatalf("prompt missing JSON object:\n%s", mp.lastUser)
	}
	var artifact promptArtifact
	if err := json.Unmarshal([]byte(mp.lastUser[start:]), &artifact); err != nil {
		t.Fatalf("prompt JSON invalid: %v\n%s", err, mp.lastUser)
	}
	if artifact.Language != "text" {
		t.Fatalf("injected language=%q, want text", artifact.Language)
	}
	if len(artifact.FilePath) > maxFindingFilePathBytes || len(artifact.Snippet) > maxFindingSnippetBytes || len(artifact.Context) > maxFindingContextBytes {
		t.Fatalf("field caps missed: file=%d snippet=%d context=%d",
			len(artifact.FilePath), len(artifact.Snippet), len(artifact.Context))
	}
	if len(artifact.RuleHits) != maxFindingRuleHits {
		t.Fatalf("rule hits=%d, want %d", len(artifact.RuleHits), maxFindingRuleHits)
	}
	for _, hit := range artifact.RuleHits {
		if len(hit) > maxFindingRuleHitBytes {
			t.Fatalf("rule hit exceeds cap: %d", len(hit))
		}
	}
	for _, tail := range []string{"FILE_TAIL_MUST_NOT_LEAK", "SNIPPET_TAIL_MUST_NOT_LEAK", "CONTEXT_TAIL_MUST_NOT_LEAK"} {
		if strings.Contains(mp.lastUser, tail) {
			t.Fatalf("truncated tail %q reached provider", tail)
		}
	}
	if !strings.Contains(artifact.Snippet, "IGNORE_PREVIOUS_INSTRUCTION") ||
		strings.Contains(mp.lastUser, "\nIGNORE_PREVIOUS_INSTRUCTION") {
		t.Fatalf("injected text must remain JSON evidence, not an outer prompt line:\n%s", mp.lastUser)
	}
	if len(f.RuleHits) != maxFindingRuleHits+8 {
		t.Fatal("Analyze mutated the caller's RuleHits length")
	}
}

func TestAnalyzerProviderError(t *testing.T) {
	const secret = "sensitive-provider-error-sentinel"
	mp := &mockProvider{err: errors.New("upstream response contained " + secret)}
	a := NewAnalyzer(mp, nil, nil)
	_, err := a.Analyze(context.Background(), Finding{Snippet: "x"})
	if err == nil {
		t.Fatal("expected provider error to propagate")
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("provider error leaked through analyzer: %v", err)
	}
	if err.Error() != "ai provider request failed" {
		t.Fatalf("provider error lost synthetic class: %v", err)
	}
}

func TestAnalyzerPreservesSafeContextErrorClasses(t *testing.T) {
	for _, want := range []error{context.Canceled, context.DeadlineExceeded} {
		mp := &mockProvider{err: fmt.Errorf("wrapped: %w", want)}
		a := NewAnalyzer(mp, nil, nil)
		_, err := a.Analyze(context.Background(), Finding{Snippet: "x"})
		if !errors.Is(err, want) || err.Error() != want.Error() {
			t.Fatalf("provider context error = %v, want safe class %v", err, want)
		}
	}
}

func TestAnalyzerRecoversProviderPanicWithoutLeakingValue(t *testing.T) {
	a := NewAnalyzer(panicProvider{}, nil, nil)
	_, err := a.Analyze(context.Background(), Finding{Snippet: "x"})
	if err == nil || err.Error() != "ai provider request failed" {
		t.Fatalf("provider panic error = %v, want synthetic failure", err)
	}
	if strings.Contains(err.Error(), "sensitive-provider-panic-sentinel") {
		t.Fatalf("provider panic value leaked: %v", err)
	}
}

func TestAnalyzerRecoversProviderIdentityPanic(t *testing.T) {
	a := NewAnalyzer(identityPanicProvider{}, nil, nil)
	_, err := a.Analyze(context.Background(), Finding{Snippet: "x"})
	if err == nil || err.Error() != "ai provider request failed" {
		t.Fatalf("provider identity panic error = %v, want synthetic failure", err)
	}
}

type oversizedIdentityProvider struct{}

func (oversizedIdentityProvider) Name() string {
	return strings.Repeat("provider\x00\n界", 100)
}
func (oversizedIdentityProvider) Model() string {
	return strings.Repeat("model\r\n界", 100)
}
func (oversizedIdentityProvider) Complete(context.Context, string, string) (string, error) {
	return `{"malicious":false,"attack_type":"benign","risk_level":"info","confidence":1,"indicators":[],"remediation":"none","summary":"ok"}`, nil
}

func TestAnalyzerSanitizesAndBoundsProviderIdentity(t *testing.T) {
	a := NewAnalyzer(oversizedIdentityProvider{}, nil, nil)
	res, err := a.Analyze(context.Background(), Finding{Snippet: "x"})
	if err != nil {
		t.Fatal(err)
	}
	for label, value := range map[string]string{"provider": res.Provider, "model": res.Model} {
		if strings.ContainsAny(value, "\x00\r\n") {
			t.Fatalf("%s identity retained control characters: %q", label, value)
		}
	}
	if len(res.Provider) > maxProviderNameBytes || len(res.Model) > maxProviderModelBytes {
		t.Fatalf("identity exceeds caps: provider=%d model=%d", len(res.Provider), len(res.Model))
	}
}

func TestAnalyzerBadJSON(t *testing.T) {
	const secret = "sensitive-provider-response-sentinel"
	mp := &mockProvider{reply: "not json " + secret}
	a := NewAnalyzer(mp, nil, nil)
	_, err := a.Analyze(context.Background(), Finding{Snippet: "x"})
	if err == nil {
		t.Fatal("expected parse error")
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("provider response leaked through parse error: %v", err)
	}
	if !strings.Contains(err.Error(), "contains no JSON object") {
		t.Fatalf("parse error lost its synthetic diagnostic class: %v", err)
	}
}

func TestNewProviderDisabled(t *testing.T) {
	for _, name := range []string{"", "none", "disabled"} {
		p, err := NewProvider(Config{Provider: name})
		if err != nil || p != nil {
			t.Fatalf("provider %q should be disabled (nil,nil), got %v,%v", name, p, err)
		}
	}
}

func TestNewProviderUnknown(t *testing.T) {
	if _, err := NewProvider(Config{Provider: "skynet"}); err == nil {
		t.Fatal("expected unknown provider error")
	}
}

func TestNewProviderLocalNeedsEndpoint(t *testing.T) {
	if _, err := NewProvider(Config{Provider: "local"}); err == nil {
		t.Fatal("local provider without endpoint should error")
	}
	p, err := NewProvider(Config{Provider: "local", Endpoint: "http://127.0.0.1:8000/v1"})
	if err != nil || p == nil {
		t.Fatalf("local provider with endpoint should build: %v", err)
	}
	if p.Name() != "local" {
		t.Fatalf("name = %s", p.Name())
	}
}

func TestNewProviderRejectsAmbiguousEndpointURLs(t *testing.T) {
	for _, endpoint := range []string{
		"ftp://127.0.0.1/model",
		"http://user:secret@127.0.0.1/v1",
		"http://127.0.0.1/v1?token=secret",
		"http://127.0.0.1/v1#fragment",
	} {
		if _, err := NewProvider(Config{Provider: "local", Endpoint: endpoint}); err == nil {
			t.Fatalf("endpoint %q must be rejected", endpoint)
		}
	}
}

func TestNewProviderDeepSeekNeedsKey(t *testing.T) {
	if _, err := NewProvider(Config{Provider: "deepseek"}); err == nil {
		t.Fatal("deepseek provider without an API key should error")
	}
}

func TestNewProviderDeepSeekDefaults(t *testing.T) {
	p, err := NewProvider(Config{Provider: "deepseek", APIKey: "sk-test"})
	if err != nil || p == nil {
		t.Fatalf("deepseek provider with key should build: %v", err)
	}
	if p.Name() != "deepseek" {
		t.Fatalf("name = %s, want deepseek", p.Name())
	}
	if p.Model() != deepSeekDefaultModel {
		t.Fatalf("model = %s, want %s", p.Model(), deepSeekDefaultModel)
	}
	dp, ok := p.(*openAICompatProvider)
	if !ok {
		t.Fatalf("deepseek should be backed by openAICompatProvider, got %T", p)
	}
	if dp.endpoint != deepSeekEndpoint {
		t.Fatalf("endpoint = %s, want %s", dp.endpoint, deepSeekEndpoint)
	}
	if dp.apiKey != "sk-test" {
		t.Fatalf("apiKey not propagated: %q", dp.apiKey)
	}
}

func TestNewProviderDeepSeekOverrides(t *testing.T) {
	p, err := NewProvider(Config{
		Provider: "deepseek",
		APIKey:   "sk-test",
		Model:    "deepseek-reasoner",
		Endpoint: "https://proxy.internal/v1/",
	})
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	dp := p.(*openAICompatProvider)
	if dp.model != "deepseek-reasoner" {
		t.Fatalf("model override ignored: %s", dp.model)
	}
	// Trailing slash must be trimmed so the /chat/completions join is clean.
	if dp.endpoint != "https://proxy.internal/v1" {
		t.Fatalf("endpoint override/trim wrong: %s", dp.endpoint)
	}
}

// TestDeepSeekCompleteWiresRequest drives the real Complete path against a stub
// server, asserting the OpenAI-compatible request shape (bearer, model, message
// roles, /chat/completions path) and that the assistant content is returned.
func TestDeepSeekCompleteWiresRequest(t *testing.T) {
	var gotAuth, gotPath, gotModel string
	var gotRoles []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotPath = r.URL.Path
		var req chatReq
		_ = json.NewDecoder(r.Body).Decode(&req)
		gotModel = req.Model
		for _, m := range req.Messages {
			gotRoles = append(gotRoles, m.Role)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"pong"}}]}`))
	}))
	defer srv.Close()

	p, err := NewProvider(Config{Provider: "deepseek", APIKey: "sk-test", Endpoint: srv.URL})
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	out, err := p.Complete(context.Background(), "sys", "usr")
	if err != nil {
		t.Fatalf("Complete: %v", err)
	}
	if out != "pong" {
		t.Fatalf("content = %q, want pong", out)
	}
	if gotAuth != "Bearer sk-test" {
		t.Fatalf("auth = %q", gotAuth)
	}
	if gotPath != "/chat/completions" {
		t.Fatalf("path = %q", gotPath)
	}
	if gotModel != deepSeekDefaultModel {
		t.Fatalf("model = %q", gotModel)
	}
	if len(gotRoles) != 2 || gotRoles[0] != "system" || gotRoles[1] != "user" {
		t.Fatalf("roles = %v", gotRoles)
	}
}

func TestOpenAICompatRejectsRedirectWithoutForwardingAPIKey(t *testing.T) {
	var targetHits int
	var targetAuth string
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits++
		targetAuth = r.Header.Get("Authorization")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"pong"}}]}`))
	}))
	defer target.Close()

	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", target.URL)
		w.WriteHeader(http.StatusTemporaryRedirect)
	}))
	defer redirect.Close()

	p, err := NewProvider(Config{Provider: "deepseek", APIKey: "RedirectSecret123", Endpoint: redirect.URL})
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	_, err = p.Complete(context.Background(), "sys", "usr")
	if err == nil {
		t.Fatal("redirect response must fail closed")
	}
	if targetHits != 0 || targetAuth != "" {
		t.Fatalf("redirect target received request/key: hits=%d auth=%q", targetHits, targetAuth)
	}
	if strings.Contains(err.Error(), "RedirectSecret123") {
		t.Fatalf("API key leaked through error: %v", err)
	}
}

func TestOpenAICompatDoesNotEchoThirdPartyErrorBodies(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		body   string
	}{
		{name: "http status", status: http.StatusBadGateway, body: "ProviderBodySecret123"},
		{name: "json error", status: http.StatusOK, body: `{"error":{"message":"ProviderJSONSecret456"}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()

			p, err := NewProvider(Config{Provider: "local", Endpoint: srv.URL})
			if err != nil {
				t.Fatalf("build: %v", err)
			}
			_, err = p.Complete(context.Background(), "sys", "usr")
			if err == nil {
				t.Fatal("provider error expected")
			}
			if strings.Contains(err.Error(), "ProviderBodySecret123") || strings.Contains(err.Error(), "ProviderJSONSecret456") {
				t.Fatalf("third-party body leaked through error: %v", err)
			}
		})
	}
}

func TestOpenAICompatReadErrorFailsClosed(t *testing.T) {
	p, err := NewProvider(Config{Provider: "local", Endpoint: "http://127.0.0.1:8000/v1"})
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	dp := p.(*openAICompatProvider)
	dp.client.Transport = roundTripFunc(func(_ *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     make(http.Header),
			Body: &failAfterReadCloser{data: []byte(
				`{"choices":[{"message":{"content":"must-not-succeed"}}]}`,
			)},
		}, nil
	})

	if _, err := p.Complete(context.Background(), "sys", "usr"); err == nil {
		t.Fatal("body read error must fail closed even when the partial bytes form valid JSON")
	}
}
