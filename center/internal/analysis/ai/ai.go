// Package ai provides LLM-backed analysis of suspicious code/log snippets
// surfaced by the detection pipeline (webshell candidates, obfuscated PHP,
// anomalous access-log bursts, ...). It runs center-side so no model
// credentials ever touch an endpoint.
//
// Design goals:
//   - Provider abstraction, selected at runtime via Config:
//     "deepseek" (hosted OpenAI-compatible API, the project default — cheap
//     enough to escalate more candidates for finer-grained scanning),
//     "anthropic" (Claude via the official SDK, highest-quality judgment), or
//     "local" (any OpenAI-compatible endpoint: vLLM/Ollama/LocalAI) for
//     air-gapped / data-sovereignty deployments.
//   - Sensitive-data redaction: secrets are masked before any snippet leaves
//     the process, regardless of provider (defense in depth for the cloud path).
//   - Structured result: every provider returns the same validated Result so
//     downstream scoring/alerting is provider-agnostic.
package ai

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// RiskLevel mirrors the center severity vocabulary.
type RiskLevel string

const (
	RiskInfo     RiskLevel = "info"
	RiskLow      RiskLevel = "low"
	RiskMedium   RiskLevel = "medium"
	RiskHigh     RiskLevel = "high"
	RiskCritical RiskLevel = "critical"
)

func validRisk(r RiskLevel) bool {
	switch r {
	case RiskInfo, RiskLow, RiskMedium, RiskHigh, RiskCritical:
		return true
	}
	return false
}

// Finding is the input to analysis: a suspicious artifact plus context that
// helps the model judge it (where it came from, what local rules flagged it).
type Finding struct {
	FilePath string   // e.g. /www/wwwroot/site/wp-content/uploads/x.php
	Language string   // php, bash, js, sql, log, ...
	Snippet  string   // the code/log excerpt (redacted before send)
	RuleHits []string // local rules/heuristics that flagged this
	Context  string   // optional surrounding notes
}

const (
	maxFindingFilePathBytes = 4096
	maxFindingLanguageBytes = 64
	maxFindingSnippetBytes  = 64 << 10
	maxFindingRuleHits      = 32
	maxFindingRuleHitBytes  = 512
	maxFindingContextBytes  = 8 << 10
	maxUserPromptBytes      = 256 << 10
	promptTruncatedMarker   = "\n[TRUNCATED]"
)

// Result is the structured verdict returned to the pipeline.
type Result struct {
	Malicious      bool      `json:"malicious"`
	AttackType     string    `json:"attack_type"` // webshell, backdoor, sql_injection, ...
	RiskLevel      RiskLevel `json:"risk_level"`  // info|low|medium|high|critical
	Confidence     int       `json:"confidence"`  // 0-100
	Indicators     []string  `json:"indicators"`  // concrete IOCs / reasons
	Remediation    string    `json:"remediation"` // recommended action
	Summary        string    `json:"summary"`     // one-line human summary
	Provider       string    `json:"provider"`    // filled by Analyzer
	Model          string    `json:"model"`       // filled by Analyzer
	RedactedFields int       `json:"redacted_fields"`
}

// Provider is a single-shot chat completion over a system + user prompt. Both
// the Anthropic and local providers implement it.
type Provider interface {
	Name() string
	Model() string
	Complete(ctx context.Context, system, user string) (string, error)
}

// ProviderResolver 按组织解析当前 Provider。管理面动态设置实现该接口；nil Provider
// 表示该组织显式关闭 AI，error 表示配置源暂不可用且调用方应安全降级。
type ProviderResolver interface {
	ProviderFor(ctx context.Context, orgID string) (Provider, error)
}

const (
	maxProviderNameBytes  = 64
	maxProviderModelBytes = 128
)

// ProviderInfo 是经共享信任边界清洗后的模型身份，可安全进入 finding/report/log。
type ProviderInfo struct {
	Name  string
	Model string
}

// InspectProvider 在同一 goroutine 安全读取 Provider 身份方法。身份是扩展代码返回的
// 不可信元数据，必须恢复 panic、清除控制字符并限制长度。
func InspectProvider(provider Provider) (info ProviderInfo, err error) {
	defer func() {
		if recover() != nil {
			info = ProviderInfo{}
			err = errors.New("ai provider request failed")
		}
	}()
	if provider == nil {
		return ProviderInfo{}, errors.New("ai provider request failed")
	}
	info.Name = SanitizeModelText(provider.Name(), maxProviderNameBytes)
	info.Model = SanitizeModelText(provider.Model(), maxProviderModelBytes)
	if info.Name == "" {
		return ProviderInfo{}, errors.New("ai provider request failed")
	}
	if info.Model == "" {
		info.Model = "unknown"
	}
	return info, nil
}

// CompleteProvider 是调用任意 Provider 的统一不可信边界。SDK/扩展实现可能返回携密
// error，甚至 panic；调用方只接收安全 context 分类或固定合成错误，绝不接触 recovered value。
func CompleteProvider(ctx context.Context, provider Provider, system, user string) (raw string, info ProviderInfo, err error) {
	defer func() {
		if recover() != nil {
			raw = ""
			info = ProviderInfo{}
			err = errors.New("ai provider request failed")
		}
	}()
	info, err = InspectProvider(provider)
	if err != nil {
		return "", ProviderInfo{}, err
	}
	raw, err = provider.Complete(ctx, system, user)
	if err == nil {
		return raw, info, nil
	}
	switch {
	case errors.Is(err, context.Canceled):
		return "", ProviderInfo{}, context.Canceled
	case errors.Is(err, context.DeadlineExceeded):
		return "", ProviderInfo{}, context.DeadlineExceeded
	default:
		return "", ProviderInfo{}, errors.New("ai provider request failed")
	}
}

// Config selects and configures the provider.
type Config struct {
	Provider  string        // "deepseek" | "anthropic" | "local" | "" / "none" (disabled)
	Model     string        // model id; sensible per-provider default if empty
	APIKey    string        // deepseek/anthropic: API key; local: optional bearer
	Endpoint  string        // base URL for OpenAI-compatible providers (local; overrides DeepSeek default)
	MaxTokens int           // response cap; default 1024
	Timeout   time.Duration // per-request timeout; default 60s
}

func (c Config) withDefaults() Config {
	if c.MaxTokens <= 0 {
		c.MaxTokens = 1024
	}
	if c.Timeout <= 0 {
		c.Timeout = 60 * time.Second
	}
	return c
}

// NewProvider builds the configured provider. It returns (nil, nil) when AI is
// disabled ("" / "none") so callers can treat a nil provider as "feature off".
func NewProvider(cfg Config) (Provider, error) {
	cfg = cfg.withDefaults()
	switch strings.ToLower(strings.TrimSpace(cfg.Provider)) {
	case "", "none", "disabled":
		return nil, nil
	case "deepseek":
		return newDeepSeek(cfg)
	case "anthropic", "claude":
		return newAnthropic(cfg)
	case "local", "openai-compatible", "vllm", "ollama":
		return newLocal(cfg)
	default:
		return nil, fmt.Errorf("unknown ai provider %q", cfg.Provider)
	}
}

// Analyzer redacts, prompts, calls the provider and parses the verdict.
type Analyzer struct {
	provider Provider
	redactor *Redactor
	log      *slog.Logger
}

// NewAnalyzer wires a provider with a redactor (a default redactor is used when
// r is nil). provider must be non-nil.
func NewAnalyzer(provider Provider, r *Redactor, log *slog.Logger) *Analyzer {
	if r == nil {
		r = NewRedactor()
	}
	return &Analyzer{provider: provider, redactor: r, log: log}
}

// Analyze 对 user prompt 的全部动态字段做出口脱敏,再调用模型并返回校验后的结果。
// Finding 的每个字段都可能来自不可信事件,不能只保护 Snippet。
func (a *Analyzer) Analyze(ctx context.Context, f Finding) (Result, error) {
	f, n := a.redactFinding(f)
	user := buildUserPrompt(f)
	if len(user) > maxUserPromptBytes {
		return Result{}, fmt.Errorf("ai user prompt exceeds %d bytes", maxUserPromptBytes)
	}
	raw, providerInfo, err := CompleteProvider(ctx, a.provider, systemPrompt, user)
	if err != nil {
		return Result{}, err
	}

	res, err := parseResult([]byte(raw))
	if err != nil {
		return Result{}, fmt.Errorf("parse ai result from %s: %w", providerInfo.Name, err)
	}
	res.Provider = providerInfo.Name
	res.Model = providerInfo.Model
	res.RedactedFields = n
	if a.log != nil {
		a.log.Debug("ai analysis complete",
			"file", f.FilePath, "provider", res.Provider, "model", res.Model,
			"malicious", res.Malicious, "risk", res.RiskLevel, "confidence", res.Confidence,
			"redacted", n)
	}
	return res, nil
}

// redactFinding 在拼装 prompt 前逐字段脱敏,避免 Cookie 等行级规则跨越字段边界,
// 同时复制 RuleHits,不修改调用方持有的切片。
func (a *Analyzer) redactFinding(f Finding) (Finding, int) {
	total := 0
	redact := func(s string, maxBytes int) string {
		out, n := a.redactor.Redact(s)
		total += n
		return clampPromptEvidence(out, maxBytes)
	}

	f.FilePath = redact(f.FilePath, maxFindingFilePathBytes)
	f.Language = normalizeFindingLanguage(redact(f.Language, maxFindingLanguageBytes))
	f.Snippet = redact(f.Snippet, maxFindingSnippetBytes)
	f.Context = redact(f.Context, maxFindingContextBytes)
	if len(f.RuleHits) > maxFindingRuleHits {
		f.RuleHits = f.RuleHits[:maxFindingRuleHits]
	}
	f.RuleHits = append([]string(nil), f.RuleHits...)
	for i := range f.RuleHits {
		f.RuleHits[i] = redact(f.RuleHits[i], maxFindingRuleHitBytes)
	}
	return f, total
}

// clampPromptEvidence 保留代码换行,清除无研判价值的控制字符,再按 UTF-8 边界夹取。
// 脱敏必须先于夹取,避免在凭据中间截断后留下无法识别的敏感前缀。
func clampPromptEvidence(s string, maxBytes int) string {
	if maxBytes <= 0 || s == "" {
		return ""
	}
	s = strings.ToValidUTF8(s, "�")
	var b strings.Builder
	b.Grow(min(len(s), maxBytes))
	for _, r := range s {
		switch {
		case r == '\n', r == '\r', r == '\t':
			b.WriteRune(r)
		case unicode.IsControl(r):
			b.WriteByte(' ')
		default:
			b.WriteRune(r)
		}
	}
	s = b.String()
	if len(s) <= maxBytes {
		return s
	}
	if maxBytes <= len(promptTruncatedMarker) {
		return truncatePromptUTF8(s, maxBytes)
	}
	return truncatePromptUTF8(s, maxBytes-len(promptTruncatedMarker)) + promptTruncatedMarker
}

func truncatePromptUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

func normalizeFindingLanguage(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		return "text"
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '.' || c == '_' || c == '-' {
			continue
		}
		return "text"
	}
	return s
}
