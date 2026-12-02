package ai

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/sentineledr/center/internal/alerting/egress"
)

const maxProviderResponseBytes = 1 << 20

// openAICompatProvider targets any OpenAI-compatible chat-completions endpoint.
// It backs both the "local" provider (vLLM, Ollama's /v1, LocalAI — air-gapped /
// data-sovereignty deployments) and hosted OpenAI-compatible APIs such as
// DeepSeek. It intentionally uses stdlib net/http — no third-party client — so
// operators can point it at any compatible server. The reported provider name
// varies by preset so verdicts record which backend produced them.
type openAICompatProvider struct {
	name     string // provider label surfaced in Result.Provider ("local", "deepseek")
	endpoint string // base URL, e.g. http://127.0.0.1:8000/v1 or https://api.deepseek.com
	apiKey   string // bearer token (optional for local, required for hosted APIs)
	model    string
	maxTok   int
	client   *http.Client
}

// newOpenAICompat builds a provider for any OpenAI-compatible endpoint. Callers
// (newLocal, newDeepSeek) validate/default endpoint, model and key first.
func newOpenAICompat(name, endpoint, model string, cfg Config) *openAICompatProvider {
	return &openAICompatProvider{
		name:     name,
		endpoint: endpoint,
		apiKey:   cfg.APIKey,
		model:    model,
		maxTok:   cfg.MaxTokens,
		client: &http.Client{
			Timeout: cfg.Timeout,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
			// 显式 Transport:拨号器装配 egress 出网守卫,与 webhook/SMTP 告警投递面同策。
			// endpoint 由租户经 /settings/ai 配置,是与告警端点同类的"可配出网面",若不在
			// 拨号期按 IP 分类,租户管理员可把它指向云元数据/链路本地(169.254.169.254 IMDS)
			// 或其它非路由目标,让 center 从自身网络位面发起 SSRF。守卫在 DNS 解析后、TCP 建连
			// 前逐候选 IP 拦截,天然抵御 DNS 重绑定。刻意不设 Proxy:直连才能让守卫看到真实目标
			// IP,避免出网代理绕过;egress 策略放行 private/loopback,故一体机/离线部署把 local
			// provider 指向 127.0.0.1 或内网推理服务不受影响(见 egress 包注释)。
			Transport: &http.Transport{
				DialContext:         egress.Dialer(10 * time.Second).DialContext,
				TLSHandshakeTimeout: 10 * time.Second,
				DisableKeepAlives:   true,
			},
		},
	}
}

func newLocal(cfg Config) (Provider, error) {
	if cfg.Endpoint == "" {
		return nil, fmt.Errorf("local provider requires an endpoint (e.g. http://127.0.0.1:8000/v1)")
	}
	endpoint, err := normalizeProviderEndpoint(cfg.Endpoint)
	if err != nil {
		return nil, err
	}
	model := cfg.Model
	if model == "" {
		model = "local-model"
	}
	return newOpenAICompat("local", endpoint, model, cfg), nil
}

// normalizeProviderEndpoint 只接受无 userinfo/query/fragment 的 HTTP(S) 基址,
// 防止凭据藏进 URL 后经网络错误进入日志,也避免拼接 chat/completions 时产生歧义。
func normalizeProviderEndpoint(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return "", errors.New("ai provider endpoint must be an absolute HTTP(S) URL")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("ai provider endpoint must not contain userinfo, query, or fragment")
	}
	return strings.TrimRight(u.String(), "/"), nil
}

func (p *openAICompatProvider) Name() string  { return p.name }
func (p *openAICompatProvider) Model() string { return p.model }

type chatReq struct {
	Model       string        `json:"model"`
	Messages    []chatMessage `json:"messages"`
	MaxTokens   int           `json:"max_tokens,omitempty"`
	Temperature float64       `json:"temperature"`
}

type chatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type chatResp struct {
	Choices []struct {
		Message chatMessage `json:"message"`
	} `json:"choices"`
	Error *struct {
		Message string `json:"message"`
	} `json:"error"`
}

// Complete posts an OpenAI-style chat completion and returns the assistant text.
func (p *openAICompatProvider) Complete(ctx context.Context, system, user string) (string, error) {
	if p.client.Timeout == 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 60*time.Second)
		defer cancel()
	}
	body, err := json.Marshal(chatReq{
		Model:       p.model,
		MaxTokens:   p.maxTok,
		Temperature: 0,
		Messages: []chatMessage{
			{Role: "system", Content: system},
			{Role: "user", Content: user},
		},
	})
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.endpoint+"/chat/completions", bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	if p.apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+p.apiKey)
	}

	resp, err := p.client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		return "", fmt.Errorf("%s request failed", p.name)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxProviderResponseBytes+1))
	if err != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		return "", fmt.Errorf("%s response read failed", p.name)
	}
	if len(raw) > maxProviderResponseBytes {
		return "", fmt.Errorf("%s response exceeds %d bytes", p.name, maxProviderResponseBytes)
	}
	if resp.StatusCode/100 != 2 {
		return "", fmt.Errorf("%s endpoint returned HTTP status %d", p.name, resp.StatusCode)
	}

	var cr chatResp
	if err := json.Unmarshal(raw, &cr); err != nil {
		return "", fmt.Errorf("%s response JSON is invalid", p.name)
	}
	if cr.Error != nil {
		return "", fmt.Errorf("%s endpoint returned an error", p.name)
	}
	if len(cr.Choices) == 0 {
		return "", fmt.Errorf("%s endpoint returned no choices", p.name)
	}
	return cr.Choices[0].Message.Content, nil
}
