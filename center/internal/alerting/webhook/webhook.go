// Package webhook 通过带 HMAC 签名的 JSON 请求投递安全告警。
package webhook

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/sentineledr/center/internal/alerting/egress"
)

const (
	minSecretBytes  = 32
	maxResponseBody = 4096
)

// Client 是无状态的签名 Webhook 投递器，可安全并发使用。
type Client struct {
	endpoint *url.URL
	secret   []byte
	http     *http.Client
	now      func() time.Time
	newID    func() (string, error)
}

type payload struct {
	Version    int    `json:"version"`
	Event      string `json:"event"`
	DeliveryID string `json:"delivery_id"`
	OccurredAt string `json:"occurred_at"`
	Text       string `json:"text"`
}

// New 校验运维提供的端点与密钥。默认只允许 HTTPS；显式 allowHTTP 仅用于受控内网。
func New(rawURL, secret string, allowHTTP bool) (*Client, error) {
	rawURL = strings.TrimSpace(rawURL)
	secret = strings.TrimSpace(secret)
	if rawURL == "" && secret == "" {
		return &Client{}, nil
	}
	if rawURL == "" {
		return nil, errors.New("webhook: ALERT_WEBHOOK_URL is required")
	}
	if len([]byte(secret)) < minSecretBytes {
		return nil, fmt.Errorf("webhook: HMAC secret must be at least %d bytes", minSecretBytes)
	}
	endpoint, err := url.Parse(rawURL)
	if err != nil || endpoint.Host == "" {
		return nil, errors.New("webhook: invalid endpoint URL")
	}
	if endpoint.User != nil || endpoint.Fragment != "" {
		return nil, errors.New("webhook: endpoint must not contain userinfo or fragment")
	}
	scheme := strings.ToLower(endpoint.Scheme)
	if scheme != "https" && (scheme != "http" || !allowHTTP) {
		return nil, errors.New("webhook: endpoint must use HTTPS")
	}

	return &Client{
		endpoint: endpoint,
		secret:   []byte(secret),
		http: &http.Client{
			Timeout: 10 * time.Second,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
			// 显式 Transport:拨号器装配 egress 出网守卫,拒绝云元数据/链路本地等目标
			// (租户可配 endpoint 的 SSRF 面)。刻意不设 Proxy——直连才能让守卫看到真实
			// 目标 IP,避免出网代理把守卫绕过;直连即新建 Transport 的零值语义。
			Transport: &http.Transport{
				DialContext:         egress.Dialer(10 * time.Second).DialContext,
				TLSHandshakeTimeout: 10 * time.Second,
				DisableKeepAlives:   true,
			},
		},
		now:   time.Now,
		newID: deliveryID,
	}, nil
}

// Enabled 报告端点与密钥是否均已通过启动时校验。
func (c *Client) Enabled() bool {
	return c != nil && c.endpoint != nil && len(c.secret) >= minSecretBytes
}

// Send 投递一次签名告警。响应内容不会进入错误或日志，避免第三方回包泄密。
func (c *Client) Send(ctx context.Context, text string) error {
	if !c.Enabled() {
		return errors.New("webhook: endpoint/secret not configured")
	}
	id, err := c.newID()
	if err != nil {
		return errors.New("webhook: delivery id generation failed")
	}
	now := c.now().UTC()
	body, err := json.Marshal(payload{
		Version: 1, Event: "security.alert", DeliveryID: id,
		OccurredAt: now.Format(time.RFC3339Nano), Text: text,
	})
	if err != nil {
		return errors.New("webhook: payload encoding failed")
	}
	timestamp := strconv.FormatInt(now.Unix(), 10)
	mac := hmac.New(sha256.New, c.secret)
	_, _ = mac.Write([]byte(timestamp + "."))
	_, _ = mac.Write(body)
	signature := "v1=" + hex.EncodeToString(mac.Sum(nil))

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint.String(), strings.NewReader(string(body)))
	if err != nil {
		return errors.New("webhook: request creation failed")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "SentinelEDR-Worker/1")
	req.Header.Set("X-SentinelEDR-Timestamp", timestamp)
	req.Header.Set("X-SentinelEDR-Signature", signature)
	req.Header.Set("X-SentinelEDR-Delivery", id)

	resp, err := c.http.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return errors.New("webhook: request failed")
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxResponseBody))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("webhook: unexpected HTTP status %d", resp.StatusCode)
	}
	return nil
}

func deliveryID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}
