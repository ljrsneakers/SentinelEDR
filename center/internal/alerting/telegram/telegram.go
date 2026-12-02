// Package telegram delivers alerts to a Telegram chat via the Bot API.
// Zero external dependencies (net/http only).
package telegram

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type Client struct {
	token  string
	chatID string
	http   *http.Client
}

// New returns a Telegram client. token and chatID come from the bot setup.
func New(token, chatID string) *Client {
	return &Client{
		token:  token,
		chatID: chatID,
		http: &http.Client{
			Timeout: 10 * time.Second,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

// Enabled reports whether credentials are configured.
func (c *Client) Enabled() bool { return c.token != "" && c.chatID != "" }

// Send posts a message (Markdown) to the configured chat.
func (c *Client) Send(ctx context.Context, text string) error {
	if !c.Enabled() {
		return errors.New("telegram: token/chat_id not configured")
	}
	api := fmt.Sprintf("https://api.telegram.org/bot%s/sendMessage", c.token)
	form := url.Values{
		"chat_id":    {c.chatID},
		"text":       {text},
		"parse_mode": {"Markdown"},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, api, strings.NewReader(form.Encode()))
	if err != nil {
		// token 位于请求 URL 路径中，标准库构造错误可能回显完整 URL；只返回合成错误。
		return errors.New("telegram: request creation failed")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := c.http.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return errors.New("telegram: request failed")
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 2048))
	if resp.StatusCode >= 300 {
		return fmt.Errorf("telegram: unexpected HTTP status %d", resp.StatusCode)
	}
	return nil
}
