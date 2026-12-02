// Package email delivers alerts through an operator-managed SMTP server.
// The client requires STARTTLS and returns only synthetic errors so server
// replies and credentials can never flow into Worker logs.
package email

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/mail"
	"net/smtp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/sentineledr/center/internal/alerting/egress"
)

const (
	MaxServerBytes     = 512
	MaxUsernameBytes   = 320
	MaxPasswordBytes   = 4096
	MaxAddressBytes    = 320
	MaxRecipients      = 50
	defaultTimeout     = 10 * time.Second
	maxAlertMessageLen = 16 << 10
)

var errUnavailable = errors.New("email: delivery unavailable")

type Client struct {
	server   string
	host     string
	username string
	password string
	from     string
	to       []string
	timeout  time.Duration
}

// New validates the complete SMTP credential group. Empty input disables the
// environment fallback; partial or unsafe input is rejected.
func New(server, username, password, from, recipients string) (*Client, error) {
	if server == "" && username == "" && password == "" && from == "" && recipients == "" {
		return &Client{}, nil
	}
	if !validText(server, MaxServerBytes) || !validText(username, MaxUsernameBytes) ||
		!validText(password, MaxPasswordBytes) || !validAddress(from) {
		return nil, errUnavailable
	}
	host, rawPort, err := net.SplitHostPort(server)
	if err != nil || host == "" || strings.TrimSpace(host) != host {
		return nil, errUnavailable
	}
	port, err := strconv.Atoi(rawPort)
	if err != nil || port < 1 || port > 65535 {
		return nil, errUnavailable
	}
	to, err := parseRecipients(recipients)
	if err != nil {
		return nil, errUnavailable
	}
	return &Client{server: server, host: host, username: username, password: password,
		from: from, to: to, timeout: defaultTimeout}, nil
}

func (c *Client) Enabled() bool {
	return c != nil && c.server != "" && c.host != "" && c.username != "" &&
		c.password != "" && c.from != "" && len(c.to) > 0
}

func (c *Client) Send(ctx context.Context, text string) error {
	if ctx == nil || !c.Enabled() || text == "" || len(text) > maxAlertMessageLen || !utf8.ValidString(text) {
		return errUnavailable
	}
	conn, err := c.dial(ctx)
	if err != nil {
		return contextOrUnavailable(ctx)
	}
	defer func() { _ = conn.Close() }()
	deadline := time.Now().Add(c.timeout)
	if value, ok := ctx.Deadline(); ok && value.Before(deadline) {
		deadline = value
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return errUnavailable
	}
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.Close()
		case <-done:
		}
	}()
	defer close(done)

	client, err := smtp.NewClient(conn, c.host)
	if err != nil {
		return contextOrUnavailable(ctx)
	}
	defer func() { _ = client.Close() }()
	if ok, _ := client.Extension("STARTTLS"); !ok {
		return errUnavailable
	}
	if err := client.StartTLS(&tls.Config{MinVersion: tls.VersionTLS12, ServerName: c.host}); err != nil {
		return contextOrUnavailable(ctx)
	}
	if err := client.Auth(smtp.PlainAuth("", c.username, c.password, c.host)); err != nil {
		return contextOrUnavailable(ctx)
	}
	if err := client.Mail(c.from); err != nil {
		return contextOrUnavailable(ctx)
	}
	for _, recipient := range c.to {
		if err := client.Rcpt(recipient); err != nil {
			return contextOrUnavailable(ctx)
		}
	}
	writer, err := client.Data()
	if err != nil {
		return contextOrUnavailable(ctx)
	}
	message := buildMessage(c.from, c.to, text)
	if _, err := writer.Write([]byte(message)); err != nil {
		_ = writer.Close()
		return contextOrUnavailable(ctx)
	}
	if err := writer.Close(); err != nil {
		return contextOrUnavailable(ctx)
	}
	if err := client.Quit(); err != nil {
		return contextOrUnavailable(ctx)
	}
	return nil
}

func parseRecipients(value string) ([]string, error) {
	if value == "" || len(value) > MaxRecipients*(MaxAddressBytes+1) || !utf8.ValidString(value) {
		return nil, errUnavailable
	}
	parts := strings.Split(value, ",")
	if len(parts) == 0 || len(parts) > MaxRecipients {
		return nil, errUnavailable
	}
	out := make([]string, 0, len(parts))
	seen := make(map[string]struct{}, len(parts))
	for _, part := range parts {
		address := strings.TrimSpace(part)
		if !validAddress(address) {
			return nil, errUnavailable
		}
		key := strings.ToLower(address)
		if _, exists := seen[key]; exists {
			return nil, errUnavailable
		}
		seen[key] = struct{}{}
		out = append(out, address)
	}
	return out, nil
}

func validAddress(value string) bool {
	if !validText(value, MaxAddressBytes) {
		return false
	}
	parsed, err := mail.ParseAddress(value)
	return err == nil && parsed.Name == "" && parsed.Address == value
}

func validText(value string, maxBytes int) bool {
	if value == "" || len(value) > maxBytes || !utf8.ValidString(value) || strings.TrimSpace(value) != value {
		return false
	}
	for _, r := range value {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func buildMessage(from string, to []string, text string) string {
	var body strings.Builder
	w := bufio.NewWriter(&body)
	_, _ = fmt.Fprintf(w, "From: %s\r\nTo: %s\r\n", from, strings.Join(to, ", "))
	_, _ = w.WriteString("Subject: [SentinelEDR] Security alert\r\n")
	_, _ = w.WriteString("MIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n")
	_, _ = w.WriteString("Content-Transfer-Encoding: 8bit\r\n\r\n")
	_, _ = w.WriteString(strings.ReplaceAll(strings.ReplaceAll(text, "\r\n", "\n"), "\n", "\r\n"))
	_, _ = w.WriteString("\r\n")
	_ = w.Flush()
	return body.String()
}

// dial connects to the configured SMTP server through an egress-guarded dialer. A tenant
// controls c.server, so the guard rejects cloud-metadata/link-local and other never-legitimate
// targets at dial time (post-resolution, DNS-rebinding-safe); private/loopback relays stay
// reachable for self-hosted deployments.
func (c *Client) dial(ctx context.Context) (net.Conn, error) {
	return egress.Dialer(c.timeout).DialContext(ctx, "tcp", c.server)
}

func contextOrUnavailable(ctx context.Context) error {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	return errUnavailable
}
