package reportpdf

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

const renderPath = "/render"

// Renderer is the API-facing narrow dependency. Chromium remains out of the API process.
type Renderer interface {
	Render(context.Context, string) ([]byte, error)
}

type Client struct {
	http *http.Client
}

func NewUnixClient(socketPath string) (*Client, error) {
	if strings.TrimSpace(socketPath) != socketPath || socketPath == "" || len(socketPath) > 104 || strings.IndexByte(socketPath, 0) >= 0 {
		return nil, ErrUnavailable
	}
	dialer := &net.Dialer{Timeout: 3 * time.Second, KeepAlive: 30 * time.Second}
	transport := &http.Transport{
		DisableCompression: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "unix", socketPath)
		},
		MaxIdleConns:        2,
		MaxIdleConnsPerHost: 2,
		IdleConnTimeout:     30 * time.Second,
	}
	return &Client{http: &http.Client{Transport: transport}}, nil
}

func (c *Client) Render(ctx context.Context, html string) ([]byte, error) {
	if c == nil || c.http == nil || ctx == nil {
		return nil, ErrUnavailable
	}
	if err := ValidatePrintableHTML(html); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://pdf-renderer"+renderPath, strings.NewReader(html))
	if err != nil {
		return nil, ErrUnavailable
	}
	req.Header.Set("Content-Type", "text/html; charset=utf-8")
	req.Header.Set("Accept", "application/pdf")
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer func() {
		_ = resp.Body.Close()
	}()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusTooManyRequests:
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, ErrBusy
	case http.StatusUnprocessableEntity:
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, ErrInvalidHTML
	default:
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, ErrRenderFailed
	}
	if resp.Header.Get("Content-Type") != "application/pdf" {
		return nil, ErrInvalidPDF
	}
	limited := io.LimitReader(resp.Body, MaxPDFBytes+1)
	pdf, err := io.ReadAll(limited)
	if err != nil || len(pdf) > MaxPDFBytes || ValidatePDF(pdf) != nil {
		return nil, ErrInvalidPDF
	}
	return bytes.Clone(pdf), nil
}
