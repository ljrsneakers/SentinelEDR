package reportpdf

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

const validHTML = `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>x</title><style>body{color:#111}</style></head>
<body><main class="wrap"><p>safe</p></main></body></html>`

var validPDF = []byte("%PDF-1.7\n1 0 obj\n<<>>\nendobj\n%%EOF\n")

func TestValidatePrintableHTML(t *testing.T) {
	if err := ValidatePrintableHTML(validHTML); err != nil {
		t.Fatalf("valid html rejected: %v", err)
	}
	for _, bad := range []string{
		"", strings.Repeat("x", MaxHTMLBytes+1), strings.Replace(validHTML, "<p>", "<script>", 1),
		strings.Replace(validHTML, "<p>", `<img src="http://127.0.0.1/x">`, 1),
		strings.Replace(validHTML, "color:#111", `background:url(file:///etc/passwd)`, 1),
		strings.Replace(validHTML, "<p>", `<p onclick="alert(1)">`, 1),
		// Tamper-defense must survive the markup-scoped checks: a real attribute on a
		// real (allowed) tag, and a real @import inside the single real <style> block.
		strings.Replace(validHTML, "<body>", `<body onload="alert(1)">`, 1),
		strings.Replace(validHTML, "color:#111", `@import "http://127.0.0.1/x"`, 1),
	} {
		if err := ValidatePrintableHTML(bad); !errors.Is(err, ErrInvalidHTML) {
			t.Fatalf("bad html accepted: %q", bad)
		}
	}
}

// TestValidatePrintableHTMLAcceptsInertSecurityProse pins the false-positive fix: a report whose
// text nodes describe a web attack (the common case for this product) renders through html/template
// with every dynamic '<'/'>' escaped, so CSS/attribute tokens like url(, @import, behavior:,
// -moz-binding, ` src=`, ` onerror=`, ` href=` appear only as inert text. They must not be mistaken
// for markup and must not permanently break PDF export.
func TestValidatePrintableHTMLAcceptsInertSecurityProse(t *testing.T) {
	const prose = `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>x</title><style>body{color:#111}</style></head>
<body><main class="wrap"><p class="prose">The web shell abused a CSS @import url(//attacker) sink and set an ` +
		`onerror= handler; it injected &lt;img src=x onerror=alert(1)&gt; and rewrote href= targets. Watch for ` +
		`-moz-binding and behavior: payloads.</p></main></body></html>`
	if err := ValidatePrintableHTML(prose); err != nil {
		t.Fatalf("inert security prose rejected: %v", err)
	}
}

func TestHardenPrintableHTML(t *testing.T) {
	hardened, err := HardenPrintableHTML(validHTML)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(hardened, "default-src 'none'") || strings.Count(hardened, "Content-Security-Policy") != 1 {
		t.Fatalf("missing CSP: %s", hardened)
	}
}

func TestValidatePDF(t *testing.T) {
	if err := ValidatePDF(validPDF); err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][]byte{
		nil,
		[]byte("not-pdf%%EOF"),
		[]byte("%PDF-1.7\nmissing eof"),
		append([]byte("%PDF-1.7\n"), make([]byte, MaxPDFBytes)...),
	} {
		if err := ValidatePDF(bad); !errors.Is(err, ErrInvalidPDF) {
			t.Fatalf("bad PDF accepted: %d bytes", len(bad))
		}
	}
}

func TestHTTPHandler(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		h := NewHTTPHandler(func(context.Context, string) ([]byte, error) { return validPDF, nil })
		req := httptest.NewRequest(http.MethodPost, renderPath, strings.NewReader(validHTML))
		req.Header.Set("Content-Type", "text/html; charset=utf-8")
		req.Header.Set("Accept", "application/pdf")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/pdf" || rec.Body.String() != string(validPDF) {
			t.Fatalf("unexpected response: code=%d headers=%v body=%q", rec.Code, rec.Header(), rec.Body.String())
		}
	})
	t.Run("invalid input never calls renderer", func(t *testing.T) {
		called := false
		h := NewHTTPHandler(func(context.Context, string) ([]byte, error) { called = true; return validPDF, nil })
		req := httptest.NewRequest(http.MethodPost, renderPath, strings.NewReader(strings.Replace(validHTML, "<p>", "<script>", 1)))
		req.Header.Set("Content-Type", "text/html; charset=utf-8")
		req.Header.Set("Accept", "application/pdf")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnprocessableEntity || called {
			t.Fatalf("code=%d called=%v", rec.Code, called)
		}
	})
	t.Run("panic is isolated", func(t *testing.T) {
		h := NewHTTPHandler(func(context.Context, string) ([]byte, error) { panic("secret") })
		req := httptest.NewRequest(http.MethodPost, renderPath, strings.NewReader(validHTML))
		req.Header.Set("Content-Type", "text/html; charset=utf-8")
		req.Header.Set("Accept", "application/pdf")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusInternalServerError || rec.Body.Len() != 0 {
			t.Fatalf("code=%d body=%q", rec.Code, rec.Body.String())
		}
	})
}

func TestGateRejectsConcurrentRender(t *testing.T) {
	gate := NewGate(1)
	entered := make(chan struct{})
	release := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, _ = gate.Run(context.Background(), func(context.Context, string) ([]byte, error) {
			close(entered)
			<-release
			return validPDF, nil
		}, validHTML)
	}()
	<-entered
	if _, err := gate.Run(context.Background(), func(context.Context, string) ([]byte, error) {
		return validPDF, nil
	}, validHTML); !errors.Is(err, ErrBusy) {
		t.Fatalf("want busy, got %v", err)
	}
	close(release)
	wg.Wait()
}
