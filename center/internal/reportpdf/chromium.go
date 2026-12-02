package reportpdf

import (
	"context"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

type Chromium struct {
	path string
}

func NewChromium(path string) (*Chromium, error) {
	if path == "" || strings.TrimSpace(path) != path || !filepath.IsAbs(path) {
		return nil, ErrUnavailable
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil || !filepath.IsAbs(resolved) {
		return nil, ErrUnavailable
	}
	info, err := os.Stat(resolved)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
		return nil, ErrUnavailable
	}
	return &Chromium{path: resolved}, nil
}

func (c *Chromium) Render(ctx context.Context, html string) ([]byte, error) {
	if c == nil || ctx == nil {
		return nil, ErrInvalidHTML
	}
	hardened, err := HardenPrintableHTML(html)
	if err != nil {
		return nil, err
	}
	tmp, err := os.MkdirTemp("", "sentineledr-pdf-*")
	if err != nil {
		return nil, ErrRenderFailed
	}
	defer func() {
		_ = os.RemoveAll(tmp)
	}()
	if err := os.Chmod(tmp, 0o700); err != nil {
		return nil, ErrRenderFailed
	}
	inputPath := filepath.Join(tmp, "report.html")
	outputPath := filepath.Join(tmp, "report.pdf")
	profilePath := filepath.Join(tmp, "profile")
	if err := os.WriteFile(inputPath, []byte(hardened), 0o600); err != nil {
		return nil, ErrRenderFailed
	}
	inputURL := (&url.URL{Scheme: "file", Path: filepath.ToSlash(inputPath)}).String()
	args := []string{
		"--headless", "--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage",
		"--disable-background-networking", "--disable-component-update", "--disable-default-apps",
		"--disable-extensions", "--disable-features=Translate,MediaRouter", "--disable-javascript",
		"--disable-plugins", "--disable-remote-fonts", "--disable-sync", "--metrics-recording-only",
		"--no-first-run", "--no-default-browser-check", "--no-pdf-header-footer",
		"--run-all-compositor-stages-before-draw", "--virtual-time-budget=1000",
		"--host-resolver-rules=MAP * 0.0.0.0", "--proxy-server=direct://", "--proxy-bypass-list=*",
		"--user-data-dir=" + profilePath, "--print-to-pdf=" + outputPath, inputURL,
	}
	cmd := exec.CommandContext(ctx, c.path, args...)
	cmd.Env = []string{"HOME=" + tmp, "LANG=C.UTF-8", "LC_ALL=C.UTF-8", "TMPDIR=" + tmp}
	cmd.Stdin = strings.NewReader("")
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	configureProcess(cmd)
	if err := cmd.Run(); err != nil {
		return nil, ErrRenderFailed
	}
	info, err := os.Stat(outputPath)
	if err != nil || !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > MaxPDFBytes {
		return nil, ErrInvalidPDF
	}
	pdf, err := os.ReadFile(outputPath)
	if err != nil || ValidatePDF(pdf) != nil {
		return nil, ErrInvalidPDF
	}
	return pdf, nil
}
