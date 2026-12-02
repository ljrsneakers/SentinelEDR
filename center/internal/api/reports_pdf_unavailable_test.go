package api

import (
	"bytes"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sentineledr/center/internal/reportpdf"
	"github.com/sentineledr/center/internal/storage"
)

// M4.506a / D-45（#211）：渲染器 sidecar 不可达/往返失败属于暂时不可用，必须与未配置渲染器
// 同为固定 503，而不是 500；其余渲染失败仍为 500，且任何分支都不记录或回显渲染器错误正文。
func TestGetReportPDFRendererUnavailableIs503(t *testing.T) {
	stored := storage.StoredReport{ReportMeta: apiTestReportMeta(apiTestReportID1, "html"), Content: apiReportHTML}
	path := "/api/v1/reports/" + apiTestReportID1 + "/pdf"
	assertUnavailable := func(t *testing.T, renderer reportpdf.Renderer, logs *bytes.Buffer, secrets ...string) {
		t.Helper()
		h := NewReportsHandler(&fakeReportService{stored: stored}, slog.New(slog.NewTextHandler(logs, nil)), renderer)
		mux := http.NewServeMux()
		h.Register(mux)
		rec := do(t, mux, path)
		if rec.Code != http.StatusServiceUnavailable ||
			rec.Body.String() != "{\"error\":\"PDF renderer unavailable\"}\n" ||
			rec.Header().Get("Content-Type") == "application/pdf" {
			t.Fatalf("status=%d headers=%v body=%q", rec.Code, rec.Header(), rec.Body.String())
		}
		if !strings.Contains(logs.String(), "category=get_report_pdf") {
			t.Fatalf("unavailable renderer must leave a fixed diagnostic category: %q", logs.String())
		}
		for _, secret := range secrets {
			if strings.Contains(logs.String(), secret) || strings.Contains(rec.Body.String(), secret) {
				t.Fatalf("renderer detail %q leaked: logs=%q body=%q", secret, logs.String(), rec.Body.String())
			}
		}
	}

	t.Run("sentinel", func(t *testing.T) {
		var logs bytes.Buffer
		assertUnavailable(t, &fakePDFRenderer{err: reportpdf.ErrUnavailable}, &logs)
	})

	t.Run("wrapped sentinel", func(t *testing.T) {
		var logs bytes.Buffer
		assertUnavailable(t, &fakePDFRenderer{err: fmt.Errorf("dial unix /secret/socket: %w", reportpdf.ErrUnavailable)},
			&logs, "/secret/socket")
	})

	t.Run("real client to a missing socket", func(t *testing.T) {
		dir, err := os.MkdirTemp("", "m4506pdf")
		if err != nil {
			t.Fatal(err)
		}
		defer os.RemoveAll(dir)
		socket := filepath.Join(dir, "missing.sock")
		client, err := reportpdf.NewUnixClient(socket)
		if err != nil {
			t.Fatal(err)
		}
		var logs bytes.Buffer
		assertUnavailable(t, client, &logs, socket)
	})

	t.Run("real client to a peer that hangs up", func(t *testing.T) {
		dir, err := os.MkdirTemp("", "m4506pdf")
		if err != nil {
			t.Fatal(err)
		}
		defer os.RemoveAll(dir)
		socket := filepath.Join(dir, "hangup.sock")
		listener, err := net.Listen("unix", socket)
		if err != nil {
			t.Skipf("unix sockets unavailable: %v", err)
		}
		defer listener.Close()
		go func() {
			for {
				conn, acceptErr := listener.Accept()
				if acceptErr != nil {
					return
				}
				_ = conn.Close()
			}
		}()
		client, err := reportpdf.NewUnixClient(socket)
		if err != nil {
			t.Fatal(err)
		}
		var logs bytes.Buffer
		assertUnavailable(t, client, &logs, socket)
	})

	t.Run("other render failures stay 500", func(t *testing.T) {
		for _, renderErr := range []error{reportpdf.ErrRenderFailed, reportpdf.ErrInvalidPDF, reportpdf.ErrInvalidHTML} {
			rec := do(t, newReportsMuxWithPDF(&fakeReportService{stored: stored}, &fakePDFRenderer{err: renderErr}), path)
			if rec.Code != http.StatusInternalServerError {
				t.Fatalf("err=%v status=%d body=%q", renderErr, rec.Code, rec.Body.String())
			}
		}
	})
}
