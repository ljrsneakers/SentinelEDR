package reportpdf

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"
)

// TestUnixClientChromiumSmoke runs only in the isolated Docker gate. The renderer itself has no
// network or secrets; the test client shares only its Unix socket volume.
func TestUnixClientChromiumSmoke(t *testing.T) {
	socket := os.Getenv("REPORT_PDF_SMOKE_SOCKET")
	if socket == "" {
		t.Skip("REPORT_PDF_SMOKE_SOCKET not set")
	}
	rows := strings.Repeat(`<tr><td>高风险登录 / Critical login</td><td>45.9.148.99</td><td>critical</td></tr>`, 90)
	html := `<!DOCTYPE html>
<html lang="zh"><head><meta charset="utf-8"><title>SentinelEDR 安全分析报告</title><style>
body{font-family:"Noto Sans CJK SC",sans-serif;color:#1a1f2b;padding:24px}main.wrap{max-width:960px;margin:auto}
h1{color:#2b4c7e}table{width:100%;border-collapse:collapse}th,td{border:1px solid #d9dee7;padding:6px}th{background:#f5f7fa}
@media print{body{padding:0}thead{display:table-header-group}tr{break-inside:avoid}}
</style></head><body><main class="wrap"><h1>SentinelEDR 安全分析报告</h1>
<p>中英文渲染检查：攻击链、漏洞、自动响应 / Security findings and response.</p>
<table><thead><tr><th>事件</th><th>来源 IP</th><th>级别</th></tr></thead><tbody>` + rows + `</tbody></table></main></body></html>`
	client, err := NewUnixClient(socket)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	pdf, err := client.Render(ctx, html)
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidatePDF(pdf); err != nil {
		t.Fatal(err)
	}
	if output := os.Getenv("REPORT_PDF_SMOKE_OUTPUT"); output != "" {
		if err := os.WriteFile(output, pdf, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}
