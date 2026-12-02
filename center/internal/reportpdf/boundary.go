package reportpdf

import (
	"bytes"
	"errors"
	"regexp"
	"strings"
	"unicode/utf8"
)

const (
	MaxHTMLBytes = 1 << 20
	MaxPDFBytes  = 16 << 20
)

var (
	ErrBusy           = errors.New("pdf renderer busy")
	ErrInvalidHTML    = errors.New("invalid printable html")
	ErrInvalidPDF     = errors.New("invalid pdf output")
	ErrUnavailable    = errors.New("pdf renderer unavailable")
	ErrRenderFailed   = errors.New("pdf render failed")
	errUnsafeHTMLAttr = regexp.MustCompile(`(?i)\s(?:on[a-z0-9_-]+|src|srcdoc|href)\s*=`)
)

// forbiddenHTMLTags 是必须整篇拒绝的活动/取资源元素起始串。它们都以 '<' 开头，而
// analysis/report 走 html/template：任何动态字段里的 '<' 都被转义成 &lt;，故这些串只可能
// 出现在被篡改注入的真实标签里——对整篇匹配不会误伤"叙述里提到某标签名"的合法正文。
var forbiddenHTMLTags = [...]string{
	"<script", "<iframe", "<frame", "<object", "<embed", "<link", "<base",
	"<img", "<video", "<audio", "<source", "<form", "<input", "<button",
	"<textarea", "<select", "<meta http-equiv",
}

// forbiddenStyleFragments 是 CSS 取资源/绑定标记。它们不带 '<'，只有落在真实 <style> 块或
// 标签属性里才会被浏览器当 CSS 解释；作为裸子串出现在 html/template 转义后的文本节点里
// （如执行摘要在描述一次 CSS 注入）完全惰性。因此只在"标记扫描面"（标签内部 + <style>
// 内容）上匹配，绝不对整篇文本匹配——后者正是把合法安全叙述误判成畸形、令 PDF 导出永久
// 500 的根因。errUnsafeHTMLAttr 同理只在标记扫描面上跑。
var forbiddenStyleFragments = [...]string{"url(", "@import", "behavior:", "-moz-binding"}

// ValidatePrintableHTML accepts only the self-contained, print-ready document shape emitted by
// analysis/report. Stored report rows remain untrusted: active content and resource-bearing tags
// are rejected before a browser process sees the document.
func ValidatePrintableHTML(html string) error {
	if len(html) == 0 || len(html) > MaxHTMLBytes || !utf8.ValidString(html) {
		return ErrInvalidHTML
	}
	lower := strings.ToLower(html)
	if !strings.HasPrefix(lower, "<!doctype html>") ||
		strings.Count(html, "<head>") != 1 || strings.Count(html, "</head>") != 1 ||
		!strings.Contains(lower, `<meta charset="utf-8">`) ||
		!strings.Contains(lower, `<main class="wrap">`) ||
		!strings.HasSuffix(strings.TrimSpace(lower), "</html>") ||
		strings.Count(lower, "<style>") != 1 || strings.Count(lower, "</style>") != 1 {
		return ErrInvalidHTML
	}
	for _, fragment := range forbiddenHTMLTags {
		if strings.Contains(lower, fragment) {
			return ErrInvalidHTML
		}
	}
	scan := markupScanTarget(lower)
	for _, fragment := range forbiddenStyleFragments {
		if strings.Contains(scan, fragment) {
			return ErrInvalidHTML
		}
	}
	if errUnsafeHTMLAttr.MatchString(scan) {
		return ErrInvalidHTML
	}
	return nil
}

// markupScanTarget 返回浏览器会当作标记或样式解释的字节：所有标签内部（字面 '<'…'>' 之间）
// 加上唯一 <style> 块的内容，剔除 HTML 文本节点。因为报告经 html/template 渲染，动态值只落
// 在文本节点且其 '<'/'>' 已转义成 &lt;/&gt;，故字面 '<'…'>' 跨度只来自固定模板骨架；被篡改
// 注入的真实标签/样式仍落在此面上。把 CSS 子串与属性检查限定于此，既保留对篡改行的防御，
// 又不会匹配仅"提到" url(、@import 或某属性名的惰性正文。未闭合的 '<' 保守地把其后全部并入。
func markupScanTarget(lower string) string {
	var b strings.Builder
	for i := 0; i < len(lower); {
		lt := strings.IndexByte(lower[i:], '<')
		if lt < 0 {
			break
		}
		start := i + lt
		rel := strings.IndexByte(lower[start:], '>')
		if rel < 0 {
			b.WriteString(lower[start:])
			b.WriteByte('\n')
			break
		}
		b.WriteString(lower[start : start+rel+1])
		b.WriteByte('\n')
		i = start + rel + 1
	}
	if s := strings.Index(lower, "<style>"); s >= 0 {
		if e := strings.Index(lower, "</style>"); e > s {
			b.WriteByte('\n')
			b.WriteString(lower[s+len("<style>") : e])
		}
	}
	return b.String()
}

// HardenPrintableHTML adds a restrictive document CSP as defense in depth. The renderer container
// is also networkless; this policy is not used as the network isolation proof.
func HardenPrintableHTML(html string) (string, error) {
	if err := ValidatePrintableHTML(html); err != nil {
		return "", err
	}
	const csp = `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:; font-src 'none'; frame-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'">`
	return strings.Replace(html, "<head>", "<head>\n"+csp, 1), nil
}

// ValidatePDF is deliberately small and deterministic. It is applied in the renderer and repeated
// by the API client before any success headers are written.
func ValidatePDF(pdf []byte) error {
	if len(pdf) == 0 || len(pdf) > MaxPDFBytes || !bytes.HasPrefix(pdf, []byte("%PDF-")) {
		return ErrInvalidPDF
	}
	trimmed := bytes.TrimRight(pdf, " \t\r\n\x00")
	if !bytes.HasSuffix(trimmed, []byte("%%EOF")) {
		return ErrInvalidPDF
	}
	return nil
}
