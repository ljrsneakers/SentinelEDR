package api

import (
	"mime"
	"net/http"
	"strings"
)

// validSingleJSONContentType 要求最终到达 Go 的 Content-Type 恰好一个。JSON
// 只定义 UTF-8 互操作语义；为兼容常见客户端，可接受唯一 charset=utf-8 参数。
// 其它参数、字符集、逗号合并值或重复 header 一律失败关闭。
func validSingleJSONContentType(r *http.Request) bool {
	values := r.Header.Values("Content-Type")
	if len(values) != 1 {
		return false
	}
	mediaType, params, err := mime.ParseMediaType(values[0])
	if err != nil || !strings.EqualFold(mediaType, "application/json") {
		return false
	}
	if len(params) == 0 {
		return true
	}
	charset, ok := params["charset"]
	return len(params) == 1 && ok && strings.EqualFold(charset, "utf-8")
}

// hasNoContentEncoding 冻结当前 API 的请求表示能力：应用没有任何请求正文解压层，
// 因而 Content-Encoding 必须完全缺失。即使值为空、identity、重复或逗号合并也拒绝，
// 避免代理/WAF按编码表示检查，而应用把同一字节直接解释为 JSON。
func hasNoContentEncoding(r *http.Request) bool {
	return len(r.Header.Values("Content-Encoding")) == 0
}
