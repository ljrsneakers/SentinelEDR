package api

import (
	"net/http"
	"net/url"
)

// requireSingletonQuery 只检查调用端显式声明的单值 query。任一键出现多次即固定
// 400，避免 first/last-value-wins 歧义；未知键和未列出的多值筛选保持既有语义。
// 调用方必须在任何字段解析或依赖调用前执行本函数。
func requireSingletonQuery(w http.ResponseWriter, query url.Values, keys ...string) bool {
	for _, key := range keys {
		if len(query[key]) > 1 {
			writeErr(w, http.StatusBadRequest, "duplicate query parameter")
			return false
		}
	}
	return true
}
