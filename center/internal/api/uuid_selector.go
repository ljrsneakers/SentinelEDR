package api

import (
	"strings"
)

// normalizeUUIDSelector 把 HTTP path/query 中的标准 UUID 冻结为规范小写文本。
// optional 只允许空 selector；非空值仍必须是标准 8-4-4-4-12 十六进制形式。
func normalizeUUIDSelector(raw string, optional bool) (string, bool) {
	value := strings.TrimSpace(raw)
	if value == "" {
		return "", optional
	}
	value = strings.ToLower(value)
	if !validAPIUUID(value) {
		return "", false
	}
	return value, true
}

// validAPIUUID 逐位校验标准 8-4-4-4-12 UUID:仅 8/13/18/23 位必须是连字符,其余 32 位
// 必须是十六进制。大小写皆收(与直连调用方 body.AgentID 未先小写化的历史行为一致;
// normalizeUUIDSelector 已先行 ToLower)。
//
// 不再走「先删掉全部连字符,再 hex.Decode 进定长数组」的老路:那条老路只强制 8/13/18/23
// 位必须是连字符,却不禁止其它位出现多余连字符 —— 多一个连字符会把删连字符后的串缩到 30
// 位偶数长十六进制,hex.Decode 只写 15 字节却返回 nil error,于是像
// 12345678---34-4abc-8def-1234567890ab 这类非规范串被误判合法,透传到 DB 触发 uuid 语法错
// →整条读路径 500。逐位校验杜绝任何错位连字符,与 storage.validFindingUUID /
// auth.validCanonicalClaimUUID 的严格口径一致。
func validAPIUUID(value string) bool {
	if len(value) != 36 {
		return false
	}
	for i := 0; i < len(value); i++ {
		switch i {
		case 8, 13, 18, 23:
			if value[i] != '-' {
				return false
			}
		default:
			b := value[i]
			if (b < '0' || b > '9') && (b < 'a' || b > 'f') && (b < 'A' || b > 'F') {
				return false
			}
		}
	}
	return true
}
