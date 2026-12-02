package storage

import (
	"errors"
	"net"
)

const MaxWebLogMatched = 6

var ErrInvalidWebLogEventEvidence = errors.New("invalid weblog event evidence")

var webLogAttackOrder = map[string]int{
	"rce": 0, "lfi": 1, "sqli": 2, "upload": 3, "xss": 4, "scan": 5,
}

func ValidateWebLogEventEvidence(item WebLogEventEvidence) error {
	if !ValidEventAssetID(item.EventID) || !validFindingTime(item.CreatedAt) ||
		(item.SourceIP != "" && !validCanonicalWebLogIP(item.SourceIP)) || !validWebLogMethod(item.Method) ||
		item.Status < 0 || item.Status > 999 || item.ResponseBytes < 0 ||
		item.ResponseBytes > maxFIMSafeInteger || item.Matched == nil ||
		len(item.Matched) < 1 || len(item.Matched) > MaxWebLogMatched ||
		item.Matched[0] != item.AttackType {
		return ErrInvalidWebLogEventEvidence
	}
	last := -1
	for _, category := range item.Matched {
		rank, ok := webLogAttackOrder[category]
		if !ok || rank <= last {
			return ErrInvalidWebLogEventEvidence
		}
		last = rank
	}
	if item.LogTime != nil && !validFindingTime(*item.LogTime) {
		return ErrInvalidWebLogEventEvidence
	}
	return nil
}

// validCanonicalWebLogIP 只承认规范文本 IP。采集器对 unix:、主机名或客户端自填的转发列表等非 IP
// 来源保留原文作 trace_key，View 照常 fields_ok；读侧把它们置空（M4.509a），绝不当 IP 展示。
func validCanonicalWebLogIP(value string) bool {
	ip := net.ParseIP(value)
	return len(value) <= 45 && ip != nil && ip.String() == value
}

func validWebLogMethod(value string) bool {
	if len(value) < 1 || len(value) > 16 {
		return false
	}
	for _, char := range []byte(value) {
		if (char < 'A' || char > 'Z') && (char < 'a' || char > 'z') {
			return false
		}
	}
	return true
}
