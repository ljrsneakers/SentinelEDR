package vuln

import (
	"strconv"
	"strings"
)

// compareRPMVersion 比较 [epoch:]version[-release]。版本与 release 的分段规则
// 对齐 rpmvercmp：波浪号早于基础版本，插入符晚于基础版本但早于下一普通片段，
// 数字段去前导零后按长度比较，数字段永远晚于字母段。
func compareRPMVersion(a, b string) int {
	aEpoch, aVersion, aRelease := splitRPMEVR(a)
	bEpoch, bVersion, bRelease := splitRPMEVR(b)
	if aEpoch != bEpoch {
		if aEpoch < bEpoch {
			return -1
		}
		return 1
	}
	if cmp := compareRPMPart(aVersion, bVersion); cmp != 0 {
		return cmp
	}
	return compareRPMPart(aRelease, bRelease)
}

func splitRPMEVR(value string) (uint64, string, string) {
	epoch := uint64(0)
	if raw, rest, ok := strings.Cut(value, ":"); ok {
		if parsed, err := strconv.ParseUint(raw, 10, 64); err == nil {
			epoch = parsed
			value = rest
		}
	}
	version, release := value, ""
	if i := strings.LastIndexByte(value, '-'); i >= 0 {
		version, release = value[:i], value[i+1:]
	}
	return epoch, version, release
}

func compareRPMPart(a, b string) int {
	if a == b {
		return 0
	}
	for len(a) > 0 || len(b) > 0 {
		a = skipRPMSeparators(a)
		b = skipRPMSeparators(b)

		if hasPrefixByte(a, '~') || hasPrefixByte(b, '~') {
			if !hasPrefixByte(a, '~') {
				return 1
			}
			if !hasPrefixByte(b, '~') {
				return -1
			}
			a, b = a[1:], b[1:]
			continue
		}
		if hasPrefixByte(a, '^') || hasPrefixByte(b, '^') {
			if a == "" {
				return -1
			}
			if b == "" {
				return 1
			}
			if !hasPrefixByte(a, '^') {
				return 1
			}
			if !hasPrefixByte(b, '^') {
				return -1
			}
			a, b = a[1:], b[1:]
			continue
		}
		if a == "" || b == "" {
			break
		}

		aNumeric := isASCIIDigit(a[0])
		bNumeric := isASCIIDigit(b[0])
		if aNumeric != bNumeric {
			if aNumeric {
				return 1
			}
			return -1
		}
		aSegment, aRest := rpmSegment(a, aNumeric)
		bSegment, bRest := rpmSegment(b, bNumeric)
		if aNumeric {
			aSegment = strings.TrimLeft(aSegment, "0")
			bSegment = strings.TrimLeft(bSegment, "0")
			if len(aSegment) != len(bSegment) {
				if len(aSegment) < len(bSegment) {
					return -1
				}
				return 1
			}
		}
		if cmp := strings.Compare(aSegment, bSegment); cmp != 0 {
			return cmp
		}
		a, b = aRest, bRest
	}
	if a == "" && b == "" {
		return 0
	}
	if a == "" {
		return -1
	}
	return 1
}

func skipRPMSeparators(value string) string {
	for len(value) > 0 && !isASCIIAlphaNumeric(value[0]) && value[0] != '~' && value[0] != '^' {
		value = value[1:]
	}
	return value
}

func rpmSegment(value string, numeric bool) (string, string) {
	i := 0
	for i < len(value) {
		if numeric && !isASCIIDigit(value[i]) {
			break
		}
		if !numeric && !isASCIIAlpha(value[i]) {
			break
		}
		i++
	}
	return value[:i], value[i:]
}

func hasPrefixByte(value string, want byte) bool { return len(value) > 0 && value[0] == want }

func isASCIIAlphaNumeric(value byte) bool { return isASCIIAlpha(value) || isASCIIDigit(value) }
func isASCIIAlpha(value byte) bool {
	return value >= 'A' && value <= 'Z' || value >= 'a' && value <= 'z'
}
func isASCIIDigit(value byte) bool { return value >= '0' && value <= '9' }
