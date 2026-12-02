package vuln

import (
	"strconv"
	"strings"
)

// compareDebianVersion 按 dpkg 版本规则比较 epoch:upstream-revision。
// 返回值小于、等于或大于零，语义与 strings.Compare 一致。
func compareDebianVersion(a, b string) int {
	aEpoch, aRest := splitEpoch(a)
	bEpoch, bRest := splitEpoch(b)
	if aEpoch != bEpoch {
		if aEpoch < bEpoch {
			return -1
		}
		return 1
	}
	aUpstream, aRevision := splitRevision(aRest)
	bUpstream, bRevision := splitRevision(bRest)
	if cmp := compareVersionPart(aUpstream, bUpstream); cmp != 0 {
		return cmp
	}
	return compareVersionPart(aRevision, bRevision)
}

func splitEpoch(version string) (uint64, string) {
	raw, rest, ok := strings.Cut(version, ":")
	if !ok {
		return 0, version
	}
	epoch, err := strconv.ParseUint(raw, 10, 64)
	if err != nil {
		return 0, version
	}
	return epoch, rest
}

func splitRevision(version string) (string, string) {
	i := strings.LastIndexByte(version, '-')
	if i < 0 {
		return version, "0"
	}
	return version[:i], version[i+1:]
}

// compareVersionPart 对应 dpkg 的 verrevcmp：先比较非数字段，再比较去前导零后的
// 数字段；波浪号排在所有字符（甚至字符串结尾）之前，字母排在其它符号之前。
func compareVersionPart(a, b string) int {
	for len(a) > 0 || len(b) > 0 {
		for (len(a) > 0 && !isDigit(a[0])) || (len(b) > 0 && !isDigit(b[0])) {
			var ac, bc byte
			if len(a) > 0 && !isDigit(a[0]) {
				ac = a[0]
				a = a[1:]
			}
			if len(b) > 0 && !isDigit(b[0]) {
				bc = b[0]
				b = b[1:]
			}
			ao, bo := versionCharOrder(ac), versionCharOrder(bc)
			if ao != bo {
				if ao < bo {
					return -1
				}
				return 1
			}
		}

		for len(a) > 0 && a[0] == '0' {
			a = a[1:]
		}
		for len(b) > 0 && b[0] == '0' {
			b = b[1:]
		}
		aDigits, bDigits := leadingDigits(a), leadingDigits(b)
		if len(aDigits) != len(bDigits) {
			if len(aDigits) < len(bDigits) {
				return -1
			}
			return 1
		}
		if cmp := strings.Compare(aDigits, bDigits); cmp != 0 {
			return cmp
		}
		a = a[len(aDigits):]
		b = b[len(bDigits):]
	}
	return 0
}

func versionCharOrder(c byte) int {
	switch {
	case c == '~':
		return -1
	case c == 0:
		return 0
	case (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z'):
		return int(c)
	default:
		return int(c) + 256
	}
}

func leadingDigits(s string) string {
	i := 0
	for i < len(s) && isDigit(s[i]) {
		i++
	}
	return s[:i]
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }
