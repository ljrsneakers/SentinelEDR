package storage

import (
	"errors"
	"net"
)

const (
	MaxSSHEventFailCount     = 4096
	MaxSSHEventWindowSeconds = int64(9_223_372_036)
)

var ErrInvalidSSHEventEvidence = errors.New("invalid ssh event evidence")

func ValidateSSHEventEvidence(item SSHEventEvidence) error {
	if !ValidEventAssetID(item.EventID) || !validFindingTime(item.CreatedAt) ||
		!validCanonicalSSHSourceIP(item.SourceIP) {
		return ErrInvalidSSHEventEvidence
	}
	switch item.Kind {
	case SSHEventKindAcceptedLogin:
		if !validSSHAuthMethod(item.Method) ||
			item.SourcePort < 1 || item.SourcePort > 65535 || item.FailCount != 0 ||
			item.WindowSeconds != 0 || item.InvalidUser != nil || item.Recommendation != "" {
			return ErrInvalidSSHEventEvidence
		}
	case SSHEventKindBruteForce:
		if item.Method != "" || item.SourcePort != 0 || item.FailCount < 1 ||
			item.FailCount > MaxSSHEventFailCount || item.WindowSeconds < 1 ||
			item.WindowSeconds > MaxSSHEventWindowSeconds || item.InvalidUser == nil ||
			item.Recommendation != SSHRecommendationBlockIP {
			return ErrInvalidSSHEventEvidence
		}
	default:
		return ErrInvalidSSHEventEvidence
	}
	return nil
}

// maxSSHAuthSubmethodBytes 与 0107 View 的 `^keyboard-interactive/[a-z][a-z0-9_-]{0,31}$`
// 同步：子方式首字符为小写字母，其后至多 31 个小写字母、数字、下划线或连字符。
const maxSSHAuthSubmethodBytes = 32

// validSSHAuthMethod 与 0107 View 逐字同口径：password、publickey、keyboard-interactive，
// 以及 M4.420a 起采集器解析的 keyboard-interactive/<PAM 等子方式>。none/hostbased/gssapi-*
// 等非口令猜测方法不在采集器捕获集合内，读侧同样拒绝。
func validSSHAuthMethod(value string) bool {
	switch value {
	case "password", "publickey", "keyboard-interactive":
		return true
	}
	const prefix = "keyboard-interactive/"
	if len(value) <= len(prefix) || value[:len(prefix)] != prefix {
		return false
	}
	submethod := value[len(prefix):]
	if len(submethod) > maxSSHAuthSubmethodBytes || submethod[0] < 'a' || submethod[0] > 'z' {
		return false
	}
	for i := 1; i < len(submethod); i++ {
		c := submethod[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

func validCanonicalSSHSourceIP(value string) bool {
	ip := net.ParseIP(value)
	return ip != nil && ip.String() == value
}
