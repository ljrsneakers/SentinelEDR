package storage

import (
	"errors"
	"strings"
	"unicode/utf8"
)

const (
	// MaxLoginRequestBytes 是公开登录与带外账户引导共同遵守的完整 JSON 信封上限。
	MaxLoginRequestBytes = 4 << 10
	// MaxLoginUsernameBytes 与公开登录 4 KiB 原始信封同步。该预算只限制
	// UTF-8 字节成本，不在 Go 中重做 PostgreSQL collation 的 lower() 语义。
	MaxLoginUsernameBytes = MaxLoginRequestBytes
)

// ErrInvalidLoginAccount 表示 AccountReader 返回了不满足登录签发契约的成功值。
// 调用方只能把它映射为固定内部失败，不得回显成功值正文。
var ErrInvalidLoginAccount = errors.New("storage: invalid login account")

// ValidLoginUUID 只接受数据库 UUID::text 的规范小写 8-4-4-4-12 表示。
func ValidLoginUUID(value string) bool {
	return validFindingUUID(value)
}

// ValidLoginUsername 仅冻结登录热路径可承受的成功值成本。大小写等价继续由
// PostgreSQL lower(username) 的数据库 collation 决定，不能以 Go EqualFold 替代。
func ValidLoginUsername(value string) bool {
	return value != "" && len(value) <= MaxLoginUsernameBytes && utf8.ValidString(value)
}

// ValidateLoginAccount 验证任意 AccountReader 成功值能否进入 Argon2/JWT。
// username 只做资源验证；跨实现的用户名规范键需要独立 schema/迁移，本轮不伪造。
func ValidateLoginAccount(user UserRow, expectedOrgID string) error {
	if !ValidLoginUUID(user.ID) || !ValidLoginUUID(user.OrgID) ||
		user.OrgID != expectedOrgID || !ValidLoginUsername(user.Username) ||
		user.AuthVersion < 1 || user.AuthVersion > 9007199254740991 ||
		user.MFARecoveryCodesRemaining < 0 || user.MFARecoveryCodesRemaining > 8 ||
		(!user.MFAEnabled && user.MFARecoveryCodesRemaining != 0) ||
		(len(user.MFASecretCiphertext) == 0) != (len(user.MFASecretNonce) == 0) ||
		(len(user.MFASecretCiphertext) == 0) != (len(user.MFASecretKeyIdentity) == 0) ||
		(len(user.MFASecretCiphertext) != 0 &&
			(len(user.MFASecretCiphertext) != 36 || len(user.MFASecretNonce) != 12 ||
				len(user.MFASecretKeyIdentity) != 32)) ||
		(user.MFARecoveryCodesRemaining == 0) != (len(user.MFARecoveryKeyIdentity) == 0) ||
		(len(user.MFARecoveryKeyIdentity) != 0 && len(user.MFARecoveryKeyIdentity) != 32) ||
		(user.MFAEnabled && len(user.MFASecretCiphertext) == 0) {
		return ErrInvalidLoginAccount
	}
	switch user.Role {
	case "owner", "admin", "analyst", "viewer":
		return nil
	default:
		return ErrInvalidLoginAccount
	}
}

// NormalizeLoginOrgID 接受标准连字符 UUID 的大小写十六进制并冻结为数据库
// UUID::text 的小写表示；花括号或 32 位无连字符等扩展形式固定拒绝。
func NormalizeLoginOrgID(value string) (string, bool) {
	value = strings.ToLower(strings.TrimSpace(value))
	return value, ValidLoginUUID(value)
}
