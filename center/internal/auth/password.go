// Package auth 提供 center 模块的认证与鉴权原语:argon2id 口令哈希、
// HS256 JWT 的签发/校验、基于角色分级的 RBAC,以及可链式组合的
// net/http 中间件。
//
// 设计取舍:
//   - 该包刻意不 import internal/api 与 internal/storage —— 认证是最底层
//     的横切关注点,几乎每个上层包都会依赖它;若反向依赖上层就会立刻形成
//     import 环。因此中间件写 JSON 错误时自带极简实现,而非复用 api 包的
//     writeErr。
//   - 所有可能由攻击者构造的输入(PHC 串、JWT)都遵循"解析即校验、出错
//     即返回 error 而非 panic"的原则,绝不把不可信数据喂给会 panic 的底层
//     调用。
package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"
)

// argon2id 的代价参数。这是"抵抗离线爆破"与"登录延迟/内存占用"之间的
// 权衡:argon2 是内存困难(memory-hard)函数,memory 越大,攻击者用 GPU/
// ASIC 并行爆破的单位成本越高。
//
//   - argon2Memory = 64 MiB:OWASP 对 argon2id 的推荐下限之一(m=64MiB、
//     t=1、p=4),在服务器上单次哈希约几十毫秒,可接受;同时让海量并行爆破
//     需要巨大显存,显著抬高攻击成本。
//   - argon2Time = 1:配合 64MiB 已足够;若日后升级机器可提高迭代数。
//   - argon2Threads = 4:利用多核缩短延迟,不影响安全强度。
//   - argon2KeyLen = 32:256 位派生密钥,足够且与常见实践一致。
//   - argon2SaltLen = 16:128 位随机盐,使彩虹表与跨用户预计算失效。
//
// 这些参数被编码进每条 PHC 串。校验会使用串内参数，但只接受下方固定资源
// 包络；未来调参若越过包络，必须先显式迁移 admission/容器预算，不能由数据库
// 文本静默放大运行成本。
const (
	argon2Time    uint32 = 1         // 迭代次数(passes)
	argon2Memory  uint32 = 64 * 1024 // 内存,单位 KiB,即 64 MiB
	argon2Threads uint8  = 4         // 并行度(lanes)
	argon2KeyLen  uint32 = 32        // 派生密钥长度(字节)
	argon2SaltLen        = 16        // 随机盐长度(字节)

	// VerifyPassword 接收的是数据库成功值，不得把自描述 PHC 当成无限资源授权。
	// memory 锁住当前 64 MiB，维持 API 两槽位约 128 MiB 的可证明工作集；time/
	// threads 给受控升级留窄窗口。调整时必须同步登录 admission 预算与 SQL 投影。
	maxEncodedPasswordHashBytes = 512
	minAcceptedArgon2Memory     = argon2Memory
	maxAcceptedArgon2Memory     = argon2Memory
	minAcceptedArgon2Time       = 1
	maxAcceptedArgon2Time       = 4
	minAcceptedArgon2Threads    = 1
	maxAcceptedArgon2Threads    = 8
	minAcceptedArgon2SaltBytes  = 16
	maxAcceptedArgon2SaltBytes  = 64
	minAcceptedArgon2HashBytes  = 16
	maxAcceptedArgon2HashBytes  = 64
)

var errInvalidPasswordHash = errors.New("auth: invalid password hash")

// HashPassword 用 argon2id 对明文口令做加盐哈希,返回标准 PHC 字符串:
//
//	$argon2id$v=19$m=65536,t=1,p=4$<b64salt>$<b64hash>
//
// 之所以输出自描述的 PHC 串而非裸哈希:参数与盐随哈希一起持久化,校验时
// 无需外部配置即可复现,也便于将来平滑升级代价参数。base64 采用
// RawStdEncoding(无 '=' 填充),因为盐/哈希长度固定,填充只会徒增长度且
// 与主流实现(如 crypto/argon2 参考实现、passlib)保持一致。
//
// 空口令视为调用方的编程错误而拒绝(返回 error),避免把"空口令也能登录"
// 这类隐患交给上层。
func HashPassword(plain string) (string, error) {
	if plain == "" {
		return "", errors.New("auth: 口令不能为空")
	}
	salt := make([]byte, argon2SaltLen)
	// 盐必须来自密码学安全随机源;失败时宁可报错也不退化为可预测盐。
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("auth: 生成随机盐失败: %w", err)
	}
	hash := argon2.IDKey([]byte(plain), salt, argon2Time, argon2Memory, argon2Threads, argon2KeyLen)
	encoded := fmt.Sprintf(
		"$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, // 0x13 = 19,由库定义,写死会在库升级时静默不一致
		argon2Memory, argon2Time, argon2Threads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(hash),
	)
	return encoded, nil
}

// VerifyPassword 校验明文口令是否与 encoded(PHC 串)匹配。
//
// 返回值语义:
//   - (true, nil)  口令正确;
//   - (false, nil) 口令错误(但 encoded 本身格式合法);
//   - (false, err) encoded 无法解析 —— 字段数、算法标识、版本、参数或
//     base64 任一不合法。把"格式错误"与"口令不匹配"区分开,便于上层区别
//     处理(前者往往是数据损坏/迁移问题,后者是正常的登录失败)。
//
// 使用 encoded 中记录的参数重算,再以 crypto/subtle.ConstantTimeCompare
// 做常量时间比较:比较耗时不随首个不同字节的位置变化,杜绝通过计时侧信道
// 逐字节还原哈希。
func VerifyPassword(encoded, plain string) (bool, error) {
	params, salt, want, err := decodePHC(encoded)
	if err != nil {
		return false, err
	}
	// keyLen 取已验证且有界的存储哈希长度，兼容资源包络内的受控升级。
	got := argon2.IDKey([]byte(plain), salt, params.time, params.memory, params.threads, uint32(len(want)))
	if subtle.ConstantTimeCompare(got, want) == 1 {
		return true, nil
	}
	return false, nil
}

// ValidPasswordHash 只验证持久 PHC 是否位于当前登录资源包络，不执行 Argon2。
// 账户写侧可据此在 SQL 前拒绝会让后续登录永久失败或放大资源的摘要；调用方仍须
// 确保该摘要来自可信 HashPassword，而不能把语法有效误称为口令来源证明。
func ValidPasswordHash(encoded string) bool {
	_, _, _, err := decodePHC(encoded)
	return err == nil
}

// argon2Params 是从 PHC 串解析出的代价参数。
type argon2Params struct {
	memory  uint32
	time    uint32
	threads uint8
}

// decodePHC 健壮地解析 argon2id 的 PHC 串。摘要来自数据库成功值，仍是不可信
// 资源描述；所有长度、规范语法与成本参数必须在分配 Argon2 工作区之前通过。
func decodePHC(encoded string) (argon2Params, []byte, []byte, error) {
	if encoded == "" || len(encoded) > maxEncodedPasswordHashBytes {
		return invalidDecodedPasswordHash()
	}
	// 形如 $argon2id$v=19$m=65536,t=1,p=4$<salt>$<hash>,以 '$' 切分应得 6 段,
	// 其中第 0 段为空(串以 '$' 开头)。
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[0] != "" {
		return invalidDecodedPasswordHash()
	}
	if parts[1] != "argon2id" {
		return invalidDecodedPasswordHash()
	}

	version, ok := parseCanonicalPHCDecimal(parts[2], "v=", 32)
	if !ok || version != uint64(argon2.Version) {
		return invalidDecodedPasswordHash()
	}

	fields := strings.Split(parts[3], ",")
	if len(fields) != 3 {
		return invalidDecodedPasswordHash()
	}
	memory, memoryOK := parseCanonicalPHCDecimal(fields[0], "m=", 32)
	passes, passesOK := parseCanonicalPHCDecimal(fields[1], "t=", 32)
	threads, threadsOK := parseCanonicalPHCDecimal(fields[2], "p=", 8)
	if !memoryOK || !passesOK || !threadsOK ||
		memory < uint64(minAcceptedArgon2Memory) || memory > uint64(maxAcceptedArgon2Memory) ||
		passes < minAcceptedArgon2Time || passes > maxAcceptedArgon2Time ||
		threads < minAcceptedArgon2Threads || threads > maxAcceptedArgon2Threads {
		return invalidDecodedPasswordHash()
	}

	salt, ok := decodeCanonicalPHCBase64(parts[4], minAcceptedArgon2SaltBytes, maxAcceptedArgon2SaltBytes)
	if !ok {
		return invalidDecodedPasswordHash()
	}
	want, ok := decodeCanonicalPHCBase64(parts[5], minAcceptedArgon2HashBytes, maxAcceptedArgon2HashBytes)
	if !ok {
		return invalidDecodedPasswordHash()
	}

	return argon2Params{
		memory:  uint32(memory),
		time:    uint32(passes),
		threads: uint8(threads),
	}, salt, want, nil
}

func invalidDecodedPasswordHash() (argon2Params, []byte, []byte, error) {
	return argon2Params{}, nil, nil, errInvalidPasswordHash
}

// parseCanonicalPHCDecimal 只接受无符号、无空白、无符号位且无多余前导零的十进制。
// bitSize 在转换前约束可表示范围，任何非规范表示都不会进入资源比较。
func parseCanonicalPHCDecimal(field, prefix string, bitSize int) (uint64, bool) {
	if !strings.HasPrefix(field, prefix) {
		return 0, false
	}
	raw := strings.TrimPrefix(field, prefix)
	if raw == "" || (len(raw) > 1 && raw[0] == '0') {
		return 0, false
	}
	for i := range len(raw) {
		if raw[i] < '0' || raw[i] > '9' {
			return 0, false
		}
	}
	value, err := strconv.ParseUint(raw, 10, bitSize)
	return value, err == nil
}

// decodeCanonicalPHCBase64 拒绝 padding、换行和非零尾位；重新编码比较同时冻结
// RawStdEncoding 的唯一字节表示，避免多个文本承载同一摘要。
func decodeCanonicalPHCBase64(raw string, minBytes, maxBytes int) ([]byte, bool) {
	decoded, err := base64.RawStdEncoding.Strict().DecodeString(raw)
	if err != nil || len(decoded) < minBytes || len(decoded) > maxBytes ||
		base64.RawStdEncoding.EncodeToString(decoded) != raw {
		return nil, false
	}
	return decoded, true
}
