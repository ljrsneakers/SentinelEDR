package auth

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"
)

func TestHashAndVerifyRoundTrip(t *testing.T) {
	const pw = "correct horse battery staple"
	encoded, err := HashPassword(pw)
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	// 输出应是形如 $argon2id$v=19$... 的 PHC 串。
	if !strings.HasPrefix(encoded, "$argon2id$v=19$") {
		t.Fatalf("PHC 前缀不符: %q", encoded)
	}

	ok, err := VerifyPassword(encoded, pw)
	if err != nil {
		t.Fatalf("VerifyPassword(正确口令) 返回 error: %v", err)
	}
	if !ok {
		t.Fatal("正确口令应校验通过")
	}
}

func TestVerifyRejectsWrongPassword(t *testing.T) {
	encoded, err := HashPassword("s3cret-value")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	ok, err := VerifyPassword(encoded, "wrong-value")
	if err != nil {
		t.Fatalf("错误口令不应产生 error(仅返回 false): %v", err)
	}
	if ok {
		t.Fatal("错误口令必须校验失败")
	}
}

func TestHashUsesDistinctSalts(t *testing.T) {
	const pw = "same-password"
	a, err := HashPassword(pw)
	if err != nil {
		t.Fatalf("HashPassword #1: %v", err)
	}
	b, err := HashPassword(pw)
	if err != nil {
		t.Fatalf("HashPassword #2: %v", err)
	}
	// 随机盐使同一口令两次哈希的输出必然不同 —— 否则说明盐未随机化。
	if a == b {
		t.Fatal("同一口令两次哈希应因随机盐而不同")
	}
	// 但两者都应能校验通过。
	if ok, _ := VerifyPassword(a, pw); !ok {
		t.Fatal("第一次哈希应校验通过")
	}
	if ok, _ := VerifyPassword(b, pw); !ok {
		t.Fatal("第二次哈希应校验通过")
	}
}

func TestHashRejectsEmptyPassword(t *testing.T) {
	if _, err := HashPassword(""); err == nil {
		t.Fatal("空口令应返回 error")
	}
}

func TestValidPasswordHash(t *testing.T) {
	encoded, err := HashPassword("bounded-writer-password")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	if !ValidPasswordHash(encoded) {
		t.Fatal("HashPassword output must satisfy the persisted PHC boundary")
	}
	for _, bad := range []string{"", "not-a-phc", strings.Repeat("x", maxEncodedPasswordHashBytes+1)} {
		if ValidPasswordHash(bad) {
			t.Fatalf("ValidPasswordHash accepted invalid value of length %d", len(bad))
		}
	}
}

func TestVerifyRejectsMalformedPHC(t *testing.T) {
	// 先得到一条合法串,再逐字段篡改,验证每种损坏都返回 error(而非 panic
	// 或误判为匹配)。
	valid, err := HashPassword("baseline")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	parts := strings.Split(valid, "$") // ["", argon2id, v=19, m=..,t=..,p=.., salt, hash]

	corrupt := func(mut func(p []string) string) string {
		cp := append([]string(nil), parts...)
		return mut(cp)
	}

	cases := map[string]string{
		"空串":          "",
		"随意字符串":       "not-a-phc-string",
		"字段数不足":       strings.Join(parts[:5], "$"),
		"算法标识错误":      corrupt(func(p []string) string { p[1] = "argon2i"; return strings.Join(p, "$") }),
		"版本不符":        corrupt(func(p []string) string { p[2] = "v=99"; return strings.Join(p, "$") }),
		"版本前导零":       corrupt(func(p []string) string { p[2] = "v=019"; return strings.Join(p, "$") }),
		"参数非数字":       corrupt(func(p []string) string { p[3] = "m=abc,t=1,p=4"; return strings.Join(p, "$") }),
		"参数尾随文本":      corrupt(func(p []string) string { p[3] += "junk"; return strings.Join(p, "$") }),
		"参数重排":        corrupt(func(p []string) string { p[3] = "t=1,m=65536,p=4"; return strings.Join(p, "$") }),
		"参数多字段":       corrupt(func(p []string) string { p[3] += ",x=1"; return strings.Join(p, "$") }),
		"参数空白":        corrupt(func(p []string) string { p[3] = "m=65536,t=1,p= 4"; return strings.Join(p, "$") }),
		"参数符号":        corrupt(func(p []string) string { p[3] = "m=65536,t=+1,p=4"; return strings.Join(p, "$") }),
		"参数前导零":       corrupt(func(p []string) string { p[3] = "m=065536,t=1,p=4"; return strings.Join(p, "$") }),
		"memory过小":    corrupt(func(p []string) string { p[3] = "m=65535,t=1,p=4"; return strings.Join(p, "$") }),
		"memory过大":    corrupt(func(p []string) string { p[3] = "m=65537,t=1,p=4"; return strings.Join(p, "$") }),
		"memory极大":    corrupt(func(p []string) string { p[3] = "m=4294967295,t=1,p=4"; return strings.Join(p, "$") }),
		"time为零":      corrupt(func(p []string) string { p[3] = "m=65536,t=0,p=4"; return strings.Join(p, "$") }),
		"time过大":      corrupt(func(p []string) string { p[3] = "m=65536,t=5,p=4"; return strings.Join(p, "$") }),
		"time不可表示":    corrupt(func(p []string) string { p[3] = "m=65536,t=4294967296,p=4"; return strings.Join(p, "$") }),
		"threads为零":   corrupt(func(p []string) string { p[3] = "m=65536,t=1,p=0"; return strings.Join(p, "$") }),
		"threads过大":   corrupt(func(p []string) string { p[3] = "m=65536,t=1,p=9"; return strings.Join(p, "$") }),
		"threads不可表示": corrupt(func(p []string) string { p[3] = "m=65536,t=1,p=256"; return strings.Join(p, "$") }),
		"盐非法base64":   corrupt(func(p []string) string { p[4] = "!!!not-base64!!!"; return strings.Join(p, "$") }),
		"盐含padding":   corrupt(func(p []string) string { p[4] += "="; return strings.Join(p, "$") }),
		"盐含换行":        corrupt(func(p []string) string { p[4] += "\n"; return strings.Join(p, "$") }),
		"盐过短":         corrupt(func(p []string) string { p[4] = rawBase64Bytes(15); return strings.Join(p, "$") }),
		"盐过长":         corrupt(func(p []string) string { p[4] = rawBase64Bytes(65); return strings.Join(p, "$") }),
		"哈希为空":        corrupt(func(p []string) string { p[5] = ""; return strings.Join(p, "$") }),
		"哈希过短":        corrupt(func(p []string) string { p[5] = rawBase64Bytes(15); return strings.Join(p, "$") }),
		"哈希过长":        corrupt(func(p []string) string { p[5] = rawBase64Bytes(65); return strings.Join(p, "$") }),
		"总长超限":        strings.Repeat("password-hash-secret", maxEncodedPasswordHashBytes),
	}
	for name, bad := range cases {
		ok, err := VerifyPassword(bad, "baseline")
		if !errors.Is(err, errInvalidPasswordHash) {
			t.Errorf("[%s] error = %v, want fixed invalid-password-hash category", name, err)
		}
		if ok {
			t.Errorf("[%s] 损坏的串不应校验通过", name)
		}
		if err != nil && strings.Contains(err.Error(), "password-hash-secret") {
			t.Errorf("[%s] error 泄漏摘要正文", name)
		}
	}
}

func TestDecodePHCAcceptsBoundedProfiles(t *testing.T) {
	tests := []struct {
		name       string
		parameters string
		saltBytes  int
		hashBytes  int
		wantTime   uint32
		wantThread uint8
	}{
		{"current", "m=65536,t=1,p=4", 16, 32, 1, 4},
		{"bounded minimum", "m=65536,t=1,p=1", 16, 16, 1, 1},
		{"bounded maximum", "m=65536,t=4,p=8", 64, 64, 4, 8},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			encoded := "$argon2id$v=19$" + test.parameters + "$" +
				rawBase64Bytes(test.saltBytes) + "$" + rawBase64Bytes(test.hashBytes)
			params, salt, hash, err := decodePHC(encoded)
			if err != nil {
				t.Fatalf("decodePHC: %v", err)
			}
			if params.memory != argon2Memory || params.time != test.wantTime || params.threads != test.wantThread {
				t.Fatalf("params = %+v", params)
			}
			if len(salt) != test.saltBytes || len(hash) != test.hashBytes {
				t.Fatalf("decoded lengths = salt:%d hash:%d", len(salt), len(hash))
			}
		})
	}
}

func rawBase64Bytes(n int) string {
	return base64.RawStdEncoding.EncodeToString(make([]byte, n))
}
