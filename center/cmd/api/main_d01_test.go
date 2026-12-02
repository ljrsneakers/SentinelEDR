package main

// M4.515a：补齐 M4.513a D-01（缺 JWT_SECRET 拒启动）的启动矩阵单元测试。
//
// 决策本身位于 run() 内 storage.New 成功之后，单元测试无法在没有真实 PostgreSQL 的情况下
// 走到该分支；因此这里分三层证明：①决策函数 unauthenticatedDevAllowed 的严格布尔矩阵；
// ②buildIssuer 在 active secret 缺失时把决定权交还调用方；③run() 在未配置 DATABASE_URL
// 时只提供 /healthz、完全不读取开发开关，以及配置了无法解析的 DATABASE_URL 时在 JWT 决策
// 之前失败。设置 DATABASE_URL 的完整矩阵由 postgresintegration 标签的
// main_d01_postgres_integration_test.go 经真实 API LOGIN 槽执行 run() 证明。

import (
	"context"
	"io"
	"os"
	"strings"
	"testing"
)

const m4515aDevSwitch = "API_ALLOW_UNAUTHENTICATED_DEV"

// m4515aSetOptionalEnv 设置或删除环境变量，测试结束后由 t.Setenv 的清理恢复原值。
func m4515aSetOptionalEnv(t *testing.T, name string, value *string) {
	t.Helper()
	t.Setenv(name, "")
	if value == nil {
		if err := os.Unsetenv(name); err != nil {
			t.Fatalf("unset %s: %v", name, err)
		}
		return
	}
	t.Setenv(name, *value)
}

func m4515aString(value string) *string { return &value }

// m4515aCaptureStdout 在 fn 执行期间把 os.Stdout 换成管道并返回其全部输出。run() 在调用时
// 才以 os.Stdout 构造 JSON 日志器，因此必须在调用 run() 之前完成替换。
func m4515aCaptureStdout(t *testing.T, fn func() int) (int, string) {
	t.Helper()
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}
	original := os.Stdout
	os.Stdout = writer
	output := make(chan string, 1)
	go func() {
		raw, _ := io.ReadAll(reader)
		output <- string(raw)
	}()
	code := func() int {
		defer func() { os.Stdout = original }()
		return fn()
	}()
	_ = writer.Close()
	logged := <-output
	_ = reader.Close()
	return code, logged
}

func TestUnauthenticatedDevAllowedIsStrictBoolean(t *testing.T) {
	for _, tc := range []struct {
		name           string
		raw            *string
		allowed, valid bool
	}{
		{name: "unset", raw: nil, allowed: false, valid: true},
		{name: "empty", raw: m4515aString(""), allowed: false, valid: true},
		{name: "whitespace", raw: m4515aString("  "), allowed: false, valid: true},
		{name: "zero", raw: m4515aString("0"), allowed: false, valid: true},
		{name: "one", raw: m4515aString("1"), allowed: true, valid: true},
		// 与既有 parseStrictBoolean 一致：只裁剪首尾空白，不放宽取值集合。
		{name: "one-with-space", raw: m4515aString(" 1 "), allowed: true, valid: true},
		{name: "true", raw: m4515aString("true"), allowed: false, valid: false},
		{name: "TRUE", raw: m4515aString("TRUE"), allowed: false, valid: false},
		{name: "yes", raw: m4515aString("yes"), allowed: false, valid: false},
		{name: "on", raw: m4515aString("on"), allowed: false, valid: false},
		{name: "two", raw: m4515aString("2"), allowed: false, valid: false},
		{name: "leading-zero", raw: m4515aString("01"), allowed: false, valid: false},
		{name: "ten", raw: m4515aString("10"), allowed: false, valid: false},
		{name: "minus-one", raw: m4515aString("-1"), allowed: false, valid: false},
		{name: "fullwidth-one", raw: m4515aString("１"), allowed: false, valid: false},
		{name: "garbage", raw: m4515aString("m4515a-garbage-value"), allowed: false, valid: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m4515aSetOptionalEnv(t, m4515aDevSwitch, tc.raw)
			allowed, valid := unauthenticatedDevAllowed()
			if allowed != tc.allowed || valid != tc.valid {
				t.Fatalf("allowed=%v valid=%v, want %v/%v", allowed, valid, tc.allowed, tc.valid)
			}
		})
	}
}

func TestBuildIssuerWithoutActiveSecretDefersToStartupDecision(t *testing.T) {
	t.Setenv("JWT_PREVIOUS_SECRET", "")
	t.Setenv("JWT_TTL_MINUTES", "")
	t.Setenv("JWT_ISSUER", "")
	for name, secret := range map[string]*string{"unset": nil, "empty": m4515aString(""), "whitespace": m4515aString(" \t ")} {
		t.Run(name, func(t *testing.T) {
			m4515aSetOptionalEnv(t, "JWT_SECRET", secret)
			// 开发开关取任何值都不得影响 buildIssuer：它只决定“没有 secret”这一事实。
			t.Setenv(m4515aDevSwitch, "m4515a-garbage-value")
			issuer, err := buildIssuer(discardMainLogger())
			if issuer != nil || err != nil {
				t.Fatalf("issuer=%v err=%v, want nil/nil", issuer, err)
			}
		})
	}
	// 只设 previous 不得被当成“未设置”而落入开发直通：必须是配置错误。
	t.Setenv("JWT_SECRET", "")
	t.Setenv("JWT_PREVIOUS_SECRET", strings.Repeat("p", 32))
	if issuer, err := buildIssuer(discardMainLogger()); issuer != nil || err == nil {
		t.Fatalf("previous-only issuer=%v err=%v, want rejection", issuer, err)
	}
	// 过短 secret 仍是 fatal，不会因开发开关而降级。
	t.Setenv("JWT_PREVIOUS_SECRET", "")
	t.Setenv("JWT_SECRET", "short")
	t.Setenv(m4515aDevSwitch, "1")
	if issuer, err := buildIssuer(discardMainLogger()); issuer != nil || err == nil {
		t.Fatalf("short-secret issuer=%v err=%v, want rejection", issuer, err)
	}
	t.Setenv("JWT_SECRET", strings.Repeat("s", 32))
	if issuer, err := buildIssuer(discardMainLogger()); issuer == nil || err != nil {
		t.Fatalf("valid issuer=%v err=%v", issuer, err)
	}
}

func TestMissingJWTSecretMessageIsFixedAndNamesExplicitOptIn(t *testing.T) {
	for _, want := range []string{"JWT_SECRET not set", "refusing to start", m4515aDevSwitch + "=1"} {
		if !strings.Contains(missingJWTSecretMessage, want) {
			t.Fatalf("固定错误缺少 %q：%s", want, missingJWTSecretMessage)
		}
	}
}

// TestRunWithoutDatabaseURLServesHealthOnlyAndIgnoresDevSwitch 证明未配置 DATABASE_URL 的
// bring-up 路径保持 M4.513a 之前的语义：只提供 /healthz，既不因缺 JWT_SECRET 拒启动，也
// 不读取（因而不会拒绝或回显）开发开关。预先取消的 context 使 serveAPI 不监听即返回 0。
func TestRunWithoutDatabaseURLServesHealthOnlyAndIgnoresDevSwitch(t *testing.T) {
	for name, devSwitch := range map[string]*string{
		"unset": nil, "zero": m4515aString("0"), "one": m4515aString("1"),
		"garbage": m4515aString("m4515a-garbage-value"),
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("DATABASE_URL", "")
			t.Setenv("JWT_SECRET", "")
			t.Setenv("JWT_PREVIOUS_SECRET", "")
			t.Setenv("API_ADDR", "127.0.0.1:0")
			m4515aSetOptionalEnv(t, m4515aDevSwitch, devSwitch)
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			code, logged := m4515aCaptureStdout(t, func() int { return run(ctx) })
			if code != 0 {
				t.Fatalf("exit=%d, want 0; log=%s", code, logged)
			}
			if !strings.Contains(logged, "DATABASE_URL not set; resource API disabled (health only)") {
				t.Fatalf("缺少 health-only 日志：%s", logged)
			}
			for _, forbidden := range []string{missingJWTSecretMessage, m4515aDevSwitch + " rejected",
				"m4515a-garbage-value", "resource API is UNAUTHENTICATED"} {
				if strings.Contains(logged, forbidden) {
					t.Fatalf("health-only 路径输出了 %q：%s", forbidden, logged)
				}
			}
		})
	}
}

// TestRunRejectsUnusableDatabaseURLBeforeJWTDecision 锁定决策顺序：配置了 DATABASE_URL 但
// 无法建池时先以固定类别失败，JWT/开发开关决策不会被触达，也不回显 DSN。
func TestRunRejectsUnusableDatabaseURLBeforeJWTDecision(t *testing.T) {
	const dsnSentinel = "m4515a-dsn-secret"
	t.Setenv("DATABASE_URL", "postgres://user:"+dsnSentinel+"@db.invalid/sentineledr")
	t.Setenv("POSTGRES_ALLOW_PLAINTEXT", "")
	t.Setenv("JWT_SECRET", "")
	t.Setenv("JWT_PREVIOUS_SECRET", "")
	t.Setenv(m4515aDevSwitch, "m4515a-garbage-value")
	code, logged := m4515aCaptureStdout(t, func() int { return run(context.Background()) })
	if code != 1 || !strings.Contains(logged, "postgres init failed") {
		t.Fatalf("exit=%d log=%s, want postgres init failure", code, logged)
	}
	for _, forbidden := range []string{missingJWTSecretMessage, m4515aDevSwitch + " rejected", dsnSentinel,
		"m4515a-garbage-value"} {
		if strings.Contains(logged, forbidden) {
			t.Fatalf("输出了 %q：%s", forbidden, logged)
		}
	}
}
