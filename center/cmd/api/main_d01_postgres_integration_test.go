//go:build postgresintegration

package main

// M4.515a：以真实 PostgreSQL 16 与部署 API LOGIN 槽执行 run()，证明 D-01 启动矩阵。
//
// 只有 storage.New 成功之后 run() 才会做 JWT_SECRET / API_ALLOW_UNAUTHENTICATED_DEV 决策，
// 因此该矩阵必须连接真实数据库：设置 DATABASE_URL 且 JWT_SECRET 为空时，开关未设、"0"
// 与非法值都退出 1（非法值不回显），只有严格的 "1" 进入开发直通并开始监听；JWT 模式根本
// 不读取该开关（非法值不会触发开关错误，而是继续走 JWT 模式自身的配置校验）。
//
// 需要 TEST_API_DATABASE_URL（sentineledr-api-a 槽）与 TEST_POSTGRES_ALLOW_PLAINTEXT=1。

import (
	"bufio"
	"context"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// m4515aRunEnv 冻结 run() 读取的全部可选配置，避免宿主/容器环境泄入启动矩阵。
func m4515aRunEnv(t *testing.T, apiURL string) {
	t.Helper()
	t.Setenv("DATABASE_URL", apiURL)
	t.Setenv("POSTGRES_ALLOW_PLAINTEXT", "1")
	t.Setenv("API_ADDR", "127.0.0.1:0")
	for _, name := range []string{
		"JWT_SECRET", "JWT_PREVIOUS_SECRET", "JWT_TTL_MINUTES", "JWT_ISSUER",
		"MFA_MASTER_KEY", "MFA_PREVIOUS_MASTER_KEY", "MFA_TOTP_REWRAP_ENABLED",
		"REFRESH_MASTER_KEY", "REFRESH_PREVIOUS_MASTER_KEY", "AUTH_REFRESH_COOKIE_SECURE", "AUTH_PUBLIC_ORIGIN",
		"AI_SETTINGS_MASTER_KEY", "ALERT_CREDENTIALS_MASTER_KEY", "REPORT_PDF_SOCKET",
		"AI_PROVIDER", "AI_API_KEY", "AI_ENDPOINT", "AI_MODEL", "ANTHROPIC_API_KEY", "DEEPSEEK_API_KEY",
		"AGENT_INSTALLER_ENDPOINT",
	} {
		t.Setenv(name, "")
	}
}

// m4515aRunUntilListening 在后台执行 run()，逐行观察 stdout；看到 "api listening" 即取消
// context 并等待 run() 返回。超时未监听则取消并报告。
func m4515aRunUntilListening(t *testing.T, timeout time.Duration) (code int, logged string, listened bool) {
	t.Helper()
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}
	original := os.Stdout
	os.Stdout = writer
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var mu sync.Mutex
	var lines []string
	seen := make(chan struct{})
	scanDone := make(chan struct{})
	go func() {
		defer close(scanDone)
		scanner := bufio.NewScanner(reader)
		scanner.Buffer(make([]byte, 0, 64<<10), 1<<20)
		signalled := false
		for scanner.Scan() {
			line := scanner.Text()
			mu.Lock()
			lines = append(lines, line)
			mu.Unlock()
			if !signalled && strings.Contains(line, `"api listening"`) {
				signalled = true
				close(seen)
			}
		}
	}()
	result := make(chan int, 1)
	go func() { result <- run(ctx) }()

	select {
	case <-seen:
		listened = true
		cancel()
		code = <-result
	case code = <-result:
	case <-time.After(timeout):
		cancel()
		code = <-result
	}
	os.Stdout = original
	_ = writer.Close()
	<-scanDone
	_ = reader.Close()
	mu.Lock()
	defer mu.Unlock()
	return code, strings.Join(lines, "\n"), listened
}

func TestRunD01StartupMatrixWithRealDatabaseIntegration(t *testing.T) {
	apiURL := os.Getenv("TEST_API_DATABASE_URL")
	if apiURL == "" || os.Getenv("TEST_POSTGRES_ALLOW_PLAINTEXT") != "1" {
		t.Fatal("TEST_API_DATABASE_URL and TEST_POSTGRES_ALLOW_PLAINTEXT=1 are required for postgresintegration")
	}
	const garbage = "m4515a-garbage-switch-value"

	refused := []struct {
		name      string
		devSwitch *string
		wantLog   string
	}{
		{name: "unset", devSwitch: nil, wantLog: missingJWTSecretMessage},
		{name: "empty", devSwitch: m4515aString(""), wantLog: missingJWTSecretMessage},
		{name: "zero", devSwitch: m4515aString("0"), wantLog: missingJWTSecretMessage},
		{name: "garbage", devSwitch: m4515aString(garbage), wantLog: m4515aDevSwitch + " rejected"},
		{name: "true-word", devSwitch: m4515aString("true"), wantLog: m4515aDevSwitch + " rejected"},
	}
	for _, tc := range refused {
		t.Run("jwt-unset/"+tc.name, func(t *testing.T) {
			m4515aRunEnv(t, apiURL)
			m4515aSetOptionalEnv(t, m4515aDevSwitch, tc.devSwitch)
			code, logged, listened := m4515aRunUntilListening(t, 30*time.Second)
			if code != 1 || listened {
				t.Fatalf("exit=%d listened=%v, want refusal before listening; log=%s", code, listened, logged)
			}
			if !strings.Contains(logged, tc.wantLog) {
				t.Fatalf("缺少固定启动错误 %q：%s", tc.wantLog, logged)
			}
			for _, forbidden := range []string{garbage, "resource API is UNAUTHENTICATED", "api listening", apiURL} {
				if strings.Contains(logged, forbidden) {
					t.Fatalf("拒启动路径输出了 %q：%s", forbidden, logged)
				}
			}
		})
	}

	t.Run("jwt-unset/one", func(t *testing.T) {
		m4515aRunEnv(t, apiURL)
		t.Setenv(m4515aDevSwitch, "1")
		code, logged, listened := m4515aRunUntilListening(t, 60*time.Second)
		if code != 0 || !listened {
			t.Fatalf("exit=%d listened=%v, want dev bring-up then clean shutdown; log=%s", code, listened, logged)
		}
		if !strings.Contains(logged, "JWT_SECRET not set; resource API is UNAUTHENTICATED (dev mode)") {
			t.Fatalf("开发直通缺少显式警告：%s", logged)
		}
		if strings.Contains(logged, missingJWTSecretMessage) || strings.Contains(logged, apiURL) {
			t.Fatalf("开发直通输出了拒启动文案或 DSN：%s", logged)
		}
	})

	// JWT 模式不读取开发开关：非法值不触发开关错误，进程继续走 JWT 模式的 MFA 配置校验
	// （此处故意缺 MFA_MASTER_KEY，以固定类别失败，避免拉起完整认证栈）。
	t.Run("jwt-set/garbage-switch-not-read", func(t *testing.T) {
		m4515aRunEnv(t, apiURL)
		t.Setenv("JWT_SECRET", strings.Repeat("j", 48))
		t.Setenv(m4515aDevSwitch, garbage)
		code, logged, listened := m4515aRunUntilListening(t, 30*time.Second)
		if code != 1 || listened || !strings.Contains(logged, "MFA encryption configuration rejected") {
			t.Fatalf("exit=%d listened=%v log=%s, want JWT-mode MFA rejection", code, listened, logged)
		}
		for _, forbidden := range []string{m4515aDevSwitch + " rejected", missingJWTSecretMessage, garbage, "resource API is UNAUTHENTICATED"} {
			if strings.Contains(logged, forbidden) {
				t.Fatalf("JWT 模式输出了 %q：%s", forbidden, logged)
			}
		}
	})
}
