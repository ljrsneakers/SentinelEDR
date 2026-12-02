package ai

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/sentineledr/center/internal/alerting/egress"
)

// TestOpenAICompatTransportUsesEgressGuard 证明 local/deepseek(OpenAI 兼容)provider 的
// http.Transport 装配了 egress 出网守卫,与 webhook/SMTP 告警投递面同策。endpoint 由租户经
// /settings/ai 配置,是与告警端点同类的"可配出网面":若该守卫缺失(即回到裸 http.Client /
// http.DefaultTransport),租户管理员即可把 endpoint 指向 169.254.169.254 令 center 从自身
// 网络位面发起 SSRF —— 正是本用例锁定的回归。两个方向都断言:
//   - 云元数据/链路本地目标在 TCP 建连前即以 egress.ErrBlocked 中止;
//   - loopback 不被守卫拒绝(egress 策略刻意放行,保一体机/离线部署 local provider 指向
//     127.0.0.1 推理服务可用)。
func TestOpenAICompatTransportUsesEgressGuard(t *testing.T) {
	for _, tc := range []struct {
		name string
		cfg  Config
	}{
		{"local", Config{Provider: "local", Endpoint: "https://api.example.test/v1"}},
		{"deepseek", Config{Provider: "deepseek", APIKey: "k", Endpoint: "https://api.example.test"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, err := NewProvider(tc.cfg)
			if err != nil {
				t.Fatalf("build provider: %v", err)
			}
			dp, ok := p.(*openAICompatProvider)
			if !ok {
				t.Fatalf("provider is %T, want *openAICompatProvider", p)
			}
			transport, ok := dp.client.Transport.(*http.Transport)
			if !ok || transport.DialContext == nil {
				t.Fatalf("provider client must carry a guarded *http.Transport, got %#v", dp.client.Transport)
			}
			// 拦截:云元数据/链路本地目标在建连前即被守卫拒绝(守卫在 DNS 解析后、TCP 建连前
			// 逐候选 IP 拦截,故对字面 IP 也生效)。
			if _, dialErr := transport.DialContext(context.Background(), "tcp", "169.254.169.254:9"); !errors.Is(dialErr, egress.ErrBlocked) {
				t.Fatalf("dial to metadata IP = %v, want egress.ErrBlocked", dialErr)
			}
			// 放行:loopback 是 on-prem local provider 的合法目标,绝不能被守卫拒绝(连接失败
			// 可接受,但错误不能是 egress.ErrBlocked)。
			if _, dialErr := transport.DialContext(context.Background(), "tcp", "127.0.0.1:9"); errors.Is(dialErr, egress.ErrBlocked) {
				t.Fatalf("dial to loopback must not be egress-blocked (on-prem local provider), got %v", dialErr)
			}
		})
	}
}
