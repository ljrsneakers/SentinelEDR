package api

// 租户作用域(tenant scoping)的单一入口。所有资产/查询类只读端点在构造 storage 查询
// 或按 (org,id) 精确读取前,都必须经由 orgScope(r) 取得"本次请求应被限制到的组织 id",
// 而不是硬编码 storage.DefaultOrgID —— 这是把 JWT 里的 `org` 声明回灌到读侧、实现按租户
// 强隔离的收口点。
//
// 语义:
//   - 受保护模式(设置了 JWT_SECRET):请求已过 auth.Middleware,context 里带有 *Claims。
//     此时返回 claims.OrgID —— 调用者只能读到自己组织的数据,越权读取被从源头掐断
//     (即便攻击者猜到别的组织的资源 UUID,storage 查询也会带上他自己的 org 谓词而查不到)。
//   - 开发/单机拉起模式(未设置 JWT_SECRET):请求不过 Middleware,context 里没有 Claims，
//     此时才回落到 storage.DefaultOrgID，保持"无鉴权即单租户默认组织"的既有行为。
//     认证模式的 Claims 已由 auth.Verify 保证 org 为规范 UUID，绝不能把畸形/空 org 回落
//     成默认租户授权。
//
// 刻意不做的事:threat_intel 是全局 IP 信誉表(无 org_id 列),按设计跨租户共享,故其查询端点
// 绝不经过本函数;本函数只服务 findings/servers/agents/chains/reports/recordings 这些带
// org_id 归属的资源。
//
// 依赖方向安全:api 包本就已经 import auth(见 auth.go 的登录缝合),auth 反向不 import api
// (它自带 writeAuthError 以避免 import 环),因此此处 import auth 不会引入循环依赖。
import (
	"net/http"

	"github.com/sentineledr/center/internal/auth"
	"github.com/sentineledr/center/internal/storage"
)

// orgScope 返回本次请求应被限制到的组织 id:只要存在已认证 Claims 就使用 claims.OrgID，
// 仅无 Claims 时回落 storage.DefaultOrgID(开发/单机无鉴权模式)。所有带 org_id 归属的资源读端点
// 都应以它替代硬编码的 storage.DefaultOrgID,把租户隔离收敛到单点、便于审计。
func orgScope(r *http.Request) string {
	if claims, ok := auth.ClaimsFrom(r.Context()); ok {
		return claims.OrgID
	}
	return storage.DefaultOrgID
}
