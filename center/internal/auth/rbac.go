package auth

// Role 是系统角色的字符串类型别名。取值与数据库 user_role_t 枚举保持一致,
// 便于从 DB 直接映射进 JWT 的 role 声明,再由 RBAC 判定。
type Role string

// 角色常量。分级为全序:owner > admin > analyst > viewer,高角色隐含低角色的
// 全部权限(见 AtLeast)。
const (
	RoleOwner   Role = "owner"   // 组织所有者:最高权限
	RoleAdmin   Role = "admin"   // 管理员:用户/配置管理
	RoleAnalyst Role = "analyst" // 分析师:处置告警、调查
	RoleViewer  Role = "viewer"  // 只读:仅查看
)

// roleRanks 把角色映射到数值等级,数值越大权限越高。未登记的角色不在表中,
// 经 RoleRank 取到零值 0(视为无权限),从而"默认拒绝"。
var roleRanks = map[string]int{
	string(RoleOwner):   4,
	string(RoleAdmin):   3,
	string(RoleAnalyst): 2,
	string(RoleViewer):  1,
}

// RoleRank 返回角色的等级:owner=4、admin=3、analyst=2、viewer=1;未知角色
// (含空串、拼写错误、被删除的枚举值)一律返回 0。返回 0 让未知角色天然无法
// 通过任何 AtLeast 判定,契合"默认拒绝"的安全默认。
func RoleRank(r string) int {
	return roleRanks[r]
}

// AtLeast 判定持有角色 have 是否满足最低要求 min(即 have 的等级 >= min 的
// 等级)。
//
// 额外要求 min 本身必须是已知角色(等级 > 0):否则一旦调用方误传了一个拼错
// 的门槛角色,min 等级为 0,任何 have 都会"意外通过"——这正是最危险的越权。
// 因此把 min 未知显式判为不通过,宁可错拒也不错放。
func AtLeast(have, min string) bool {
	minRank := RoleRank(min)
	return minRank > 0 && RoleRank(have) >= minRank
}
