package storage

// useradmin.go 是账户的写侧(创建/更新用户),与 accounts.go 的只读面分开:登录热
// 路径只需读,而建号是运维带外操作,权限与调用方都不同,故拆成独立的窄接口。首个管理员
// 的引导(bootstrap)即通过此面 + cmd/adminctl 完成 —— 口令哈希由上层 auth 包生成,存储
// 层只接收已经算好的 argon2id 摘要,绝不接触明文。

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/sentineledr/center/internal/auth"
)

// MaxLoginAuthVersion 是数据库/JSON共用的JavaScript安全整数授权版本上限。
const MaxLoginAuthVersion int64 = 9007199254740991

var (
	// ErrInvalidUserWrite 表示账户写请求或数据库 RETURNING 成功值不满足登录契约。
	// 调用方只能映射为固定失败，不得回显字段、摘要或底层错误正文。
	ErrInvalidUserWrite = errors.New("storage: invalid user write")
	// ErrUserReactivationRequired 表示同名未删除账户当前已停用，必须由带外调用方
	// 显式批准复活；普通密码重置不得静默把它重新置为 active。
	ErrUserReactivationRequired = errors.New("storage: user reactivation requires approval")
	// ErrInvalidAdminMFAReset 表示带外 MFA 灾备请求或数据库成功值不满足固定契约。
	ErrInvalidAdminMFAReset = errors.New("storage: invalid admin MFA reset")
)

// 编译期断言:*Postgres 满足账户写契约。
var _ UserWriter = (*Postgres)(nil)

// UpsertUserInput 是创建或更新一个用户所需的字段。PasswordHash 必须是上层算好的
// argon2id PHC 串(存储层不做明文哈希,以免把明文口令带进 SQL 层日志/参数)。Role 需为
// user_role_t 枚举值(owner/admin/analyst/viewer),非法值由数据库枚举转换拒绝。
type UpsertUserInput struct {
	OrgID        string
	Username     string
	PasswordHash string
	Role         string
	// Reactivate 只授权本次冲突更新恢复已停用账户。新建账户仍默认 active；
	// false 时命中 inactive 行必须零更新并返回 ErrUserReactivationRequired。
	Reactivate bool
}

// ResetUserMFAInput 是 adminctl 的显式灾备输入。该工具沿用引导时的组织+用户名定位，
// 数据库函数只允许命中当前 active owner；Approved 必须由独立命令行确认门提供。
type ResetUserMFAInput struct {
	OrgID    string
	Username string
	Approved bool
}

// UserMFAResetResult 只返回非秘密完成事实。Changed=false 只表示数据库以同目标、
// 同当前授权版本的既有灾备审计证明了完成未知重跑；任意原本未启用 MFA 的账号不得冒充成功。
type UserMFAResetResult struct {
	ID          string
	AuthVersion int64
	Changed     bool
}

// ValidateUpsertUserInput 在任何事务/SQL 前冻结协作账户写者必须遵守的契约。
// username 大小写冲突仍由 PostgreSQL lower()+实际 collation 决定；这里只证明
// 规范组织身份、登录可承受的文本成本、受控角色与有界 PHC。
func ValidateUpsertUserInput(in UpsertUserInput) error {
	if !ValidLoginUUID(in.OrgID) || !ValidLoginUsername(in.Username) ||
		strings.TrimSpace(in.Username) != in.Username || !auth.ValidPasswordHash(in.PasswordHash) {
		return ErrInvalidUserWrite
	}
	switch in.Role {
	case "owner", "admin", "analyst", "viewer":
		return nil
	default:
		return ErrInvalidUserWrite
	}
}

// ValidateResetUserMFAInput 在任何事务/SQL 前冻结带外灾备身份和显式批准。
func ValidateResetUserMFAInput(in ResetUserMFAInput) error {
	if !ValidLoginUUID(in.OrgID) || !ValidLoginUsername(in.Username) ||
		strings.TrimSpace(in.Username) != in.Username || !in.Approved {
		return ErrInvalidAdminMFAReset
	}
	return nil
}

// UserWriter 是带外账户写面：既承载首个管理员引导，也承载必须由数据库运维凭据和
// 显式确认共同授权的 MFA 灾备；浏览器管理 API 不使用本接口。
type UserWriter interface {
	// UpsertUser 在给定 org 下按用户名(大小写不敏感)创建或更新用户,返回用户 id。
	// 幂等:重复引导同一管理员只会刷新其口令/角色而非报错。
	UpsertUser(ctx context.Context, in UpsertUserInput) (id string, err error)
	// ResetUserMFA 只清除指定稳定身份的第二因子材料。已证明的完成未知重跑返回 Changed=false。
	ResetUserMFA(ctx context.Context, in ResetUserMFAInput) (UserMFAResetResult, error)
}

// UpsertUser 先幂等 upsert 默认组织(使全新库也能直接引导,无需先跑种子),再按
// (org_id, lower(username)) 冲突键 upsert 用户;命中冲突则刷新口令哈希/角色并复活账户
// (is_active=true)。整段在一个事务里完成,避免"建了组织却没建用户"的中间态。
//
// ON CONFLICT 的推断目标 (org_id, lower(username)) WHERE deleted_at IS NULL 精确匹配
// ux_users_org_username 这个部分表达式唯一索引,故能命中它做 upsert。
func (p *Postgres) UpsertUser(ctx context.Context, in UpsertUserInput) (string, error) {
	if err := ValidateUpsertUserInput(in); err != nil {
		return "", err
	}

	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return "", fmt.Errorf("storage: upsert user: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if _, err := tx.Exec(ctx,
		`INSERT INTO organizations (id, name) VALUES ($1, 'default') ON CONFLICT (id) DO NOTHING`,
		in.OrgID,
	); err != nil {
		return "", fmt.Errorf("storage: upsert user: ensure org: %w", err)
	}

	var id string
	if err := tx.QueryRow(ctx,
		`SELECT user_id::text
		   FROM public.sentineledr_admin_upsert_user($1::uuid,$2::text,$3::text,$4::user_role_t,$5::boolean)`,
		in.OrgID, in.Username, in.PasswordHash, in.Role, in.Reactivate,
	).Scan(&id); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return "", ErrUserReactivationRequired
		}
		return "", fmt.Errorf("storage: upsert user: %w", err)
	}
	if !ValidLoginUUID(id) {
		return "", ErrInvalidUserWrite
	}

	if err := tx.Commit(ctx); err != nil {
		return "", fmt.Errorf("storage: upsert user: commit: %w", err)
	}
	return id, nil
}

// ResetUserMFA 是唯一 Owner 丢失 TOTP 与全部恢复码时的带外灾备路径。最小权限
// SECURITY DEFINER 函数在数据库内完成 active-owner资格、组织锁、行锁、秘密清除、
// 授权版本推进与固定审计；adminctl 身份本身不得读取用户名、MFA秘密或审计正文。
func (p *Postgres) ResetUserMFA(ctx context.Context, in ResetUserMFAInput) (UserMFAResetResult, error) {
	if err := ValidateResetUserMFAInput(in); err != nil {
		return UserMFAResetResult{}, err
	}
	var result UserMFAResetResult
	err := p.pool.QueryRow(ctx, `SELECT user_id::text,auth_version,changed
	    FROM public.sentineledr_admin_reset_user_mfa($1::uuid,$2::text,$3::boolean)`,
		in.OrgID, in.Username, in.Approved,
	).Scan(&result.ID, &result.AuthVersion, &result.Changed)
	if err != nil {
		return UserMFAResetResult{}, fmt.Errorf("storage: reset user MFA: execute: %w", err)
	}
	if !ValidLoginUUID(result.ID) || result.AuthVersion < 1 || result.AuthVersion > MaxLoginAuthVersion {
		return UserMFAResetResult{}, ErrInvalidAdminMFAReset
	}
	return result, nil
}

// 说明:ON CONFLICT 的部分索引推断需要 pgx 透传给 PostgreSQL;此处显式引用 pgx 以保持
// 与其它 *_postgres.go 一致的导入形态(并为未来可能的 pgx.ErrNoRows 处理留出位置)。
var _ = pgx.ErrNoRows
