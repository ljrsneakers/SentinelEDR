// Command adminctl 引导/重置 center 的管理员账户,让登录能够端到端使用。
//
// 数据库种子(deploy/postgres/02-seed.sql)只创建默认组织而不含任何用户 —— 首个可登录
// 账户的口令绝不应写死在仓库或镜像里。本命令把这一步留给部署方带外执行:口令经 argon2id
// 哈希后落库,明文只存在于本进程内存,既不进日志也不进 SQL 参数以外的任何地方。
//
// 幂等:对同一 org+用户名重复执行只会刷新其口令与角色(见 storage.UpsertUser),因此它同时
// 充当"重置管理员口令"的运维工具。
//
// 用法:
//
//	DATABASE_URL=postgres://user:pass@host:5432/db \
//	ADMIN_PASSWORD='……' \
//	center-adminctl -username admin -role owner
//
// 唯一 active owner 遗失 TOTP 与全部恢复码时，可由数据库运维凭据执行：
//
//	center-adminctl -reset-mfa -approve-mfa-reset -username admin
//
// MFA 主密钥轮换期间，可只读检查全局 previous 依赖与退役就绪状态：
//
//	center-adminctl -mfa-key-status
//
// Refresh 主密钥轮换期间，可只读检查全局 previous/legacy family 依赖：
//
//	center-adminctl -refresh-key-status
//
// 口令只允许从环境变量 ADMIN_PASSWORD 读取，避免进入进程列表或 shell 历史；
// `-password` 不注册且固定失败关闭。
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/sentineledr/center/internal/auth"
	"github.com/sentineledr/center/internal/storage"
)

// minPasswordLen 是引导口令的最低长度。这是带外运维操作,门槛设低即可,真正的抗爆破由
// argon2id 承担;此处只拦住手滑设的空/超短口令。
const minPasswordLen = 8

var errAdminBootstrapFailed = errors.New("admin bootstrap failed")

type adminStore interface {
	storage.UserWriter
	storage.MFAKeyRetirementReader
	storage.RefreshKeyRetirementReader
	Close()
}

type adminDependencies struct {
	hashPassword func(string) (string, error)
	openStore    func(context.Context, string, *slog.Logger, storage.PostgresDialConfig) (adminStore, error)
}

type adminRequest struct {
	Operation  adminOperation
	Username   string
	Password   string
	OrgID      string
	Role       string
	Reactivate bool
}

type adminOperation string

const (
	adminOperationBootstrap     adminOperation = "bootstrap"
	adminOperationMFAReset      adminOperation = "mfa_reset"
	adminOperationMFAStatus     adminOperation = "mfa_key_status"
	adminOperationRefreshStatus adminOperation = "refresh_key_status"
)

type adminResult struct {
	ID                   string
	Role                 string
	ReactivationApproved bool
	Operation            adminOperation
	AuthVersion          int64
	Changed              bool
	MFAPhase             string
	PreviousTOTP         int64
	PreviousRecoverySets int64
	RefreshPhase         string
	PreviousLiveFamilies int64
	UnknownLiveFamilies  int64
	RetirementReady      bool
}

type adminMFAStatusOutput struct {
	Phase                string `json:"phase"`
	PreviousTOTP         int64  `json:"previous_totp"`
	PreviousRecoverySets int64  `json:"previous_recovery_sets"`
	RetirementReady      bool   `json:"retirement_ready"`
}

type adminRefreshStatusOutput struct {
	Phase                string `json:"phase"`
	PreviousLiveFamilies int64  `json:"previous_live_families"`
	UnknownLiveFamilies  int64  `json:"unknown_live_families"`
	RetirementReady      bool   `json:"retirement_ready"`
}

func productionAdminDependencies() adminDependencies {
	return adminDependencies{
		hashPassword: auth.HashPassword,
		openStore: func(ctx context.Context, databaseURL string, log *slog.Logger,
			dialConfig storage.PostgresDialConfig,
		) (adminStore, error) {
			return storage.New(ctx, databaseURL, log, dialConfig)
		},
	}
}

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	result, err := run(ctx, os.Args[1:], os.Getenv, log, productionAdminDependencies())
	if err != nil {
		safeAdminLog(log, slog.LevelError, "admin operation failed")
		os.Exit(1)
	}
	if result.Operation == adminOperationMFAStatus {
		safeAdminLog(log, slog.LevelInfo, "admin operation completed",
			"operation", result.Operation,
			"phase", result.MFAPhase,
			"previous_totp", result.PreviousTOTP,
			"previous_recovery_sets", result.PreviousRecoverySets,
			"retirement_ready", result.RetirementReady,
		)
		encoded, _ := json.Marshal(adminMFAStatusOutput{Phase: result.MFAPhase,
			PreviousTOTP: result.PreviousTOTP, PreviousRecoverySets: result.PreviousRecoverySets,
			RetirementReady: result.RetirementReady})
		_, _ = fmt.Fprintln(os.Stdout, string(encoded))
		return
	}
	if result.Operation == adminOperationRefreshStatus {
		safeAdminLog(log, slog.LevelInfo, "admin operation completed",
			"operation", result.Operation,
			"phase", result.RefreshPhase,
			"previous_live_families", result.PreviousLiveFamilies,
			"unknown_live_families", result.UnknownLiveFamilies,
			"retirement_ready", result.RetirementReady,
		)
		encoded, _ := json.Marshal(adminRefreshStatusOutput{Phase: result.RefreshPhase,
			PreviousLiveFamilies: result.PreviousLiveFamilies,
			UnknownLiveFamilies:  result.UnknownLiveFamilies,
			RetirementReady:      result.RetirementReady})
		_, _ = fmt.Fprintln(os.Stdout, string(encoded))
		return
	}
	safeAdminLog(log, slog.LevelInfo, "admin operation completed",
		"id", result.ID,
		"operation", result.Operation,
		"role", result.Role,
		"reactivation_approved", result.ReactivationApproved,
		"auth_version", result.AuthVersion,
		"changed", result.Changed,
	)
	// 已提交事实不能因 stdout 关闭而改写成失败；ID 已在 Commit 前验证为规范 UUID。
	_, _ = fmt.Fprintln(os.Stdout, result.ID)
}

func run(ctx context.Context, args []string, getenv func(string) string, log *slog.Logger,
	deps adminDependencies,
) (adminResult, error) {
	if ctx == nil || ctx.Err() != nil || getenv == nil || log == nil || deps.openStore == nil {
		return adminResult{}, errAdminBootstrapFailed
	}
	request, ok := parseAdminRequest(args, getenv)
	if !ok {
		return adminResult{}, errAdminBootstrapFailed
	}
	databaseURL, ok := callAdminGetenv(getenv, "DATABASE_URL")
	if !ok || databaseURL == "" || strings.TrimSpace(databaseURL) != databaseURL {
		return adminResult{}, errAdminBootstrapFailed
	}
	allowPlaintext, ok := callAdminGetenv(getenv, "POSTGRES_ALLOW_PLAINTEXT")
	if !ok {
		return adminResult{}, errAdminBootstrapFailed
	}
	var upsertInput storage.UpsertUserInput
	if request.Operation == adminOperationBootstrap {
		if deps.hashPassword == nil {
			return adminResult{}, errAdminBootstrapFailed
		}
		hash, completed := callAdminHash(deps.hashPassword, request.Password)
		request.Password = ""
		if !completed || !auth.ValidPasswordHash(hash) {
			return adminResult{}, errAdminBootstrapFailed
		}
		upsertInput = storage.UpsertUserInput{
			OrgID: request.OrgID, Username: request.Username, PasswordHash: hash,
			Role: request.Role, Reactivate: request.Reactivate,
		}
		if storage.ValidateUpsertUserInput(upsertInput) != nil {
			return adminResult{}, errAdminBootstrapFailed
		}
	}

	store, ok := callOpenAdminStore(ctx, deps.openStore, databaseURL, log, storage.PostgresDialConfig{
		AllowPlaintext: allowPlaintext == "1",
	})
	if !ok {
		return adminResult{}, errAdminBootstrapFailed
	}
	defer safeCloseAdminStore(store)

	if request.Operation == adminOperationMFAStatus {
		status, completed := callAdminMFAKeyStatus(ctx, store)
		if !completed || !validAdminMFAKeyStatus(status) {
			return adminResult{}, errAdminBootstrapFailed
		}
		return adminResult{Operation: adminOperationMFAStatus, MFAPhase: status.PhaseName(),
			PreviousTOTP: status.PreviousTOTP, PreviousRecoverySets: status.PreviousRecoverySets,
			RetirementReady: status.Ready()}, nil
	}
	if request.Operation == adminOperationRefreshStatus {
		status, completed := callAdminRefreshKeyStatus(ctx, store)
		if !completed || !validAdminRefreshKeyStatus(status) {
			return adminResult{}, errAdminBootstrapFailed
		}
		return adminResult{Operation: adminOperationRefreshStatus, RefreshPhase: status.PhaseName(),
			PreviousLiveFamilies: status.PreviousLiveFamilies,
			UnknownLiveFamilies:  status.UnknownLiveFamilies,
			RetirementReady:      status.Ready()}, nil
	}

	if request.Operation == adminOperationMFAReset {
		input := storage.ResetUserMFAInput{
			OrgID: request.OrgID, Username: request.Username, Approved: true,
		}
		if storage.ValidateResetUserMFAInput(input) != nil {
			return adminResult{}, errAdminBootstrapFailed
		}
		reset, completed := callAdminMFAReset(ctx, store, input)
		if !completed || !storage.ValidLoginUUID(reset.ID) || reset.AuthVersion < 1 ||
			reset.AuthVersion > storage.MaxLoginAuthVersion {
			return adminResult{}, errAdminBootstrapFailed
		}
		return adminResult{ID: reset.ID, Operation: adminOperationMFAReset,
			AuthVersion: reset.AuthVersion, Changed: reset.Changed}, nil
	}

	id, ok := callAdminUpsert(ctx, store, upsertInput)
	if !ok || !storage.ValidLoginUUID(id) {
		return adminResult{}, errAdminBootstrapFailed
	}
	return adminResult{ID: id, Role: request.Role, ReactivationApproved: request.Reactivate,
		Operation: adminOperationBootstrap}, nil
}

func parseAdminRequest(args []string, getenv func(string) string) (adminRequest, bool) {
	if getenv == nil {
		return adminRequest{}, false
	}
	flags := flag.NewFlagSet("adminctl", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	username := flags.String("username", "", "administrator username")
	role := flags.String("role", "owner", "owner|admin|analyst|viewer")
	orgID := flags.String("org", storage.DefaultOrgID, "organization UUID")
	reactivate := flags.Bool("reactivate", false, "explicitly reactivate an inactive account")
	resetMFA := flags.Bool("reset-mfa", false, "clear MFA for an active owner in disaster recovery")
	approveMFAReset := flags.Bool("approve-mfa-reset", false, "confirm destructive MFA secret removal")
	mfaKeyStatus := flags.Bool("mfa-key-status", false, "show global previous-key retirement readiness")
	refreshKeyStatus := flags.Bool("refresh-key-status", false, "show global refresh previous-key retirement readiness")
	// -password 故意不注册：明文 flag 会进入进程列表与 shell 历史，必须固定拒绝。
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return adminRequest{}, false
	}
	visited := make(map[string]bool)
	flags.Visit(func(f *flag.Flag) { visited[f.Name] = true })
	if *mfaKeyStatus || *refreshKeyStatus {
		for _, forbidden := range []string{"username", "role", "org", "reactivate", "reset-mfa", "approve-mfa-reset"} {
			if visited[forbidden] {
				return adminRequest{}, false
			}
		}
		if *mfaKeyStatus == *refreshKeyStatus {
			return adminRequest{}, false
		}
		if *mfaKeyStatus {
			return adminRequest{Operation: adminOperationMFAStatus}, true
		}
		return adminRequest{Operation: adminOperationRefreshStatus}, true
	}
	normalizedOrg, validOrg := storage.NormalizeLoginOrgID(*orgID)
	request := adminRequest{
		Operation:  adminOperationBootstrap,
		Username:   strings.TrimSpace(*username),
		OrgID:      normalizedOrg,
		Role:       strings.ToLower(strings.TrimSpace(*role)),
		Reactivate: *reactivate,
	}
	if !validOrg || !storage.ValidLoginUsername(request.Username) {
		return adminRequest{}, false
	}
	if *resetMFA {
		if !*approveMFAReset || visited["role"] || visited["reactivate"] {
			return adminRequest{}, false
		}
		request.Operation = adminOperationMFAReset
		request.Role = ""
		return request, true
	}
	if *approveMFAReset {
		return adminRequest{}, false
	}
	password, ok := callAdminGetenv(getenv, "ADMIN_PASSWORD")
	if !ok {
		return adminRequest{}, false
	}
	request.Password = password
	if len(request.Password) < minPasswordLen || len(request.Password) > storage.MaxLoginRequestBytes ||
		!utf8.ValidString(request.Password) || !validAdminRole(request.Role) ||
		!validAdminLoginCarrier(request) {
		return adminRequest{}, false
	}
	return request, true
}

func validAdminRole(role string) bool {
	switch role {
	case "owner", "admin", "analyst", "viewer":
		return true
	default:
		return false
	}
}

// validAdminLoginCarrier 以生产 encoding/json 的保守转义规则证明本次新凭据可装入
// M4.144a 的 4 KiB 登录信封；字段各自有界但组合/转义超限的账户不得被创建。
func validAdminLoginCarrier(request adminRequest) bool {
	body, err := json.Marshal(struct {
		Username string `json:"username"`
		Password string `json:"password"`
		Org      string `json:"org"`
	}{Username: request.Username, Password: request.Password, Org: request.OrgID})
	return err == nil && len(body) <= storage.MaxLoginRequestBytes
}

func callAdminGetenv(getenv func(string) string, key string) (value string, completed bool) {
	defer func() {
		if recover() != nil {
			value = ""
			completed = false
		}
	}()
	return getenv(key), true
}

func callAdminHash(hasher func(string) (string, error), password string) (hash string, completed bool) {
	defer func() {
		if recover() != nil {
			hash = ""
			completed = false
		}
	}()
	hash, err := hasher(password)
	return hash, err == nil
}

func callOpenAdminStore(ctx context.Context,
	opener func(context.Context, string, *slog.Logger, storage.PostgresDialConfig) (adminStore, error),
	databaseURL string, log *slog.Logger, dialConfig storage.PostgresDialConfig,
) (store adminStore, completed bool) {
	defer func() {
		if recover() != nil {
			store = nil
			completed = false
		}
	}()
	store, err := opener(ctx, databaseURL, log, dialConfig)
	return store, err == nil && store != nil
}

func callAdminUpsert(ctx context.Context, store adminStore, input storage.UpsertUserInput) (
	id string, completed bool,
) {
	defer func() {
		if recover() != nil {
			id = ""
			completed = false
		}
	}()
	if store == nil {
		return "", false
	}
	id, err := store.UpsertUser(ctx, input)
	return id, err == nil
}

func callAdminMFAReset(ctx context.Context, store adminStore, input storage.ResetUserMFAInput) (
	result storage.UserMFAResetResult, completed bool,
) {
	defer func() {
		if recover() != nil {
			result = storage.UserMFAResetResult{}
			completed = false
		}
	}()
	if store == nil {
		return storage.UserMFAResetResult{}, false
	}
	result, err := store.ResetUserMFA(ctx, input)
	return result, err == nil
}

func callAdminMFAKeyStatus(ctx context.Context, store adminStore) (
	result storage.MFAKeyRetirementStatus, completed bool,
) {
	defer func() {
		if recover() != nil {
			result = storage.MFAKeyRetirementStatus{}
			completed = false
		}
	}()
	if store == nil {
		return storage.MFAKeyRetirementStatus{}, false
	}
	result, err := store.GlobalMFAKeyRetirementStatus(ctx)
	return result, err == nil
}

func validAdminMFAKeyStatus(status storage.MFAKeyRetirementStatus) bool {
	return status.Phase >= storage.MFAKeyRetirementSingleKey &&
		status.Phase <= storage.MFAKeyRetirementActivePrevious &&
		status.PreviousTOTP >= 0 && status.PreviousTOTP <= storage.MaxLoginGeneration &&
		status.PreviousRecoverySets >= 0 && status.PreviousRecoverySets <= storage.MaxLoginGeneration &&
		(status.Phase == storage.MFAKeyRetirementActivePrevious ||
			(status.PreviousTOTP == 0 && status.PreviousRecoverySets == 0))
}

func callAdminRefreshKeyStatus(ctx context.Context, store adminStore) (
	result storage.RefreshKeyRetirementStatus, completed bool,
) {
	defer func() {
		if recover() != nil {
			result = storage.RefreshKeyRetirementStatus{}
			completed = false
		}
	}()
	if store == nil {
		return storage.RefreshKeyRetirementStatus{}, false
	}
	result, err := store.GlobalRefreshKeyRetirementStatus(ctx)
	return result, err == nil
}

func validAdminRefreshKeyStatus(status storage.RefreshKeyRetirementStatus) bool {
	return status.Phase >= storage.RefreshKeyRetirementSingleKey &&
		status.Phase <= storage.RefreshKeyRetirementActivePrevious &&
		status.PreviousLiveFamilies >= 0 && status.PreviousLiveFamilies <= storage.MaxLoginGeneration &&
		status.UnknownLiveFamilies >= 0 && status.UnknownLiveFamilies <= storage.MaxLoginGeneration &&
		(status.Phase == storage.RefreshKeyRetirementActivePrevious || status.PreviousLiveFamilies == 0)
}

func safeCloseAdminStore(store adminStore) {
	defer func() { _ = recover() }()
	if store != nil {
		store.Close()
	}
}

func safeAdminLog(log *slog.Logger, level slog.Level, message string, args ...any) {
	defer func() { _ = recover() }()
	if log != nil {
		log.Log(context.Background(), level, message, args...)
	}
}
