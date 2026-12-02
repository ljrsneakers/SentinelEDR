// Package migrate 实现 SentinelEDR center 的自研正向(forward-only)数据库迁移器。
//
// 为什么自研而不引入 golang-migrate:
//   - 只依赖标准库 + 项目已有的 pgx/v5,零新增依赖,便于安全审计,也方便被 api /
//     worker 等命令直接嵌入调用(无需外挂 CLI 与 SQL 目录)。
//   - 迁移文件经 //go:embed 编入二进制,部署镜像里无需附带 sql/ 目录,消除"代码与
//     迁移文件版本漂移"的一类事故。
//
// 关键设计取舍(为什么这样做,而不仅是做了什么):
//   - 正向迁移: 目录下只放 NNNN_描述.up.sql,不提供 down。生产环境的"回滚"一律通过
//     再写一条正向迁移来修正,杜绝线上误跑 down 脚本导致的不可逆数据丢失。
//   - 并发安全: Run 从池中取出**单一专用连接**并在其上持有 PostgreSQL 会话级
//     advisory lock,使多个 center 实例同时启动时迁移严格串行——只有一个真正执行,
//     其余以 pg_try_advisory_lock 有界轮询；30 秒内拿到锁后发现已无 pending 便空转
//     返回，超时则交给部署编排重试。advisory lock 的加锁与解锁必须落在同一连接/会话
//     上,这正是不能直接在连接池上 Exec(每次可能换连接)的根本原因。任何锁操作完成
//     不明都会销毁该会话，绝不把可能仍持锁的连接放回池中。
//   - 每条迁移独立事务: 逐个迁移各自 Begin/Commit,某条失败只回滚当前迁移并保留此前
//     已提交的进度,便于定位问题并在修复后续跑。(注意: 若某迁移需要 CREATE INDEX
//     CONCURRENTLY 等不能在事务块内执行的语句,应单独成条并改造执行方式;当前所有
//     迁移均为可事务化的 DDL。)
//   - baseline(0001): 等价于 deploy/postgres/schema.sql 的初始快照,因此可仅凭迁移
//     从零建库。自此之后,internal/migrate/sql/ 下的迁移文件即为数据库 schema 的
//     权威来源;deploy/postgres/schema.sql 仅作为整库参考快照,不再单独演进。
package migrate

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"regexp"
	"sort"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// migrationsFS 嵌入 sql/ 子目录下的全部迁移。embed 只能引用包目录及其子目录,无法
// 引用父目录,因此迁移文件必须放在本包的 sql/ 下,而非共享的 deploy/ 目录。
//
//go:embed sql/*.sql
var migrationsFS embed.FS

const (
	// advisoryLockKey 是 pg_advisory_lock 使用的固定 64 位键,用于在多个 center 实例
	// 同时启动时串行化迁移。取一个不易与其它子系统 advisory lock 撞车的"魔数",可读
	// 记为 SEED-ED12(SentinelEDR 的迁移锁)。任何希望与迁移过程互斥的进程都必须使用
	// 同一个 key。
	advisoryLockKey    int64 = 0x5EED_ED12
	advisoryLockWait         = 30 * time.Second
	advisoryLockRetry        = 100 * time.Millisecond
	advisoryUnlockWait       = 5 * time.Second

	// versionTableDDL 幂等地创建版本记录表。IF NOT EXISTS 让每次启动都能安全执行;
	// 该表是迁移器自身的元数据(先于任何编号迁移存在),因此不进入编号迁移序列。
	versionTableDDL = `CREATE TABLE IF NOT EXISTS schema_migrations (
	version    BIGINT PRIMARY KEY,
	name       TEXT NOT NULL,
	applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
)`
)

// migration 表示一条已解析的迁移: 版本号、可读名称与完整 SQL 文本。单独抽出结构体,
// 是为了让"解析 / 排序 / 差集计算"成为不依赖文件系统与数据库的纯逻辑,从而可被表驱动
// 单测完整覆盖。
type migration struct {
	Version uint64
	Name    string
	SQL     string
}

// migrationNamePattern 约束迁移文件命名: 至少 4 位零填充版本号 + 下划线 + 描述
// (字母 / 数字 / 下划线)+ ".up.sql"。只接受 .up 文件,防止误把 down 脚本编入二进制。
var migrationNamePattern = regexp.MustCompile(`^(\d{4,})_([A-Za-z0-9_]+)\.up\.sql$`)

// parseMigration 从文件名解析出版本号与名称,并把内容原样作为 SQL 载荷。拆成纯函数是
// 为了让命名规范校验能脱离文件系统直接单测。非法命名(无版本前缀、版本非数字、缺少
// .up.sql 后缀、版本为 0 等)返回带原名的错误,便于运维定位。
func parseMigration(name string, content []byte) (migration, error) {
	m := migrationNamePattern.FindStringSubmatch(name)
	if m == nil {
		return migration{}, fmt.Errorf("migrate: 非法迁移文件名 %q(应为 NNNN_描述.up.sql)", name)
	}
	// 正则已保证 m[1] 是数字串;ParseUint 仍可能因位数过多而溢出 uint64,故保留校验。
	v, err := strconv.ParseUint(m[1], 10, 64)
	if err != nil {
		return migration{}, fmt.Errorf("migrate: 版本号 %q 解析失败: %w", m[1], err)
	}
	// 版本号从 0001 起,0 作为"未应用/无效"的哨兵值,不允许出现在文件名中。
	if v == 0 {
		return migration{}, fmt.Errorf("migrate: 版本号必须从 0001 起,得到 %q", m[1])
	}
	return migration{Version: v, Name: m[2], SQL: string(content)}, nil
}

// loadMigrations 从 fsys 读取全部 *.sql 迁移,按版本号升序返回,并校验版本序列的完整
// 性: 必须从 1 开始、连续、无重复。任何缺口或重复都会返回错误——我们宁可拒绝启动,也
// 不愿在一个"有洞"的迁移集上对数据库当前状态做出错误假设。参数是 fs.FS 而非具体的
// embed.FS,以便单测用 fstest.MapFS 注入各种边界场景。
func loadMigrations(fsys fs.FS) ([]migration, error) {
	names, err := fs.Glob(fsys, "*.sql")
	if err != nil {
		return nil, fmt.Errorf("migrate: 枚举迁移文件: %w", err)
	}
	if len(names) == 0 {
		return nil, errors.New("migrate: 未找到任何迁移文件")
	}

	migs := make([]migration, 0, len(names))
	for _, name := range names {
		content, err := fs.ReadFile(fsys, name)
		if err != nil {
			return nil, fmt.Errorf("migrate: 读取 %s: %w", name, err)
		}
		mg, err := parseMigration(name, content)
		if err != nil {
			return nil, err
		}
		migs = append(migs, mg)
	}
	sort.Slice(migs, func(i, j int) bool { return migs[i].Version < migs[j].Version })

	// 排序后逐位比对期望版本号(1,2,3,...): 相等即连续;否则要么是与前一条重复,要么
	// 是出现缺口 / 未从 1 起,分别给出可读的错误。
	for i, mg := range migs {
		want := uint64(i + 1)
		if mg.Version == want {
			continue
		}
		if i > 0 && mg.Version == migs[i-1].Version {
			return nil, fmt.Errorf("migrate: 版本号重复: %04d 出现多次", mg.Version)
		}
		return nil, fmt.Errorf("migrate: 版本号不连续: 期望 %04d,得到 %04d(%s)", want, mg.Version, mg.Name)
	}
	return migs, nil
}

// pending 计算尚未应用的迁移,保持传入切片的(升序)顺序。applied 是 schema_migrations
// 中已记录的版本集合。纯集合差集,与数据库无关,便于单测。调用方需保证 all 已按版本
// 升序(loadMigrations 的返回即满足)。
func pending(applied map[uint64]bool, all []migration) []migration {
	out := make([]migration, 0, len(all))
	for _, m := range all {
		if !applied[m.Version] {
			out = append(out, m)
		}
	}
	return out
}

// Run 将所有尚未应用的迁移按版本升序应用到 pool 指向的数据库,返回本次实际应用的迁移
// 数量。
//
// 并发安全: 从池中取出**单一专用连接**并在其上持有会话级 advisory lock,保证同一时刻
// 只有一个进程执行迁移;其余进程在有界轮询后拿到锁、发现已无 pending 而返回 0，
// 或在 30 秒后固定失败并交由编排重试。advisory lock 的加锁与解锁必须发生在同一连接
// 上,这是不用池级 Exec 的原因。
//
// 每条 pending 迁移在各自独立事务中执行: 先跑该迁移的整段 SQL,再写入 schema_migrations
// 行,一起提交;任一步失败则回滚该条并返回带版本号的错误,此前已提交的迁移保持不变。
//
// nil logger 回退到 slog.Default()。
func Run(ctx context.Context, pool *pgxpool.Pool, log *slog.Logger) (applied int, err error) {
	if log == nil {
		log = slog.Default()
	}

	// 先加载并校验嵌入的迁移集合(命名 / 连续性)。若集合本身有问题,则根本不触碰数据库。
	sub, err := fs.Sub(migrationsFS, "sql")
	if err != nil {
		return 0, fmt.Errorf("migrate: 定位嵌入 sql 目录: %w", err)
	}
	all, err := loadMigrations(sub)
	if err != nil {
		return 0, err
	}

	// 取单一专用连接: advisory lock 是会话级的,必须在加锁的同一连接上解锁。
	conn, err := pool.Acquire(ctx)
	if err != nil {
		return 0, fmt.Errorf("migrate: 获取连接: %w", err)
	}
	destroyConn := false
	locked := false
	// 锁查询返回 error/panic 时无法证明服务端没有恰好完成操作；这种连接必须关闭会话，
	// 由 PostgreSQL 释放所有 session lock，而不能 Release 回池。
	defer func() {
		if locked {
			unlockCtx, cancel := context.WithTimeout(context.Background(), advisoryUnlockWait)
			unlocked, completed := callMigrationLockQuery(
				unlockCtx, conn, "SELECT pg_advisory_unlock($1)", advisoryLockKey,
			)
			cancel()
			if !completed || !unlocked {
				destroyConn = true
				log.Warn("advisory unlock failed")
			}
		}
		if destroyConn {
			discardMigrationConnection(conn)
			return
		}
		conn.Release()
	}()

	// pg_try_advisory_lock 的 false 是确定未获锁；阻塞式 pg_advisory_lock 配合
	// lock_timeout 则有“已报超时但 session lock 恰好获授”的完成不明竞态。
	lockCtx, cancelLock := context.WithTimeout(ctx, advisoryLockWait)
	destroy, lockErr := waitForMigrationLock(lockCtx, advisoryLockRetry, func(attemptCtx context.Context) (bool, bool) {
		return callMigrationLockQuery(
			attemptCtx, conn, "SELECT pg_try_advisory_lock($1)", advisoryLockKey,
		)
	})
	cancelLock()
	if lockErr != nil {
		destroyConn = destroy
		return 0, lockErr
	}
	locked = true

	// 确保版本表存在(它本身不是编号迁移,而是迁移器元数据)。
	if _, err := conn.Exec(ctx, versionTableDDL); err != nil {
		return 0, fmt.Errorf("migrate: 创建 schema_migrations: %w", err)
	}

	appliedSet, err := loadApplied(ctx, conn)
	if err != nil {
		return 0, err
	}

	todo := pending(appliedSet, all)
	if len(todo) == 0 {
		log.Info("no pending migrations", "applied_total", len(appliedSet))
		return 0, nil
	}

	for _, m := range todo {
		if err := applyOne(ctx, conn, m); err != nil {
			// 返回已成功应用的数量,便于调用方知道进度停在哪里。
			return applied, err
		}
		log.Info("migration applied", "version", m.Version, "name", m.Name)
		applied++
	}
	log.Info("migrations complete", "applied", applied, "total", len(all))
	return applied, nil
}

var errMigrationLockUnavailable = errors.New("migrate: advisory lock unavailable")

// waitForMigrationLock 仅在一次 try 明确返回 false 后等待下一拍。attempt 的 error 或
// panic 统一表现为 completed=false，此时服务端是否已获 session lock 不可证明，调用方
// 必须销毁连接。若 context 在两拍之间结束，最后一次 false 已证明未持锁，可安全归还。
func waitForMigrationLock(ctx context.Context, retry time.Duration,
	attempt func(context.Context) (locked bool, completed bool),
) (destroyConnection bool, err error) {
	if ctx == nil || retry <= 0 || attempt == nil {
		return false, errMigrationLockUnavailable
	}
	for {
		locked, completed := callMigrationLockAttempt(ctx, attempt)
		if !completed {
			return true, errMigrationLockUnavailable
		}
		if locked {
			return false, nil
		}
		timer := time.NewTimer(retry)
		select {
		case <-ctx.Done():
			if !timer.Stop() {
				<-timer.C
			}
			return false, errMigrationLockUnavailable
		case <-timer.C:
		}
	}
}

func callMigrationLockAttempt(ctx context.Context,
	attempt func(context.Context) (bool, bool),
) (locked bool, completed bool) {
	defer func() {
		if recover() != nil {
			locked = false
			completed = false
		}
	}()
	return attempt(ctx)
}

func callMigrationLockQuery(ctx context.Context, conn *pgxpool.Conn, sql string,
	key int64,
) (locked bool, completed bool) {
	defer func() {
		if recover() != nil {
			locked = false
			completed = false
		}
	}()
	if ctx == nil || conn == nil {
		return false, false
	}
	if err := conn.QueryRow(ctx, sql, key).Scan(&locked); err != nil {
		return false, false
	}
	return locked, true
}

// pgxpool.Conn.Hijack 把底层会话移出池；pgx.Close 即使 cleanup context 超时也保证
// 调用 net.Conn.Close，因此 PostgreSQL 最终会释放该会话持有的 advisory lock。
func discardMigrationConnection(conn *pgxpool.Conn) {
	defer func() { _ = recover() }()
	if conn == nil {
		return
	}
	raw := conn.Hijack()
	closeCtx, cancel := context.WithTimeout(context.Background(), advisoryUnlockWait)
	defer cancel()
	_ = raw.Close(closeCtx)
}

// loadApplied 返回 schema_migrations 中已记录的版本集合。用 map 便于 pending 做 O(1)
// 差集判断。列存的是 BIGINT,读回后转为 uint64 与内存中的版本号对齐。
func loadApplied(ctx context.Context, conn *pgxpool.Conn) (map[uint64]bool, error) {
	rows, err := conn.Query(ctx, "SELECT version FROM schema_migrations")
	if err != nil {
		return nil, fmt.Errorf("migrate: 查询已应用版本: %w", err)
	}
	defer rows.Close()

	applied := make(map[uint64]bool)
	for rows.Next() {
		var v int64
		if err := rows.Scan(&v); err != nil {
			return nil, fmt.Errorf("migrate: 扫描已应用版本: %w", err)
		}
		applied[uint64(v)] = true
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("migrate: 遍历已应用版本: %w", err)
	}
	return applied, nil
}

// applyOne 在独立事务中应用一条迁移: 执行整段 SQL 后写入版本记录行,一并提交;失败则
// 回滚并返回带版本号的错误。使用 conn.Begin 而非 pool.Begin,保证事务与 advisory lock
// 处于同一连接 / 会话上。
func applyOne(ctx context.Context, conn *pgxpool.Conn, m migration) error {
	tx, err := conn.Begin(ctx)
	if err != nil {
		return fmt.Errorf("migrate: apply %04d_%s: begin: %w", m.Version, m.Name, err)
	}
	// 提交成功后 Rollback 为 no-op;错误路径(含 panic 前的提前 return)由它兜底回滚。
	defer func() { _ = tx.Rollback(ctx) }()

	if _, err := tx.Exec(ctx, m.SQL); err != nil {
		return fmt.Errorf("migrate: apply %04d_%s: %w", m.Version, m.Name, err)
	}
	if _, err := tx.Exec(ctx,
		"INSERT INTO schema_migrations (version, name) VALUES ($1, $2)",
		int64(m.Version), m.Name,
	); err != nil {
		return fmt.Errorf("migrate: apply %04d_%s: 记录版本: %w", m.Version, m.Name, err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("migrate: apply %04d_%s: commit: %w", m.Version, m.Name, err)
	}
	return nil
}
