// Package reputation 提供中心侧的"信誉过期清扫"后台循环:周期性地物理删除 threat_intel
// 表中已过期(expires_at <= now())的信誉行。它是读取侧惰性过滤(WHERE expires_at > now())
// 的天然补充 —— 读取只是隐藏过期行,本循环真正把它们从表中删除,防止过期数据无限堆积、
// 撑大信誉表。结构上与 liveness.Loop 一一对应(离线扫描熄灭沉默 agent,信誉清扫回收过期
// 信誉),二者都是"周期维护"这一类后台循环的实例。
//
// 循环只依赖一个最窄的 storage.ReputationSweeper 契约(由 storage.*Postgres 实现),因此
// 可用伪实现做纯逻辑测试,无需数据库;真正的 DELETE 语义(过期判定、幂等)在 storage 层
// 测试。
package reputation

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/sentineledr/center/internal/storage"
)

// DefaultInterval 是默认清扫节拍。信誉行的过期粒度通常以小时/天计,无需高频清扫;5 分钟
// 一次足以及时回收过期行,又不给库带来无谓压力。
const DefaultInterval = 5 * time.Minute

// Loop 是信誉过期清扫的后台循环。零依赖状态:构造后调用 Run 即在当前 goroutine 阻塞运行,
// 由传入的 ctx 控制生命周期(通常与进程 SIGINT/SIGTERM 绑定)。
type Loop struct {
	store    storage.ReputationSweeper
	interval time.Duration
	log      *slog.Logger
}

// New 构造循环。interval <= 0 时回落到默认值(容忍未配置或误配为 0),使调用方可放心把
// "空 => 默认"的语义交给本构造函数;nil 日志回落到 slog.Default。store 允许为 nil(如未
// 配置 DATABASE_URL 的降级路径):此时每次清扫为无操作,循环仍尊重 ctx 生命周期,便于
// 装配层无条件启动而无需在外部做存在性判断。
func New(store storage.ReputationSweeper, interval time.Duration, log *slog.Logger) *Loop {
	if interval <= 0 {
		interval = DefaultInterval
	}
	if log == nil {
		log = slog.Default()
	}
	return &Loop{store: store, interval: interval, log: log}
}

// Run 阻塞运行循环直至 ctx 取消:先立即扫一次(回收中心重启期间累积的过期行),此后每
// interval 扫一次。单次清扫失败只记日志、绝不中断循环 —— 瞬时库抖动不应让清扫通道停摆;
// 下一拍会自然重试。
func (l *Loop) Run(ctx context.Context) {
	l.log.Info("reputation sweep loop starting", "interval", l.interval.String())

	l.sweepOnce(ctx)

	t := time.NewTicker(l.interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			l.log.Info("reputation sweep loop stopped")
			return
		case <-t.C:
			l.sweepOnce(ctx)
		}
	}
}

// sweepOnce 执行一次清扫并按结果分级记录。store 为 nil 时直接跳过(无 DB 装配的降级路径,
// 循环空转但不 panic)。ctx 在清扫途中被取消属正常退出(进程收到停止信号),不作为错误
// 告警;仅在确有删除时用 info、无删除时用 debug,避免空转刷屏。
func (l *Loop) sweepOnce(ctx context.Context) {
	if l.store == nil {
		return
	}
	n, failed := callSweepExpiredReputation(l.store, ctx)
	if failed {
		if ctx.Err() != nil {
			return
		}
		l.log.Error("reputation sweep failed")
		return
	}
	if n > 0 {
		l.log.Info(fmt.Sprintf("reputation sweep: deleted %d expired reputation rows", n))
		return
	}
	l.log.Debug("reputation sweep: nothing expired")
}

// callSweepExpiredReputation 隔离后台维护 Store。panic/error/负计数均只令本拍失败，
// 下一拍重试；不记录底层失败值，也不允许维护 goroutine 杀死 Worker。
func callSweepExpiredReputation(store storage.ReputationSweeper, ctx context.Context) (deleted int64, failed bool) {
	defer func() {
		if recover() != nil {
			deleted = 0
			failed = true
		}
	}()
	deleted, err := store.SweepExpiredReputation(ctx)
	if err != nil || deleted < 0 {
		return 0, true
	}
	return deleted, false
}
