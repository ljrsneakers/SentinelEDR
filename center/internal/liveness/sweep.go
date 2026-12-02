// Package liveness 提供中心侧的"存活扫描"后台循环:周期性地把长期未上报心跳的
// agent(及其随之空置的服务器)置为 offline。它是心跳写入(ingest 侧点亮)的天然反面
// —— 心跳把活跃 agent 保持 online,本循环把长期沉默者熄灭,使面板的在线状态最终一致。
//
// 循环只依赖一个最窄的 Sweeper 契约(由 storage.*Postgres 实现),因此可用伪实现做
// 纯逻辑测试,无需数据库;真正的 SQL 语义(判活时间、幂等、事务)在 storage 层测试。
package liveness

import (
	"context"
	"log/slog"
	"time"

	"github.com/sentineledr/center/internal/storage"
)

// Sweeper 是循环运行所需的唯一写入依赖:执行一次离线扫描并返回改动行数。
// 刻意窄到单方法,便于用伪实现驱动循环行为测试(节拍、容错、优雅退出)。
type Sweeper interface {
	SweepOffline(ctx context.Context, staleAfter time.Duration) (storage.SweepResult, error)
}

// 默认节拍与阈值。默认心跳间隔为 30s(见 agent 配置),故阈值取 3 拍=90s:偶发丢包
// (1~2 拍)不误判,持续 3 拍沉默才熄灭。扫描间隔与心跳同频(30s),使死亡 agent 在
// 约 staleAfter+interval(≈90~120s)内显示离线,兼顾时效与库压力。
const (
	DefaultInterval   = 30 * time.Second
	DefaultStaleAfter = 90 * time.Second
)

// Loop 是离线扫描的后台循环。零依赖状态:构造后调用 Run 即在当前 goroutine 阻塞运行,
// 由传入的 ctx 控制生命周期(通常与进程 SIGINT/SIGTERM 绑定)。
type Loop struct {
	sweeper    Sweeper
	interval   time.Duration
	staleAfter time.Duration
	log        *slog.Logger
}

// NewLoop 构造循环。interval/staleAfter <= 0 时回落到默认值(容忍未配置或误配为 0),
// 使调用方可放心把"空 => 默认"的语义交给本构造函数;nil 日志回落到 slog.Default。
func NewLoop(sweeper Sweeper, interval, staleAfter time.Duration, log *slog.Logger) *Loop {
	if interval <= 0 {
		interval = DefaultInterval
	}
	if staleAfter <= 0 {
		staleAfter = DefaultStaleAfter
	}
	if log == nil {
		log = slog.Default()
	}
	return &Loop{sweeper: sweeper, interval: interval, staleAfter: staleAfter, log: log}
}

// Run 阻塞运行循环直至 ctx 取消:先立即扫一次(处理中心重启期间掉线的 agent),此后
// 每 interval 扫一次。单次扫描失败只记日志、绝不中断循环 —— 瞬时库抖动不应让整条存活
// 通道停摆;下一拍会自然重试。
func (l *Loop) Run(ctx context.Context) {
	l.log.Info("offline sweep loop starting",
		"interval", l.interval.String(), "stale_after", l.staleAfter.String())

	l.sweepOnce(ctx)

	t := time.NewTicker(l.interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			l.log.Info("offline sweep loop stopped")
			return
		case <-t.C:
			l.sweepOnce(ctx)
		}
	}
}

// sweepOnce 执行一次扫描并按结果分级记录。ctx 在扫描途中被取消属正常退出(进程收到
// 停止信号),不作为错误告警;仅在无改动时用 debug、有改动时用 info,避免空转刷屏。
func (l *Loop) sweepOnce(ctx context.Context) {
	res, failed := callSweepOffline(l.sweeper, ctx, l.staleAfter)
	if failed {
		if ctx.Err() != nil {
			return
		}
		l.log.Error("offline sweep failed")
		return
	}
	if res.AgentsMarked > 0 || res.ServersMarked > 0 {
		l.log.Info("offline sweep marked stale assets",
			"agents", res.AgentsMarked, "servers", res.ServersMarked)
		return
	}
	l.log.Debug("offline sweep: nothing stale")
}

// callSweepOffline 隔离后台维护 Store。panic/error/畸形负计数都只令本拍失败，
// 下一拍自然重试；原始失败值不进入日志，Store 缺陷也不能杀死 Worker 进程。
func callSweepOffline(sweeper Sweeper, ctx context.Context, staleAfter time.Duration) (res storage.SweepResult, failed bool) {
	defer func() {
		if recover() != nil {
			res = storage.SweepResult{}
			failed = true
		}
	}()
	res, err := sweeper.SweepOffline(ctx, staleAfter)
	if err != nil || res.AgentsMarked < 0 || res.ServersMarked < 0 {
		return storage.SweepResult{}, true
	}
	return res, false
}
