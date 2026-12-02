package report

// Generator 编排一次报告生成:窗口读 → Aggregate(纯) → Narrate(AI/回退) → Render(纯)
// → SaveReport → 回读。这是本包唯一的"有副作用"编排层;Aggregate/Render 保持纯、Narrate
// 对同一输入在无 AI 时确定,故 Generator 的行为完全由注入的 store/provider 决定,便于用
// 内存 fake store + nil provider 做端到端确定性测试。

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/sentineledr/center/internal/analysis/ai"
	"github.com/sentineledr/center/internal/storage"
)

// DefaultWindow 是未显式指定时间窗时的回溯跨度(生成即"最近 7 天")。
const DefaultWindow = 7 * 24 * time.Hour

// GenerateRequest 是一次报告生成请求。零值 Window => 最近 DefaultWindow;空 Kind/Lang/Format
// 由 Generator 归一。
type GenerateRequest struct {
	OrgID            string
	ActorUserID      string
	GenerationSource string
	RequestID        string // manual 必填；scheduled 必须为空
	ServerID         string // "" => 机构级
	Window           Window
	Format           Format
	Kind             string
	Lang             Lang
}

type preparedGenerateRequest struct {
	req         GenerateRequest
	kind        string
	lang        Lang
	format      Format
	fingerprint string
}

// Generator 持有存储读写与(可选)AI provider。provider 为 nil 时叙述走确定性回退。
type Generator struct {
	store            storage.ReportStore
	provider         ai.Provider
	providerResolver ai.ProviderResolver
	scanCap          int
	now              func() time.Time
	log              *slog.Logger
}

// WithProviderResolver 使报告按请求组织读取动态 AI 配置。解析失败只降级为确定性叙述，
// 不得让可选 AI 配置阻断报告事实的生成和落库。
func (g *Generator) WithProviderResolver(resolver ai.ProviderResolver) *Generator {
	g.providerResolver = resolver
	return g
}

// NewGenerator 装配。nil log 回落 slog.Default();扫描上限默认 storage.DefaultReportScan。
func NewGenerator(store storage.ReportStore, provider ai.Provider, log *slog.Logger) *Generator {
	if log == nil {
		log = slog.Default()
	}
	return &Generator{
		store:    store,
		provider: provider,
		scanCap:  storage.DefaultReportScan,
		now:      time.Now,
		log:      log,
	}
}

// WithScanCap 覆盖窗口读上限(经 storage.ClampReportScan 收束)。返回接收者以便链式配置。
func (g *Generator) WithScanCap(n int) *Generator {
	g.scanCap = storage.ClampReportScan(n)
	return g
}

// Generate 执行一次报告生成并落库,返回落库后的完整报告(含 id/created_at)。步骤:
//  1. 归一化 kind/lang/format,补齐时间窗([now-DefaultWindow, now));非法窗口 => 错误。
//  2. 按窗口上限批量读 findings/chains。
//  3. Aggregate 成确定性 ReportData;命中上限则标注 Truncated(不静默截断)。
//  4. Narrate 生成叙述(AI 或回退)。
//  5. Render 出正文并由 SaveReport 原子提交报告+审计，直接返回带 id/created_at 的完整报告。
func (g *Generator) Generate(ctx context.Context, req GenerateRequest) (storage.StoredReport, error) {
	prepared, err := prepareGenerateRequest(req)
	if err != nil {
		return storage.StoredReport{}, err
	}
	if req.GenerationSource == storage.ReportGenerationManual {
		if stored, found, resolveErr := g.resolvePreparedRequest(ctx, prepared); resolveErr != nil {
			return storage.StoredReport{}, resolveErr
		} else if found {
			g.log.Info("report generation request replayed", "id", stored.ID)
			return stored, nil
		}
	}

	kind := prepared.kind
	lang := prepared.lang
	format := prepared.format
	req = prepared.req
	now := g.now()

	w := req.Window
	if w.To.IsZero() {
		w.To = now
	}
	if w.From.IsZero() {
		w.From = w.To.Add(-DefaultWindow)
	}
	if !w.From.Before(w.To) {
		return storage.StoredReport{}, fmt.Errorf("report: invalid window: from %s not before to %s", w.From, w.To)
	}

	limit := storage.ClampReportScan(g.scanCap)
	wq := storage.ReportWindowQuery{
		OrgID:    req.OrgID,
		ServerID: req.ServerID,
		From:     w.From,
		To:       w.To,
		Limit:    limit,
	}

	findings, err := g.store.FindingsInWindow(ctx, wq)
	if err != nil {
		return storage.StoredReport{}, fmt.Errorf("report: read findings: %w", err)
	}
	// Store 是不可信扩展点：即使 PostgreSQL 实现已逐行限界，替代实现仍可能返回
	// 超量/畸形成功值。必须在读取 chains、Aggregate 分配与 AI/保存之前整批拒绝。
	if storage.ValidateReportFindingFacts(findings, limit) != nil {
		return storage.StoredReport{}, storage.ErrInvalidReportWindowFacts
	}
	chains, err := g.store.ChainsInWindow(ctx, wq)
	if err != nil {
		return storage.StoredReport{}, fmt.Errorf("report: read chains: %w", err)
	}
	if storage.ValidateReportChainFacts(chains, limit) != nil {
		return storage.StoredReport{}, storage.ErrInvalidReportWindowFacts
	}

	data := Aggregate(findings, chains, w, now)
	data.OrgID = req.OrgID
	data.ServerID = req.ServerID
	// 命中窗口上限 => 报告为部分数据,如实标注(与项目"绝不静默截断"原则一致)。
	data.Truncated = len(findings) >= limit || len(chains) >= limit
	if data.Truncated {
		g.log.Warn("report window hit scan cap; report is partial",
			"cap", limit, "findings", len(findings), "chains", len(chains),
			"from", w.From, "to", w.To)
	}

	provider := g.provider
	if g.providerResolver != nil {
		resolved, resolveErr := g.providerResolver.ProviderFor(ctx, req.OrgID)
		if resolveErr != nil {
			g.log.Warn("report ai settings unavailable; using deterministic narrative")
			provider = nil
		} else {
			provider = resolved
		}
	}
	narrative := Narrate(ctx, provider, data, lang)

	rep := Report{Kind: kind, Lang: lang, Data: data, Narrative: narrative}
	body, err := Render(rep, format)
	if err != nil {
		return storage.StoredReport{}, fmt.Errorf("report: render: %w", err)
	}

	stored, err := g.store.SaveReport(ctx, storage.ReportRow{
		OrgID:              req.OrgID,
		ActorUserID:        req.ActorUserID,
		GenerationSource:   req.GenerationSource,
		RequestID:          req.RequestID,
		RequestFingerprint: prepared.fingerprint,
		ServerID:           req.ServerID,
		Kind:               kind,
		Format:             string(format),
		PeriodFrom:         w.From,
		PeriodTo:           w.To,
		Content:            body,
	})
	if err != nil {
		return storage.StoredReport{}, fmt.Errorf("report: save: %w", err)
	}
	if storage.ValidateReportMeta(stored.ReportMeta) != nil {
		return storage.StoredReport{}, storage.ErrInvalidReportMetadata
	}
	if storage.ValidateReportContent(stored.Content) != nil {
		return storage.StoredReport{}, storage.ErrInvalidReportContent
	}
	g.log.Info("report generated",
		"id", stored.ID, "kind", kind, "format", format, "lang", lang,
		"server_id", req.ServerID, "findings", data.TotalFindings, "chains", data.TotalChains,
		"narrative_source", narrative.Source, "truncated", data.Truncated, "inserted", stored.Inserted)
	return stored, nil
}

// ResolveRequest 在速率/并发 admission 之前查找精确重放。scheduled 永远返回 found=false。
func (g *Generator) ResolveRequest(ctx context.Context, req GenerateRequest) (storage.StoredReport, bool, error) {
	prepared, err := prepareGenerateRequest(req)
	if err != nil {
		return storage.StoredReport{}, false, err
	}
	if req.GenerationSource != storage.ReportGenerationManual {
		return storage.StoredReport{}, false, nil
	}
	return g.resolvePreparedRequest(ctx, prepared)
}

func (g *Generator) resolvePreparedRequest(ctx context.Context, prepared preparedGenerateRequest) (storage.StoredReport, bool, error) {
	stored, err := g.store.GetReportByRequest(ctx, storage.ReportRequestLookup{
		OrgID: prepared.req.OrgID, ActorUserID: prepared.req.ActorUserID,
		RequestID: prepared.req.RequestID, Fingerprint: prepared.fingerprint,
	})
	if errors.Is(err, storage.ErrNotFound) {
		return storage.StoredReport{}, false, nil
	}
	if err != nil {
		return storage.StoredReport{}, false, err
	}
	if storage.ValidateReportMeta(stored.ReportMeta) != nil || storage.ValidateReportContent(stored.Content) != nil {
		return storage.StoredReport{}, false, storage.ErrInvalidReportMetadata
	}
	return stored, true, nil
}

func prepareGenerateRequest(req GenerateRequest) (preparedGenerateRequest, error) {
	kind := req.Kind
	if kind == "" {
		kind = KindSecuritySummary
	}
	if storage.ValidateReportKind(kind) != nil || storage.ValidateOptionalReportServerID(req.ServerID) != nil {
		return preparedGenerateRequest{}, storage.ErrInvalidReportMetadata
	}
	if (req.GenerationSource != storage.ReportGenerationManual &&
		req.GenerationSource != storage.ReportGenerationScheduled) ||
		(req.GenerationSource == storage.ReportGenerationManual && !storage.ValidLoginUUID(req.ActorUserID)) ||
		(req.GenerationSource == storage.ReportGenerationScheduled && req.ActorUserID != "") ||
		(req.GenerationSource == storage.ReportGenerationManual && storage.ValidateReportID(req.RequestID) != nil) ||
		(req.GenerationSource == storage.ReportGenerationScheduled && req.RequestID != "") ||
		(req.Window.From.IsZero() != req.Window.To.IsZero()) ||
		(!req.Window.From.IsZero() && !req.Window.From.Before(req.Window.To)) {
		return preparedGenerateRequest{}, storage.ErrInvalidReportMetadata
	}
	lang := NormalizeLang(req.Lang)
	format := NormalizeFormat(req.Format)
	fingerprint := ""
	if req.GenerationSource == storage.ReportGenerationManual {
		fingerprint = reportRequestFingerprint(req, kind, format, lang)
	}
	return preparedGenerateRequest{req: req, kind: kind, lang: lang, format: format, fingerprint: fingerprint}, nil
}

func reportRequestFingerprint(req GenerateRequest, kind string, format Format, lang Lang) string {
	h := sha256.New()
	write := func(value string) {
		var size [4]byte
		binary.BigEndian.PutUint32(size[:], uint32(len(value)))
		_, _ = h.Write(size[:])
		_, _ = h.Write([]byte(value))
	}
	write("sentineledr-report-request-v1")
	write(req.OrgID)
	write(req.ActorUserID)
	write(req.GenerationSource)
	write(req.ServerID)
	write(kind)
	write(string(format))
	write(string(lang))
	if req.Window.From.IsZero() {
		write("default-window")
	} else {
		write("explicit-window")
		write(req.Window.From.UTC().Format(time.RFC3339Nano))
		write(req.Window.To.UTC().Format(time.RFC3339Nano))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// List 对 Store 成功值执行第二层元数据验证，避免未来替换实现绕过 PostgreSQL 边界。
func (g *Generator) List(ctx context.Context, q storage.ReportListQuery) ([]storage.ReportMeta, error) {
	if storage.ValidateOptionalReportServerID(q.ServerID) != nil ||
		(q.Kind != "" && storage.ValidateReportKind(q.Kind) != nil) ||
		storage.ValidateReportListPagination(q) != nil {
		return nil, storage.ErrInvalidReportMetadata
	}
	items, err := g.store.ListReports(ctx, q)
	if err != nil {
		return nil, err
	}
	if storage.ValidateReportMetaList(items, q.Limit) != nil {
		return nil, storage.ErrInvalidReportMetadata
	}
	return items, nil
}

// Get 同样复核完整成功值，API 仍会在不可信 service 边界再验一次。
func (g *Generator) Get(ctx context.Context, orgID, id string) (storage.StoredReport, error) {
	stored, err := g.store.GetReport(ctx, orgID, id)
	if err != nil {
		return storage.StoredReport{}, err
	}
	if storage.ValidateReportMeta(stored.ReportMeta) != nil {
		return storage.StoredReport{}, storage.ErrInvalidReportMetadata
	}
	if storage.ValidateReportContent(stored.Content) != nil {
		return storage.StoredReport{}, storage.ErrInvalidReportContent
	}
	return stored, nil
}
