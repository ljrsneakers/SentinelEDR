package storage

// reports_postgres.go 的单元测试。复用 postgres_test.go 里的 newMock(同包),用 pgxmock
// 断言 SQL 形状、参数映射与行扫描,无需真实数据库。约定同 chain_postgres_test.go:可空
// *time.Time 列在 AddRow 里传指针(NULL 传 nil);JSONB 列传 []byte;窗口时间参数直接透传,
// 用 pgxmock.AnyArg() 匹配以规避时区/单调钟等值比较的脆弱性,只在需要断言"零时间 => NULL"
// 映射时才精确匹配 nil。

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/pashagolub/pgxmock/v4"
)

// findingWindowCols 是报告专用最小 finding fact 投影；不得恢复 description、AI summary
// 或整个 entities JSONB。
var findingWindowCols = []string{
	"id", "server_id", "type", "title", "severity", "source_ip", "created_at", "fields_ok",
}

var chainFactCols = []string{
	"id", "src_ip", "title", "stage", "total_score", "severity", "event_count", "last_at", "activity_at", "fields_ok",
}

// reportMetaCols 是 ListReports 投影的列名(不含正文)。
var reportMetaCols = []string{
	"id", "server_id", "kind", "format",
	"period_from", "period_to", "created_at", "metadata_ok",
}

// storedReportCols 是 GetReport 投影的列名(含正文 content)。
var storedReportCols = []string{
	"id", "server_id", "kind", "format",
	"period_from", "period_to", "created_at", "content", "metadata_ok", "content_ok",
}

const (
	testReportID1         = "11111111-1111-1111-1111-111111111111"
	testReportID2         = "22222222-2222-2222-2222-222222222222"
	testServerID          = "33333333-3333-3333-3333-333333333333"
	testReportOrgID       = "44444444-4444-4444-8444-444444444444"
	testReportActorID     = "55555555-5555-4555-8555-555555555555"
	testReportRequestID   = "66666666-6666-4666-8666-666666666666"
	testReportFingerprint = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
)

func TestFindingsInWindowNoServer(t *testing.T) {
	mock, pg := newMock(t)

	from := time.Date(2026, 8, 1, 0, 0, 0, 0, time.UTC)
	to := time.Date(2026, 8, 6, 0, 0, 0, 0, time.UTC)
	created := time.Date(2026, 8, 5, 10, 0, 0, 0, time.UTC)

	// 无 server 过滤:$4/$5 固定为 title/IP 字节预算，LIMIT $6。
	pattern := `FROM findings WHERE org_id=\$1 AND created_at >= \$2 AND created_at < \$3` +
		`.*ORDER BY created_at DESC, id DESC LIMIT \$6`

	mock.ExpectQuery(pattern).
		WithArgs("org-1", pgxmock.AnyArg(), pgxmock.AnyArg(),
			MaxReportFactTitleBytes, MaxReportFactIPBytes, 100).
		WillReturnRows(pgxmock.NewRows(findingWindowCols).
			AddRow("f2", "srv-1", "process", "T1", "high", "45.9.148.99", created, true).
			AddRow("f1", "srv-2", "network", "T2", "critical", "", created, true))

	got, err := pg.FindingsInWindow(context.Background(), ReportWindowQuery{
		OrgID: "org-1",
		From:  from,
		To:    to,
		Limit: 100,
	})
	if err != nil {
		t.Fatalf("FindingsInWindow: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d findings, want 2", len(got))
	}
	if got[0].ServerID != "srv-1" || got[0].Severity != "high" || got[0].Title != "T1" {
		t.Fatalf("findings[0] = %+v", got[0])
	}
	if got[0].SourceIP != "45.9.148.99" || got[1].SourceIP != "" {
		t.Fatalf("source IP projection = %q/%q", got[0].SourceIP, got[1].SourceIP)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestFindingsInWindowWithServer(t *testing.T) {
	mock, pg := newMock(t)

	from := time.Date(2026, 8, 1, 0, 0, 0, 0, time.UTC)
	to := time.Date(2026, 8, 6, 0, 0, 0, 0, time.UTC)
	created := time.Date(2026, 8, 5, 10, 0, 0, 0, time.UTC)

	// 有 server 过滤:server_id 收窄到 $6,LIMIT 顺延到 $7。
	pattern := `FROM findings WHERE org_id=\$1 AND created_at >= \$2 AND created_at < \$3 ` +
		`AND server_id=\$6.*ORDER BY created_at DESC, id DESC LIMIT \$7`

	mock.ExpectQuery(pattern).
		WithArgs("org-1", pgxmock.AnyArg(), pgxmock.AnyArg(),
			MaxReportFactTitleBytes, MaxReportFactIPBytes, "srv-1", DefaultReportScan).
		WillReturnRows(pgxmock.NewRows(findingWindowCols).
			AddRow("f1", "srv-1", "process", "T1", "high", "", created, true))

	got, err := pg.FindingsInWindow(context.Background(), ReportWindowQuery{
		OrgID:    "org-1",
		ServerID: "srv-1",
		From:     from,
		To:       to,
		// Limit 省略 => 0 => 默认扫描上限。
	})
	if err != nil {
		t.Fatalf("FindingsInWindow: %v", err)
	}
	if len(got) != 1 || got[0].ServerID != "srv-1" {
		t.Fatalf("got = %+v, want single srv-1 finding", got)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

// TestFindingsInWindowNormalizesNonIPSourceIP 钉死:entities 里 remote_addr="-" /
// 主机名这类合法但非规范 IP 的短值(长度在预算内、fields_ok=true),不得再让整批窗口读
// 失败——它们只是"来源未知",应被归一为空 SourceIP 并照常返回 finding。历史实现里
// reportFindingFactCost 的 validReportFactIP 会判废 → 整批 ErrInvalidReportWindowFacts →
// 报告永久 500。超预算的值仍由 fields_ok=false 走既有尺寸红线,另有 TestFindingsInWindow* 覆盖。
func TestFindingsInWindowNormalizesNonIPSourceIP(t *testing.T) {
	mock, pg := newMock(t)

	from := time.Date(2026, 8, 1, 0, 0, 0, 0, time.UTC)
	to := time.Date(2026, 8, 6, 0, 0, 0, 0, time.UTC)
	created := time.Date(2026, 8, 5, 10, 0, 0, 0, time.UTC)

	pattern := `FROM findings WHERE org_id=\$1 AND created_at >= \$2 AND created_at < \$3` +
		`.*ORDER BY created_at DESC, id DESC LIMIT \$6`

	// source_ip 列直接回投影后的原始实体值:"-"(nginx 缺地址)与 "localhost"(主机名)都
	// 长度在预算内,故 fields_ok=true。历史实现会在 reportFindingFactCost 处判废整批。
	mock.ExpectQuery(pattern).
		WithArgs("org-1", pgxmock.AnyArg(), pgxmock.AnyArg(),
			MaxReportFactTitleBytes, MaxReportFactIPBytes, 100).
		WillReturnRows(pgxmock.NewRows(findingWindowCols).
			AddRow("f2", "srv-1", "process", "T1", "high", "-", created, true).
			AddRow("f1", "srv-2", "network", "T2", "critical", "localhost", created, true))

	got, err := pg.FindingsInWindow(context.Background(), ReportWindowQuery{
		OrgID: "org-1",
		From:  from,
		To:    to,
		Limit: 100,
	})
	if err != nil {
		t.Fatalf("FindingsInWindow: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d findings, want 2 (non-IP source must not drop the batch)", len(got))
	}
	// 两条非 IP 来源都被归一为空,finding 本身保留并可计入报告其余聚合。
	if got[0].SourceIP != "" || got[1].SourceIP != "" {
		t.Fatalf("non-IP source IP not normalized: %q/%q", got[0].SourceIP, got[1].SourceIP)
	}
	if got[0].ServerID != "srv-1" || got[0].Severity != "high" ||
		got[1].ServerID != "srv-2" || got[1].Severity != "critical" {
		t.Fatalf("findings mangled by normalization: %+v", got)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestChainsInWindow(t *testing.T) {
	mock, pg := newMock(t)

	from := time.Date(2026, 8, 1, 0, 0, 0, 0, time.UTC)
	to := time.Date(2026, 8, 6, 0, 0, 0, 0, time.UTC)
	last := time.Date(2026, 8, 5, 12, 0, 0, 0, time.UTC)
	created := last.Add(-time.Hour)

	// 落窗口用 COALESCE(last_at, created_at)；$4/$5 是 title/stage 预算，server=$6、limit=$7。
	pattern := `FROM attack_chains c WHERE c.org_id=\$1 ` +
		`AND COALESCE\(c.last_at, c.created_at\) >= \$2 AND COALESCE\(c.last_at, c.created_at\) < \$3 ` +
		`AND c.server_id=\$6.*ORDER BY COALESCE\(c.last_at, c.created_at\) DESC, c.id DESC LIMIT \$7`

	mock.ExpectQuery(pattern).
		WithArgs("org-1", pgxmock.AnyArg(), pgxmock.AnyArg(),
			MaxReportFactTitleBytes, MaxReportFactStageBytes, "srv-1", 50).
		WillReturnRows(pgxmock.NewRows(chainFactCols).
			AddRow("c1", "1.2.3.4", "Chain one", "execution", 90, "high", 4, &last, last, true).
			AddRow("c2", "", "", "", 10, "low", 0, nil, created, true))

	got, err := pg.ChainsInWindow(context.Background(), ReportWindowQuery{
		OrgID:    "org-1",
		ServerID: "srv-1",
		From:     from,
		To:       to,
		Limit:    50,
	})
	if err != nil {
		t.Fatalf("ChainsInWindow: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d chains, want 2", len(got))
	}
	if got[0].ID != "c1" || got[0].SrcIP != "1.2.3.4" || got[0].EventCount != 4 {
		t.Fatalf("chains[0] = %+v", got[0])
	}
	if got[0].LastAt == nil || !got[0].LastAt.Equal(last) {
		t.Fatalf("chains[0].LastAt = %v, want %v", got[0].LastAt, last)
	}
	// NULL last_at 保持 nil。
	if got[1].LastAt != nil {
		t.Fatalf("chains[1].LastAt = %v, want nil", got[1].LastAt)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestReportWindowProjectionRejectsInvalidRowsWithoutPartialSuccess(t *testing.T) {
	t.Run("finding", func(t *testing.T) {
		mock, pg := newMock(t)
		created := time.Date(2026, 8, 5, 10, 0, 0, 0, time.UTC)
		mock.ExpectQuery(`FROM findings WHERE org_id=\$1.*LIMIT \$6`).
			WithArgs("org-1", pgxmock.AnyArg(), pgxmock.AnyArg(),
				MaxReportFactTitleBytes, MaxReportFactIPBytes, 2).
			WillReturnRows(pgxmock.NewRows(findingWindowCols).
				AddRow("f2", "srv-1", "fim", "ok", "high", "45.9.148.99", created, true).
				// SQL CASE must return an empty constant when fields_ok is false.
				AddRow("f1", "srv-1", "fim", "", "high", "", created, false))

		got, err := pg.FindingsInWindow(context.Background(), ReportWindowQuery{
			OrgID: "org-1", From: created.Add(-time.Hour), To: created.Add(time.Hour), Limit: 2,
		})
		if !errors.Is(err, ErrInvalidReportWindowFacts) || got != nil {
			t.Fatalf("got=%v err=%v, want nil fixed failure", got, err)
		}
	})

	t.Run("chain", func(t *testing.T) {
		mock, pg := newMock(t)
		at := time.Date(2026, 8, 5, 10, 0, 0, 0, time.UTC)
		mock.ExpectQuery(`FROM attack_chains c WHERE c.org_id=\$1.*LIMIT \$6`).
			WithArgs("org-1", pgxmock.AnyArg(), pgxmock.AnyArg(),
				MaxReportFactTitleBytes, MaxReportFactStageBytes, 2).
			WillReturnRows(pgxmock.NewRows(chainFactCols).
				AddRow("c2", "45.9.148.99", "ok", "execution", 10, "high", 1, &at, at, true).
				AddRow("c1", "", "", "", 10, "high", 1, &at, at, false))

		got, err := pg.ChainsInWindow(context.Background(), ReportWindowQuery{
			OrgID: "org-1", From: at.Add(-time.Hour), To: at.Add(time.Hour), Limit: 2,
		})
		if !errors.Is(err, ErrInvalidReportWindowFacts) || got != nil {
			t.Fatalf("got=%v err=%v, want nil fixed failure", got, err)
		}
	})
}

func TestSaveReportWithServer(t *testing.T) {
	mock, pg := newMock(t)

	from := time.Date(2026, 8, 1, 0, 0, 0, 0, time.UTC)
	to := time.Date(2026, 8, 6, 0, 0, 0, 0, time.UTC)

	// 非空 server_id -> nullStr 原样;非零 period -> nullTime 透传(AnyArg);RETURNING id::text。
	created := to.Add(time.Second)
	mock.ExpectQuery(`(?s)sentineledr_save_report_with_audit`).
		WithArgs(testReportOrgID, testReportActorID, ReportGenerationManual, testReportRequestID,
			testReportFingerprint, testServerID,
			pgxmock.AnyArg(), pgxmock.AnyArg(), "security_summary", "html", "<h1>ok</h1>").
		WillReturnRows(pgxmock.NewRows([]string{"report_id", "server_id", "kind", "format",
			"period_from", "period_to", "created_at", "content", "inserted"}).
			AddRow(testReportID1, testServerID, "security_summary", "html", &from, &to, created, "<h1>ok</h1>", true))

	stored, err := pg.SaveReport(context.Background(), ReportRow{
		OrgID:              testReportOrgID,
		ActorUserID:        testReportActorID,
		GenerationSource:   ReportGenerationManual,
		RequestID:          testReportRequestID,
		RequestFingerprint: testReportFingerprint,
		ServerID:           testServerID,
		Kind:               "security_summary",
		Format:             "html",
		PeriodFrom:         from,
		PeriodTo:           to,
		Content:            "<h1>ok</h1>",
	})
	if err != nil {
		t.Fatalf("SaveReport: %v", err)
	}
	if stored.ID != testReportID1 || !stored.CreatedAt.Equal(created) || stored.Content != "<h1>ok</h1>" || !stored.Inserted {
		t.Fatalf("stored = %+v, want committed report", stored)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestSaveReportOrgLevelNulls(t *testing.T) {
	mock, pg := newMock(t)

	from := time.Date(2026, 8, 1, 0, 0, 0, 0, time.UTC)
	to := from.Add(time.Hour)
	created := to.Add(time.Second)
	// 空 server_id -> NULL；scheduled actor 也固定为 NULL。
	mock.ExpectQuery(`(?s)sentineledr_save_report_with_audit`).
		WithArgs(testReportOrgID, nil, ReportGenerationScheduled, nil, nil, nil,
			pgxmock.AnyArg(), pgxmock.AnyArg(), "security_summary", "markdown", "# report").
		WillReturnRows(pgxmock.NewRows([]string{"report_id", "server_id", "kind", "format",
			"period_from", "period_to", "created_at", "content", "inserted"}).
			AddRow(testReportID2, nil, "security_summary", "markdown", &from, &to, created, "# report", true))

	stored, err := pg.SaveReport(context.Background(), ReportRow{
		OrgID:            testReportOrgID,
		GenerationSource: ReportGenerationScheduled,
		Kind:             "security_summary",
		Format:           "markdown",
		PeriodFrom:       from,
		PeriodTo:         to,
		Content:          "# report",
	})
	if err != nil {
		t.Fatalf("SaveReport: %v", err)
	}
	if stored.ID != testReportID2 || stored.ServerID != "" {
		t.Fatalf("stored = %+v, want org-level report", stored)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestSaveReportMapsRevokedActorWithoutLeakingDatabaseError(t *testing.T) {
	mock, pg := newMock(t)
	from := time.Date(2026, 8, 1, 0, 0, 0, 0, time.UTC)
	mock.ExpectQuery(`(?s)sentineledr_save_report_with_audit`).
		WithArgs(testReportOrgID, testReportActorID, ReportGenerationManual, testReportRequestID,
			testReportFingerprint, nil,
			pgxmock.AnyArg(), pgxmock.AnyArg(), "security_summary", "html", "ok").
		WillReturnError(&pgconn.PgError{Code: "42501", Message: "secret-database-sentinel"})

	_, err := pg.SaveReport(context.Background(), ReportRow{
		OrgID: testReportOrgID, ActorUserID: testReportActorID,
		GenerationSource: ReportGenerationManual, RequestID: testReportRequestID,
		RequestFingerprint: testReportFingerprint, Kind: ReportKindSecuritySummary,
		Format: ReportFormatHTML, PeriodFrom: from, PeriodTo: from.Add(time.Hour), Content: "ok",
	})
	if !errors.Is(err, ErrReportActorUnauthorized) || strings.Contains(err.Error(), "secret") {
		t.Fatalf("error=%v, want fixed actor category", err)
	}
}

func TestSaveReportRejectsInvalidContentBeforeSQL(t *testing.T) {
	cases := []struct {
		name    string
		content string
	}{
		{name: "over byte budget", content: strings.Repeat("x", MaxReportContentBytes+1)},
		{name: "invalid utf8", content: string([]byte{'o', 'k', 0xff})},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mock, pg := newMock(t)
			_, err := pg.SaveReport(context.Background(), ReportRow{
				Kind: ReportKindSecuritySummary, Format: ReportFormatHTML, Content: tc.content,
			})
			if !errors.Is(err, ErrInvalidReportContent) {
				t.Fatalf("SaveReport err = %v, want ErrInvalidReportContent", err)
			}
			// 未安装任何 SQL expectation；若实现触达数据库，ExpectationsWereMet 会失败。
			if err := mock.ExpectationsWereMet(); err != nil {
				t.Fatalf("invalid content reached SQL: %v", err)
			}
		})
	}
}

func TestSaveReportRejectsInvalidMetadataBeforeSQL(t *testing.T) {
	badRows := []ReportRow{
		{Kind: "secret_custom_kind", Format: ReportFormatHTML, Content: "ok"},
		{Kind: ReportKindSecuritySummary, Format: "pdf", Content: "ok"},
		{ServerID: "server-1", Kind: ReportKindSecuritySummary, Format: ReportFormatHTML, Content: "ok"},
	}
	for i := range badRows {
		mock, pg := newMock(t)
		_, err := pg.SaveReport(context.Background(), badRows[i])
		if !errors.Is(err, ErrInvalidReportMetadata) {
			t.Fatalf("row %d error=%v, want fixed metadata failure", i, err)
		}
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Fatalf("invalid metadata reached SQL: %v", err)
		}
	}
}

func TestListReportsFilterAndPaging(t *testing.T) {
	mock, pg := newMock(t)

	from := time.Date(2026, 8, 1, 0, 0, 0, 0, time.UTC)
	to := time.Date(2026, 8, 6, 0, 0, 0, 0, time.UTC)
	created := time.Date(2026, 8, 5, 10, 0, 0, 0, time.UTC)

	// $2/$3 是 kind/format 预算；kind 过滤=$4,Limit=$5,Offset=-3 -> 归零 $6。
	// org 级报告 server_id COALESCE 为空串。
	pattern := `FROM reports WHERE org_id=\$1 AND kind=\$4` +
		`.*ORDER BY created_at DESC, id DESC LIMIT \$5 OFFSET \$6`

	mock.ExpectQuery(pattern).
		WithArgs("org-1", MaxReportMetadataKindBytes, MaxReportMetadataFormatBytes,
			"security_summary", 20, 0).
		WillReturnRows(pgxmock.NewRows(reportMetaCols).
			// server 级报告,period 非空 -> 传指针。
			AddRow(testReportID2, testServerID, "security_summary", "html", &from, &to, created, true).
			// org 级报告,server_id 空串;period NULL -> 传 nil。
			AddRow(testReportID1, "", "security_summary", "markdown", nil, nil, created, true))

	got, err := pg.ListReports(context.Background(), ReportListQuery{
		OrgID:  "org-1",
		Kind:   "security_summary",
		Limit:  20,
		Offset: -3,
	})
	if err != nil {
		t.Fatalf("ListReports: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d reports, want 2", len(got))
	}
	if got[0].ID != testReportID2 || got[0].ServerID != testServerID {
		t.Fatalf("reports[0] = %+v", got[0])
	}
	if got[0].PeriodFrom == nil || !got[0].PeriodFrom.Equal(from) {
		t.Fatalf("reports[0].PeriodFrom = %v, want %v", got[0].PeriodFrom, from)
	}
	// org 级报告:空 server_id + NULL period 扫成 nil 指针。
	if got[1].ServerID != "" {
		t.Fatalf("reports[1].ServerID = %q, want empty", got[1].ServerID)
	}
	if got[1].PeriodFrom != nil || got[1].PeriodTo != nil {
		t.Fatalf("reports[1] period = %v/%v, want nil/nil", got[1].PeriodFrom, got[1].PeriodTo)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestListReportsEmptyIsNonNil(t *testing.T) {
	mock, pg := newMock(t)

	// 无过滤:$2/$3 为预算，$4(limit)、$5(offset);Limit=0 -> DefaultReportListLimit。
	// 空结果集须返回非 nil 空切片。
	mock.ExpectQuery(`FROM reports WHERE org_id=\$1.*ORDER BY created_at DESC, id DESC LIMIT \$4 OFFSET \$5`).
		WithArgs("org-1", MaxReportMetadataKindBytes, MaxReportMetadataFormatBytes,
			DefaultReportListLimit, 0).
		WillReturnRows(pgxmock.NewRows(reportMetaCols))

	got, err := pg.ListReports(context.Background(), ReportListQuery{OrgID: "org-1"})
	if err != nil {
		t.Fatalf("ListReports: %v", err)
	}
	if got == nil {
		t.Fatal("ListReports returned nil, want empty non-nil slice")
	}
	if len(got) != 0 {
		t.Fatalf("got %d reports, want 0", len(got))
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestListReportsCompositeCursor(t *testing.T) {
	mock, pg := newMock(t)
	before := time.Date(2026, 8, 7, 9, 0, 0, 0, time.UTC)
	created := before.Add(-time.Minute)
	pattern := `FROM reports WHERE org_id=\$1 AND server_id=\$4 AND kind=\$5` +
		` AND \(created_at < \$6 OR \(created_at = \$6 AND id < \$7::uuid\)\)` +
		` ORDER BY created_at DESC, id DESC LIMIT \$8`
	mock.ExpectQuery(pattern).
		WithArgs("org-1", MaxReportMetadataKindBytes, MaxReportMetadataFormatBytes,
			testServerID, ReportKindSecuritySummary, before, testReportID2, 2).
		WillReturnRows(pgxmock.NewRows(reportMetaCols).
			AddRow(testReportID1, testServerID, ReportKindSecuritySummary, ReportFormatHTML,
				nil, nil, created, true))

	got, err := pg.ListReports(context.Background(), ReportListQuery{
		OrgID: "org-1", ServerID: testServerID, Kind: ReportKindSecuritySummary,
		Limit: 2, Before: before, BeforeID: testReportID2,
	})
	if err != nil {
		t.Fatalf("ListReports: %v", err)
	}
	if len(got) != 1 || got[0].ID != testReportID1 {
		t.Fatalf("reports=%+v, want one cursor row", got)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestListReportsRejectsInvalidFiltersBeforeSQL(t *testing.T) {
	for _, q := range []ReportListQuery{
		{OrgID: "org-1", Kind: "custom"},
		{OrgID: "org-1", ServerID: "server-1"},
		{OrgID: "org-1", Before: time.Now()},
		{OrgID: "org-1", BeforeID: testReportID1},
		{OrgID: "org-1", Before: time.Now(), BeforeID: "report-1"},
		{OrgID: "org-1", Before: time.Now(), BeforeID: testReportID1, Offset: 1},
	} {
		mock, pg := newMock(t)
		got, err := pg.ListReports(context.Background(), q)
		if !errors.Is(err, ErrInvalidReportMetadata) || got != nil {
			t.Fatalf("query=%+v got=%v err=%v, want nil fixed failure", q, got, err)
		}
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Fatalf("invalid filter reached SQL: %v", err)
		}
	}
}

func TestListReportsRejectsInvalidProjectionWithoutPartialSuccess(t *testing.T) {
	mock, pg := newMock(t)
	created := time.Date(2026, 8, 5, 10, 0, 0, 0, time.UTC)
	mock.ExpectQuery(`CASE WHEN octet_length\(kind\) BETWEEN 1 AND \$2.*FROM reports WHERE org_id=\$1.*ORDER BY created_at DESC, id DESC LIMIT \$4 OFFSET \$5`).
		WithArgs("org-1", MaxReportMetadataKindBytes, MaxReportMetadataFormatBytes, 2, 0).
		WillReturnRows(pgxmock.NewRows(reportMetaCols).
			AddRow(testReportID1, "", ReportKindSecuritySummary, ReportFormatHTML, nil, nil, created, true).
			// SQL CASE must replace an oversized raw value with constants before Scan.
			AddRow(testReportID2, "", "", "", nil, nil, created, false))

	got, err := pg.ListReports(context.Background(), ReportListQuery{OrgID: "org-1", Limit: 2})
	if !errors.Is(err, ErrInvalidReportMetadata) || got != nil {
		t.Fatalf("got=%v err=%v, want nil fixed metadata failure", got, err)
	}
}

func TestGetReportFound(t *testing.T) {
	mock, pg := newMock(t)

	from := time.Date(2026, 8, 1, 0, 0, 0, 0, time.UTC)
	to := time.Date(2026, 8, 6, 0, 0, 0, 0, time.UTC)
	created := time.Date(2026, 8, 5, 10, 0, 0, 0, time.UTC)

	// id=$2::uuid AND org_id=$1 命中;含正文 content。
	mock.ExpectQuery(`CASE WHEN octet_length\(COALESCE\(content,''\)\) <= \$3.*octet_length\(COALESCE\(content,''\)\) <= \$3.*FROM reports WHERE id=\$2::uuid AND org_id=\$1`).
		WithArgs("org-1", testReportID1, MaxReportContentBytes,
			MaxReportMetadataKindBytes, MaxReportMetadataFormatBytes).
		WillReturnRows(pgxmock.NewRows(storedReportCols).
			AddRow(testReportID1, testServerID, "security_summary", "html",
				&from, &to, created, "<h1>ok</h1>", true, true))

	got, err := pg.GetReport(context.Background(), "org-1", testReportID1)
	if err != nil {
		t.Fatalf("GetReport: %v", err)
	}
	if got.ID != testReportID1 || got.ServerID != testServerID || got.Kind != "security_summary" {
		t.Fatalf("GetReport meta = %+v", got.ReportMeta)
	}
	if got.Content != "<h1>ok</h1>" {
		t.Fatalf("GetReport Content = %q, want <h1>ok</h1>", got.Content)
	}
	if got.PeriodFrom == nil || !got.PeriodFrom.Equal(from) {
		t.Fatalf("GetReport PeriodFrom = %v, want %v", got.PeriodFrom, from)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestGetReportNotFound(t *testing.T) {
	mock, pg := newMock(t)

	// pgx.ErrNoRows(不存在或不属于该 org) => ErrNotFound,让 api 层回 404。
	mock.ExpectQuery(`FROM reports WHERE id=\$2::uuid AND org_id=\$1`).
		WithArgs("org-1", testReportID1, MaxReportContentBytes,
			MaxReportMetadataKindBytes, MaxReportMetadataFormatBytes).
		WillReturnError(pgx.ErrNoRows)

	_, err := pg.GetReport(context.Background(), "org-1", testReportID1)
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetReport err = %v, want ErrNotFound", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestGetReportOversizeProjectionNeverReturnsContent(t *testing.T) {
	mock, pg := newMock(t)
	created := time.Date(2026, 8, 5, 10, 0, 0, 0, time.UTC)

	mock.ExpectQuery(`CASE WHEN octet_length\(COALESCE\(content,''\)\) <= \$3.*ELSE '' END`).
		WithArgs("org-1", testReportID1, MaxReportContentBytes,
			MaxReportMetadataKindBytes, MaxReportMetadataFormatBytes).
		WillReturnRows(pgxmock.NewRows(storedReportCols).
			AddRow(testReportID1, "", "security_summary", "html", nil, nil, created, "", true, false))

	got, err := pg.GetReport(context.Background(), "org-1", testReportID1)
	if !errors.Is(err, ErrInvalidReportContent) {
		t.Fatalf("GetReport err = %v, want ErrInvalidReportContent", err)
	}
	if got.Content != "" || got.ID != "" {
		t.Fatalf("GetReport returned partial success: %+v", got)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestGetReportInvalidMetadataProjectionNeverReturnsPartialSuccess(t *testing.T) {
	mock, pg := newMock(t)
	created := time.Date(2026, 8, 5, 10, 0, 0, 0, time.UTC)
	mock.ExpectQuery(`CASE WHEN octet_length\(kind\) BETWEEN 1 AND \$4.*FROM reports WHERE id=\$2::uuid AND org_id=\$1`).
		WithArgs("org-1", testReportID1, MaxReportContentBytes,
			MaxReportMetadataKindBytes, MaxReportMetadataFormatBytes).
		WillReturnRows(pgxmock.NewRows(storedReportCols).
			AddRow(testReportID1, "", "", "", nil, nil, created, "ok", false, true))

	got, err := pg.GetReport(context.Background(), "org-1", testReportID1)
	if !errors.Is(err, ErrInvalidReportMetadata) || got.ID != "" || got.Content != "" {
		t.Fatalf("got=%+v err=%v, want empty fixed metadata failure", got, err)
	}
}
