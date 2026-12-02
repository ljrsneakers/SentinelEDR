package storage

// chain_postgres.go 的单元测试。复用 postgres_test.go 里的 newMock(同包),用 pgxmock
// 断言 SQL 形状、参数映射与行扫描,无需真实数据库。可空 *time.Time 列在 AddRow 里传指针
// (pgxmock 反射赋值不像真实 pgx 会自动取址),NULL 传 nil;JSONB 列传 []byte。非零时间
// 参数经 COALESCE 入库,用 pgxmock.AnyArg() 匹配以规避时区/单调钟等值比较的脆弱性,只在
// 需要断言"零时间 => NULL"映射时才精确匹配 nil。

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/pashagolub/pgxmock/v4"
)

// chainRowCols 是 ListChains/GetChain 链头投影的列名(顺序须与 chainColumns 一致)。
var chainRowCols = []string{
	"id", "server_id", "site_id", "src_ip", "title", "stage",
	"total_score", "severity", "status", "event_count",
	"started_at", "last_at", "created_at", "fields_ok",
}

// chainEventCols 是 GetChain 时间线投影的列名(顺序须与 GetChain 的 SELECT 一致)。
var chainEventCols = []string{
	"seq", "finding_id", "occurred_at", "tactic",
	"action", "description", "entity_before", "entity_after", "fields_ok",
}

const (
	chainTestID        = "11111111-1111-4111-8111-111111111111"
	chainTestID2       = "22222222-2222-4222-8222-222222222222"
	chainTestServerID  = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	chainTestSiteID    = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
	chainTestFindingID = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
)

func TestCreateChain(t *testing.T) {
	mock, pg := newMock(t)

	started := time.Date(2026, 8, 5, 8, 0, 0, 0, time.UTC)
	last := time.Date(2026, 8, 5, 9, 30, 0, 0, time.UTC)

	// 断言 INSERT 形状与 RETURNING id::text;非零 started_at/last_at 走 COALESCE,故用
	// AnyArg 匹配(见文件头注释)。severity=high 合法,原样归一。
	mock.ExpectQuery(`(?s)INSERT INTO attack_chains.*RETURNING id::text`).
		WithArgs(
			"org-1", "srv-1", "site-1", "1.2.3.4", "Webshell to miner", "execution",
			90, "high", pgxmock.AnyArg(), pgxmock.AnyArg(),
		).
		WillReturnRows(pgxmock.NewRows([]string{"id"}).AddRow("chain-1"))

	id, err := pg.CreateChain(context.Background(), ChainRow{
		OrgID:      "org-1",
		ServerID:   "srv-1",
		SiteID:     "site-1",
		SrcIP:      "1.2.3.4",
		Title:      "Webshell to miner",
		Stage:      "execution",
		TotalScore: 90,
		Severity:   "high",
		StartedAt:  started,
		LastAt:     last,
	})
	if err != nil {
		t.Fatalf("CreateChain: %v", err)
	}
	if id != "chain-1" {
		t.Fatalf("id = %q, want chain-1", id)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestCreateChainNullsAndSeverity(t *testing.T) {
	mock, pg := newMock(t)

	// 空 site_id/src_ip/title/stage -> nullStr => nil;零 started_at/last_at -> nullTime
	// => nil(交给 COALESCE now());非法 severity "bogus" -> NormalizeSeverity => "medium"。
	mock.ExpectQuery(`(?s)INSERT INTO attack_chains.*RETURNING id::text`).
		WithArgs("org-1", "srv-1", nil, nil, nil, nil, 0, "medium", nil, nil).
		WillReturnRows(pgxmock.NewRows([]string{"id"}).AddRow("chain-2"))

	id, err := pg.CreateChain(context.Background(), ChainRow{
		OrgID:    "org-1",
		ServerID: "srv-1",
		Severity: "bogus",
	})
	if err != nil {
		t.Fatalf("CreateChain: %v", err)
	}
	if id != "chain-2" {
		t.Fatalf("id = %q, want chain-2", id)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestUpdateChainRollup(t *testing.T) {
	mock, pg := newMock(t)

	last := time.Date(2026, 8, 5, 11, 0, 0, 0, time.UTC)

	// 全字段刷新:非空 title/stage/status 与非空 severity 归一;total_score 整体覆盖;
	// 非零 last_at 走 COALESCE(AnyArg)。命中 1 行 => 成功。
	mock.ExpectExec(`(?s)UPDATE attack_chains SET.*WHERE id=\$2 AND org_id=\$1`).
		WithArgs("org-1", "chain-1", "New title", "persistence", 120, "critical", "investigating", pgxmock.AnyArg()).
		WillReturnResult(pgxmock.NewResult("UPDATE", 1))

	err := pg.UpdateChainRollup(context.Background(), "org-1", "chain-1", ChainRollup{
		Title:      "New title",
		Stage:      "persistence",
		TotalScore: 120,
		Severity:   "critical",
		Status:     "investigating",
		LastAt:     last,
	})
	if err != nil {
		t.Fatalf("UpdateChainRollup: %v", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestUpdateChainRollupKeepsOriginal(t *testing.T) {
	mock, pg := newMock(t)

	// 空 title/stage/severity/status 与零 last_at -> 对应 arg 全传 nil(配合 COALESCE 保持
	// 原值);只有 total_score 被整体覆盖为 55。命中 1 行 => 成功。
	mock.ExpectExec(`(?s)UPDATE attack_chains SET`).
		WithArgs("org-1", "chain-1", nil, nil, 55, nil, nil, nil).
		WillReturnResult(pgxmock.NewResult("UPDATE", 1))

	err := pg.UpdateChainRollup(context.Background(), "org-1", "chain-1", ChainRollup{TotalScore: 55})
	if err != nil {
		t.Fatalf("UpdateChainRollup: %v", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestUpdateChainRollupNotFound(t *testing.T) {
	mock, pg := newMock(t)

	// 命中 0 行(id+org 不匹配) => ErrNotFound。
	mock.ExpectExec(`UPDATE attack_chains`).
		WithArgs("org-1", "ghost", nil, nil, 0, nil, nil, nil).
		WillReturnResult(pgxmock.NewResult("UPDATE", 0))

	err := pg.UpdateChainRollup(context.Background(), "org-1", "ghost", ChainRollup{})
	if err != ErrNotFound {
		t.Fatalf("UpdateChainRollup err = %v, want ErrNotFound", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestAppendChainEvent(t *testing.T) {
	mock, pg := newMock(t)

	occurred := time.Date(2026, 8, 5, 10, 15, 0, 0, time.UTC)

	// INSERT 形状 + RETURNING id;非零 occurred_at 走 COALESCE(AnyArg);实体 map 经
	// marshalJSONObject 渲染为紧凑 JSON 文本。
	mock.ExpectQuery(`(?s)INSERT INTO attack_chain_events.*RETURNING id`).
		WithArgs(
			"chain-1", "find-1", 3, pgxmock.AnyArg(), "execution", "spawned shell",
			`{"file":"/a.php"}`, `{"pid":"1234"}`, "webshell exec",
		).
		WillReturnRows(pgxmock.NewRows([]string{"id"}).AddRow(int64(7)))

	id, err := pg.AppendChainEvent(context.Background(), ChainEventRow{
		ChainID:      "chain-1",
		FindingID:    "find-1",
		Seq:          3,
		OccurredAt:   occurred,
		Tactic:       "execution",
		Action:       "spawned shell",
		Description:  "webshell exec",
		EntityBefore: map[string]string{"file": "/a.php"},
		EntityAfter:  map[string]string{"pid": "1234"},
	})
	if err != nil {
		t.Fatalf("AppendChainEvent: %v", err)
	}
	if id != 7 {
		t.Fatalf("id = %d, want 7", id)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestAppendChainEventNilEntitiesAndNulls(t *testing.T) {
	mock, pg := newMock(t)

	// nil 实体 -> marshalJSONObject => '{}';空 finding_id/tactic/description -> nil;
	// 零 occurred_at -> nullTime => nil(触发 COALESCE now())。
	mock.ExpectQuery(`(?s)INSERT INTO attack_chain_events.*RETURNING id`).
		WithArgs("chain-1", nil, 1, nil, nil, "detected", `{}`, `{}`, nil).
		WillReturnRows(pgxmock.NewRows([]string{"id"}).AddRow(int64(1)))

	id, err := pg.AppendChainEvent(context.Background(), ChainEventRow{
		ChainID: "chain-1",
		Seq:     1,
		Action:  "detected",
	})
	if err != nil {
		t.Fatalf("AppendChainEvent: %v", err)
	}
	if id != 1 {
		t.Fatalf("id = %d, want 1", id)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestListChainsAllFilters(t *testing.T) {
	mock, pg := newMock(t)

	created := time.Date(2026, 8, 5, 10, 0, 0, 0, time.UTC)
	started := time.Date(2026, 8, 5, 8, 0, 0, 0, time.UTC)
	last := time.Date(2026, 8, 5, 12, 0, 0, 0, time.UTC)

	// 带全部过滤:server_id(=$2)、severity ANY($3)、status ANY($4),再 ORDER/LIMIT/OFFSET。
	pattern := `FROM attack_chains c WHERE c.org_id=\$1 AND c.server_id=\$2 ` +
		`AND c.severity = ANY\(\$3::severity_t\[\]\) AND c.status = ANY\(\$4::finding_status\[\]\).*` +
		`ORDER BY COALESCE\(c.last_at, c.created_at\) DESC, c.id DESC LIMIT \$5 OFFSET \$6`

	mock.ExpectQuery(pattern).
		WithArgs("org-1", "srv-1", []string{"high", "critical"}, []string{"open"}, 10, 5).
		WillReturnRows(pgxmock.NewRows(chainRowCols).
			// last_at 非空 -> *time.Time 传指针;started_at 同理。event_count=4。
			AddRow(chainTestID, chainTestServerID, chainTestSiteID, "1.2.3.4", "Chain one", "execution",
				90, "high", "open", 4, &started, &last, created, true).
			// last_at / started_at 为 NULL -> 传 nil;event_count=0。
			AddRow(chainTestID2, chainTestServerID, "", "", "", "",
				10, "low", "open", 0, nil, nil, created, true))

	got, err := pg.ListChains(context.Background(), ChainQuery{
		OrgID:    "org-1",
		ServerID: "srv-1",
		Severity: []string{"high", "critical"},
		Status:   []string{"open"},
		Limit:    10,
		Offset:   5,
	})
	if err != nil {
		t.Fatalf("ListChains: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d chains, want 2", len(got))
	}
	if got[0].ID != chainTestID || got[0].SrcIP != "1.2.3.4" || got[0].TotalScore != 90 {
		t.Fatalf("chains[0] = %+v", got[0])
	}
	if got[0].EventCount != 4 {
		t.Fatalf("chains[0].EventCount = %d, want 4", got[0].EventCount)
	}
	if got[0].LastAt == nil || !got[0].LastAt.Equal(last) {
		t.Fatalf("chains[0].LastAt = %v, want %v", got[0].LastAt, last)
	}
	// NULL last_at 必须扫成 nil 指针,而非零值时间。
	if got[1].LastAt != nil || got[1].StartedAt != nil {
		t.Fatalf("chains[1] nullable times = %v/%v, want nil/nil", got[1].StartedAt, got[1].LastAt)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestListChainsNoFilterEmpty(t *testing.T) {
	mock, pg := newMock(t)

	// 无过滤时占位符收缩为 $1(org)、$2(limit)、$3(offset)。Limit=0 -> DefaultChainLimit;
	// Offset<0 -> 0。空结果集须返回非 nil 空切片。
	pattern := `FROM attack_chains c WHERE c.org_id=\$1 ` +
		`ORDER BY COALESCE\(c.last_at, c.created_at\) DESC, c.id DESC LIMIT \$2 OFFSET \$3`

	mock.ExpectQuery(pattern).
		WithArgs("org-1", DefaultChainLimit, 0).
		WillReturnRows(pgxmock.NewRows(chainRowCols))

	got, err := pg.ListChains(context.Background(), ChainQuery{OrgID: "org-1", Offset: -3})
	if err != nil {
		t.Fatalf("ListChains: %v", err)
	}
	if got == nil {
		t.Fatal("ListChains returned nil, want empty non-nil slice")
	}
	if len(got) != 0 {
		t.Fatalf("got %d chains, want 0", len(got))
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestGetChainFound(t *testing.T) {
	mock, pg := newMock(t)

	created := time.Date(2026, 8, 5, 10, 0, 0, 0, time.UTC)
	started := time.Date(2026, 8, 5, 8, 0, 0, 0, time.UTC)
	last := time.Date(2026, 8, 5, 12, 0, 0, 0, time.UTC)
	occurred1 := time.Date(2026, 8, 5, 8, 5, 0, 0, time.UTC)
	occurred2 := time.Date(2026, 8, 5, 9, 0, 0, 0, time.UTC)

	// 链头:id+org 命中。
	mock.ExpectQuery(`FROM attack_chains c WHERE c.id=\$2 AND c.org_id=\$1`).
		WithArgs("org-1", chainTestID).
		WillReturnRows(pgxmock.NewRows(chainRowCols).
			AddRow(chainTestID, chainTestServerID, chainTestSiteID, "1.2.3.4", "Chain", "execution",
				90, "high", "open", 2, &started, &last, created, true))

	// 时间线:按 seq 升序;occurred_at 非空(NOT NULL)传 time.Time 值;实体传 JSONB 字节,
	// 其中 '{}' 应解析为 nil(避免噪音),非空对象解析为 map。M4.487a:时间线必须另以
	// EXISTS 证明链头属于调用组织($7),不得只依赖前置链头查询。
	mock.ExpectQuery(`FROM attack_chain_events WHERE chain_id=\$1 `+
		`AND EXISTS \(SELECT 1 FROM attack_chains c WHERE c\.id=\$1 AND c\.org_id=\$7\) ORDER BY seq ASC`).
		WithArgs(chainTestID, MaxChainStageBytes, MaxChainActionBytes, MaxChainDescriptionBytes,
			MaxChainEntitiesJSONBytes, MaxChainTimelineEvents+1, "org-1").
		WillReturnRows(pgxmock.NewRows(chainEventCols).
			AddRow(1, chainTestFindingID, occurred1, "initial_access", "upload webshell", "php uploaded",
				[]byte(`{"file":"/a.php"}`), []byte(`{}`), true).
			AddRow(2, "", occurred2, "execution", "run miner", "",
				[]byte(`{}`), []byte(`{"pid":"1234"}`), true))

	got, err := pg.GetChain(context.Background(), "org-1", chainTestID)
	if err != nil {
		t.Fatalf("GetChain: %v", err)
	}
	if got.ID != chainTestID || got.EventCount != 2 {
		t.Fatalf("GetChain head = %+v", got.Chain)
	}
	if got.LastAt == nil || !got.LastAt.Equal(last) {
		t.Fatalf("GetChain LastAt = %v, want %v", got.LastAt, last)
	}
	if len(got.Timeline) != 2 {
		t.Fatalf("got %d timeline steps, want 2", len(got.Timeline))
	}
	// seq 升序。
	if got.Timeline[0].Seq != 1 || got.Timeline[1].Seq != 2 {
		t.Fatalf("timeline seq = %d,%d, want 1,2", got.Timeline[0].Seq, got.Timeline[1].Seq)
	}
	// 第 1 步:before 解析为 map,after 的 '{}' => nil。
	if got.Timeline[0].FindingID != chainTestFindingID {
		t.Fatalf("timeline[0].FindingID = %q, want %s", got.Timeline[0].FindingID, chainTestFindingID)
	}
	if got.Timeline[0].EntityBefore == nil || got.Timeline[0].EntityBefore["file"] != "/a.php" {
		t.Fatalf("timeline[0].EntityBefore = %v, want file=/a.php", got.Timeline[0].EntityBefore)
	}
	if got.Timeline[0].EntityAfter != nil {
		t.Fatalf("timeline[0].EntityAfter = %v, want nil", got.Timeline[0].EntityAfter)
	}
	// 第 2 步:before 的 '{}' => nil,after 解析为 map;空 finding_id 保持空串。
	if got.Timeline[1].FindingID != "" {
		t.Fatalf("timeline[1].FindingID = %q, want empty", got.Timeline[1].FindingID)
	}
	if got.Timeline[1].EntityBefore != nil {
		t.Fatalf("timeline[1].EntityBefore = %v, want nil", got.Timeline[1].EntityBefore)
	}
	if got.Timeline[1].EntityAfter == nil || got.Timeline[1].EntityAfter["pid"] != "1234" {
		t.Fatalf("timeline[1].EntityAfter = %v, want pid=1234", got.Timeline[1].EntityAfter)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestGetChainNotFound(t *testing.T) {
	mock, pg := newMock(t)

	// 链头 pgx.ErrNoRows(不存在或不属于该 org) => ErrNotFound,且不再查时间线。
	mock.ExpectQuery(`FROM attack_chains c WHERE c.id=\$2 AND c.org_id=\$1`).
		WithArgs("org-1", "missing").
		WillReturnError(pgx.ErrNoRows)

	_, err := pg.GetChain(context.Background(), "org-1", "missing")
	if err != ErrNotFound {
		t.Fatalf("GetChain err = %v, want ErrNotFound", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestListChainsRejectsBadSecondRowAsWholePage(t *testing.T) {
	mock, pg := newMock(t)
	created := time.Date(2026, 8, 5, 10, 0, 0, 0, time.UTC)
	mock.ExpectQuery(`octet_length\(c.title\).*LEAST\(\(SELECT count\(\*\).*FROM attack_chains c`).
		WithArgs("org-1", 2, 0).
		WillReturnRows(pgxmock.NewRows(chainRowCols).
			AddRow(chainTestID, chainTestServerID, "", "45.9.148.99", "healthy", "execution",
				90, "high", "open", 1, nil, nil, created, true).
			AddRow(chainTestID2, chainTestServerID, "", "", "", "execution",
				90, "high", "open", 1, nil, nil, created, false))

	got, err := pg.ListChains(context.Background(), ChainQuery{OrgID: "org-1", Limit: 2})
	if !errors.Is(err, ErrInvalidChainResult) || got != nil {
		t.Fatalf("got=%v err=%v, want nil fixed chain failure", got, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestGetChainRejectsBadTimelineSuccess(t *testing.T) {
	tests := []struct {
		name       string
		fieldsOK   bool
		beforeJSON []byte
	}{
		{name: "sql field budget", fieldsOK: false, beforeJSON: []byte(`{}`)},
		{name: "non string entity", fieldsOK: true, beforeJSON: []byte(`{"nested":{}}`)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mock, pg := newMock(t)
			created := time.Date(2026, 8, 5, 10, 0, 0, 0, time.UTC)
			occurred := created.Add(time.Minute)
			mock.ExpectQuery(`FROM attack_chains c WHERE c.id=\$2 AND c.org_id=\$1`).
				WithArgs("org-1", chainTestID).
				WillReturnRows(pgxmock.NewRows(chainRowCols).
					AddRow(chainTestID, chainTestServerID, "", "", "healthy", "execution",
						90, "high", "open", 1, nil, nil, created, true))
			mock.ExpectQuery(`jsonb_typeof\(entity_before\)='object'.*octet_length\(entity_before::text\).*LIMIT \$6`).
				WithArgs(chainTestID, MaxChainStageBytes, MaxChainActionBytes, MaxChainDescriptionBytes,
					MaxChainEntitiesJSONBytes, MaxChainTimelineEvents+1, "org-1").
				WillReturnRows(pgxmock.NewRows(chainEventCols).
					AddRow(1, "", occurred, "execution", "action", "", tt.beforeJSON, []byte(`{}`), tt.fieldsOK))

			got, err := pg.GetChain(context.Background(), "org-1", chainTestID)
			if !errors.Is(err, ErrInvalidChainResult) || got.Timeline != nil {
				t.Fatalf("got=%+v err=%v, want zero fixed chain failure", got, err)
			}
			if err := mock.ExpectationsWereMet(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestGetChainRejectsOverLimitCountBeforeTimelineAllocation(t *testing.T) {
	mock, pg := newMock(t)
	created := time.Date(2026, 8, 5, 10, 0, 0, 0, time.UTC)
	mock.ExpectQuery(`LEAST\(\(SELECT count\(\*\).*4097`).
		WithArgs("org-1", chainTestID).
		WillReturnRows(pgxmock.NewRows(chainRowCols).
			AddRow(chainTestID, chainTestServerID, "", "", "healthy", "execution",
				90, "high", "open", MaxChainTimelineEvents+1, nil, nil, created, true))

	got, err := pg.GetChain(context.Background(), "org-1", chainTestID)
	if !errors.Is(err, ErrInvalidChainResult) || got.Timeline != nil {
		t.Fatalf("got=%+v err=%v, want fixed preallocation failure", got, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}
