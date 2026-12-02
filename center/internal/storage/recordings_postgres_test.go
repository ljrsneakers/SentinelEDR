package storage

// recordings_postgres.go 的单元测试。复用 postgres_test.go 里的 newMock(同包),用 pgxmock
// 断言 SQL 形状、参数映射与行扫描,无需真实数据库。约定同 reports_postgres_test.go:可空
// *time.Time 列在 AddRow 里传指针(NULL 传 nil);timeline JSONB 列传 []byte;起止时间参数用
// pgxmock.AnyArg() 匹配以规避时区/单调钟等值比较的脆弱性,只在断言"零时间 => NULL"或
// "非法 src_ip => NULL"映射时才精确匹配 nil;timeline 写入参数用 AnyArg 匹配(其内容归一由
// recordings_test.go 的纯函数测试覆盖,此处只验 SQL 形状与非时间线参数)。

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/pashagolub/pgxmock/v4"
)

// recMetaCols 是 ListRecordings 投影的列名(不含时间线;event_count 由 jsonb_array_length 算出)。
var recMetaCols = []string{
	"id", "server_id", "session_kind", "actor_user", "src_ip", "trace_key",
	"event_count", "started_at", "ended_at", "created_at", "fields_ok",
}

// storedRecCols 是 GetRecording 投影的列名(含 timeline JSONB 与 storage_ref)。
var storedRecCols = []string{
	"id", "server_id", "session_kind", "actor_user", "src_ip", "trace_key",
	"timeline", "storage_ref", "started_at", "ended_at", "created_at", "fields_ok",
}

const (
	testRecordingID  = "13500000-0000-4000-8000-000000000001"
	testRecordServer = "13500000-0000-4000-8000-000000000002"
)

func TestSaveRecordingFull(t *testing.T) {
	mock, pg := newMock(t)

	started := time.Date(2026, 8, 5, 8, 0, 0, 0, time.UTC)
	ended := time.Date(2026, 8, 5, 9, 0, 0, 0, time.UTC)

	// 全字段:合法 session_kind 原样;合法 IPv4 经 validINET 保留;非空 actor/trace/storage_ref
	// 原样;timeline 用 AnyArg;起止时间用 AnyArg;RETURNING id::text。
	mock.ExpectQuery(`(?s)INSERT INTO session_recordings.*RETURNING id::text`).
		WithArgs("org-1", "srv-1", "ssh_pty", "root", "1.2.3.4", "trace-1",
			pgxmock.AnyArg(), "s3://bucket/rec-1", pgxmock.AnyArg(), pgxmock.AnyArg()).
		WillReturnRows(pgxmock.NewRows([]string{"id"}).AddRow("rec-1"))

	id, err := pg.SaveRecording(context.Background(), RecordingInput{
		OrgID:       "org-1",
		ServerID:    "srv-1",
		SessionKind: "ssh_pty",
		ActorUser:   "root",
		SrcIP:       "1.2.3.4",
		TraceKey:    "trace-1",
		Timeline: []RecordingEvent{
			{TS: started, Kind: "exec", Detail: "ls -la"},
		},
		StorageRef: "s3://bucket/rec-1",
		StartedAt:  started,
		EndedAt:    ended,
	})
	if err != nil {
		t.Fatalf("SaveRecording: %v", err)
	}
	if id != "rec-1" {
		t.Fatalf("id = %q, want rec-1", id)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestSaveRecordingNormalizesKindAndNullsOptionals(t *testing.T) {
	mock, pg := newMock(t)

	// 未知 session_kind -> NormalizeSessionKind => "other";空 actor/src_ip/trace/storage_ref
	// -> nullStr => nil;空 timeline -> AnyArg(实际 "[]");零起止时间 -> nullTime => nil。
	mock.ExpectQuery(`(?s)INSERT INTO session_recordings.*RETURNING id::text`).
		WithArgs("org-1", "srv-1", "other", nil, nil, nil,
			pgxmock.AnyArg(), nil, nil, nil).
		WillReturnRows(pgxmock.NewRows([]string{"id"}).AddRow("rec-2"))

	id, err := pg.SaveRecording(context.Background(), RecordingInput{
		OrgID:       "org-1",
		ServerID:    "srv-1",
		SessionKind: "totally-unknown",
		// 其余可空字段全部留空 -> NULL。
	})
	if err != nil {
		t.Fatalf("SaveRecording: %v", err)
	}
	if id != "rec-2" {
		t.Fatalf("id = %q, want rec-2", id)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestSaveRecordingInvalidSrcIPStoredNull(t *testing.T) {
	mock, pg := newMock(t)

	// 畸形 src_ip(带端口/主机名/垃圾)-> validINET 判非法 => "" => nullStr => nil,绝不让
	// $5::inet 转型连累整行 INSERT 失败。
	mock.ExpectQuery(`(?s)INSERT INTO session_recordings.*RETURNING id::text`).
		WithArgs("org-1", "srv-1", "webshell", nil, nil, nil,
			pgxmock.AnyArg(), nil, nil, nil).
		WillReturnRows(pgxmock.NewRows([]string{"id"}).AddRow("rec-3"))

	id, err := pg.SaveRecording(context.Background(), RecordingInput{
		OrgID:       "org-1",
		ServerID:    "srv-1",
		SessionKind: "webshell",
		SrcIP:       "not-an-ip:8080",
	})
	if err != nil {
		t.Fatalf("SaveRecording: %v", err)
	}
	if id != "rec-3" {
		t.Fatalf("id = %q, want rec-3", id)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestSaveEventRecordingIsStrictAndIdempotent(t *testing.T) {
	mock, pg := newMock(t)
	stamp := time.Date(2026, 8, 20, 1, 2, 3, 0, time.UTC)
	in := RecordingInput{
		OrgID: "13500000-0000-4000-8000-000000000010", ServerID: testRecordServer,
		SessionKind: "reverse_shell", ActorUser: "uid:1000", TraceKey: "proc:42",
		Timeline:  []RecordingEvent{{TS: stamp, Kind: "exec", Detail: "rule=reverse_shell process=bash pid=42 ppid=7"}},
		StartedAt: stamp, EndedAt: stamp,
	}
	mock.ExpectBegin()
	mock.ExpectQuery(`(?s)SELECT count\(\*\)=1.*bool_and\(org_id=\$2::uuid AND server_id=\$3::uuid\).*FROM events.*WHERE id=\$1`).
		WithArgs(int64(77), in.OrgID, in.ServerID).
		WillReturnRows(pgxmock.NewRows([]string{"lineage_ok"}).AddRow(true))
	mock.ExpectQuery(`(?s)INSERT INTO session_recordings.*source_event_id.*ON CONFLICT \(source_event_id\).*DO NOTHING.*RETURNING id::text`).
		WithArgs(in.OrgID, in.ServerID, in.SessionKind, in.ActorUser, nil, in.TraceKey,
			pgxmock.AnyArg(), stamp, stamp, int64(77)).
		WillReturnRows(pgxmock.NewRows([]string{"id"}).AddRow(testRecordingID))
	mock.ExpectCommit()
	id, err := pg.SaveEventRecording(context.Background(), 77, in)
	if err != nil || id != testRecordingID {
		t.Fatalf("SaveEventRecording = %q,%v", id, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestSaveEventRecordingRejectsBeforeSQL(t *testing.T) {
	mock, pg := newMock(t)
	stamp := time.Now().UTC()
	_, err := pg.SaveEventRecording(context.Background(), 0, RecordingInput{
		OrgID: testRecordingID, ServerID: testRecordServer, SessionKind: "other",
		Timeline:  []RecordingEvent{{TS: stamp, Kind: "exec", Detail: "safe"}},
		StartedAt: stamp, EndedAt: stamp,
	})
	if !errors.Is(err, ErrInvalidEventRecordingInput) {
		t.Fatalf("error = %v", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestSaveEventRecordingReplayReturnsOriginalID(t *testing.T) {
	mock, pg := newMock(t)
	stamp := time.Date(2026, 8, 20, 1, 2, 3, 0, time.UTC)
	in := RecordingInput{
		OrgID: testRecordingID, ServerID: testRecordServer, SessionKind: "other",
		ActorUser: "uid:0", TraceKey: "proc:1",
		Timeline:  []RecordingEvent{{TS: stamp, Kind: "exec", Detail: "rule=miner process=x pid=1 ppid=0"}},
		StartedAt: stamp, EndedAt: stamp,
	}
	mock.ExpectBegin()
	mock.ExpectQuery(`(?s)SELECT count\(\*\)=1.*FROM events.*WHERE id=\$1`).
		WithArgs(int64(88), in.OrgID, in.ServerID).
		WillReturnRows(pgxmock.NewRows([]string{"lineage_ok"}).AddRow(true))
	mock.ExpectQuery(`(?s)INSERT INTO session_recordings.*DO NOTHING.*RETURNING id::text`).
		WithArgs(in.OrgID, in.ServerID, in.SessionKind, in.ActorUser, nil, in.TraceKey,
			pgxmock.AnyArg(), stamp, stamp, int64(88)).
		WillReturnError(pgx.ErrNoRows)
	mock.ExpectQuery(`(?s)SELECT id::text.*FROM session_recordings.*source_event_id=\$1.*org_id=\$2::uuid.*server_id=\$3::uuid`).
		WithArgs(int64(88), in.OrgID, in.ServerID).
		WillReturnRows(pgxmock.NewRows([]string{"id"}).AddRow(testRecordingID))
	mock.ExpectCommit()
	id, err := pg.SaveEventRecording(context.Background(), 88, in)
	if err != nil || id != testRecordingID {
		t.Fatalf("SaveEventRecording replay = %q,%v", id, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestSaveEventRecordingRejectsSourceLineageBeforeInsert(t *testing.T) {
	mock, pg := newMock(t)
	stamp := time.Date(2026, 8, 20, 1, 2, 3, 0, time.UTC)
	in := RecordingInput{
		OrgID: testRecordingID, ServerID: testRecordServer, SessionKind: "other",
		Timeline:  []RecordingEvent{{TS: stamp, Kind: "exec", Detail: "safe"}},
		StartedAt: stamp, EndedAt: stamp,
	}
	mock.ExpectBegin()
	mock.ExpectQuery(`(?s)SELECT count\(\*\)=1.*FROM events.*WHERE id=\$1`).
		WithArgs(int64(89), in.OrgID, in.ServerID).
		WillReturnRows(pgxmock.NewRows([]string{"lineage_ok"}).AddRow(false))
	mock.ExpectRollback()

	id, err := pg.SaveEventRecording(context.Background(), 89, in)
	if id != "" || !errors.Is(err, ErrInvalidEventRecordingLineage) {
		t.Fatalf("SaveEventRecording = %q,%v, want lineage failure", id, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestSaveEventRecordingRejectsMismatchedReplay(t *testing.T) {
	mock, pg := newMock(t)
	stamp := time.Date(2026, 8, 20, 1, 2, 3, 0, time.UTC)
	in := RecordingInput{
		OrgID: testRecordingID, ServerID: testRecordServer, SessionKind: "other",
		Timeline:  []RecordingEvent{{TS: stamp, Kind: "exec", Detail: "safe"}},
		StartedAt: stamp, EndedAt: stamp,
	}
	mock.ExpectBegin()
	mock.ExpectQuery(`(?s)SELECT count\(\*\)=1.*FROM events.*WHERE id=\$1`).
		WithArgs(int64(90), in.OrgID, in.ServerID).
		WillReturnRows(pgxmock.NewRows([]string{"lineage_ok"}).AddRow(true))
	mock.ExpectQuery(`(?s)INSERT INTO session_recordings.*DO NOTHING.*RETURNING id::text`).
		WithArgs(in.OrgID, in.ServerID, in.SessionKind, nil, nil, nil,
			pgxmock.AnyArg(), stamp, stamp, int64(90)).
		WillReturnError(pgx.ErrNoRows)
	mock.ExpectQuery(`(?s)SELECT id::text.*FROM session_recordings.*source_event_id=\$1.*org_id=\$2::uuid.*server_id=\$3::uuid`).
		WithArgs(int64(90), in.OrgID, in.ServerID).
		WillReturnError(pgx.ErrNoRows)
	mock.ExpectRollback()

	id, err := pg.SaveEventRecording(context.Background(), 90, in)
	if id != "" || !errors.Is(err, ErrInvalidEventRecordingLineage) {
		t.Fatalf("SaveEventRecording = %q,%v, want replay lineage failure", id, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestListRecordingsFilterAndPaging(t *testing.T) {
	mock, pg := newMock(t)

	created := time.Date(2026, 8, 5, 10, 0, 0, 0, time.UTC)
	started := time.Date(2026, 8, 5, 8, 0, 0, 0, time.UTC)
	ended := time.Date(2026, 8, 5, 9, 0, 0, 0, time.UTC)

	// 三个过滤全开，legacy offset 仍保留；排序始终用 created_at+id 全序。
	// 第二行 started/ended 为 NULL -> *time.Time nil,src_ip/actor/trace 空串。
	pattern := `FROM session_recordings WHERE org_id=\$1 AND server_id=\$6 AND trace_key=\$7 AND session_kind=\$8` +
		`.*ORDER BY created_at DESC, id DESC LIMIT \$9 OFFSET \$10`

	mock.ExpectQuery(pattern).
		WithArgs("org-1", MaxRecordingSessionKindBytes, MaxRecordingActorUserBytes,
			MaxRecordingTraceKeyBytes, MaxRecordingTimeline,
			testRecordServer, "trace-1", "ssh_pty", 20, 0).
		WillReturnRows(pgxmock.NewRows(recMetaCols).
			// 起止时间非空 -> 传指针;event_count=3。
			AddRow(testRecordingID, testRecordServer, "ssh_pty", "root", "1.2.3.4", "trace-1",
				3, &started, &ended, created, true).
			// 起止时间 NULL -> 传 nil;可空文本列 COALESCE 为空串。
			AddRow("13500000-0000-4000-8000-000000000003", testRecordServer, "ssh_pty", "", "", "trace-1",
				0, nil, nil, created.Add(-time.Second), true))

	got, err := pg.ListRecordings(context.Background(), RecordingListQuery{
		OrgID:       "org-1",
		ServerID:    testRecordServer,
		TraceKey:    "trace-1",
		SessionKind: "ssh_pty",
		Limit:       20,
		Offset:      -3,
	})
	if err != nil {
		t.Fatalf("ListRecordings: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d recordings, want 2", len(got))
	}
	if got[0].ID != testRecordingID || got[0].ActorUser != "root" || got[0].EventCount != 3 {
		t.Fatalf("recordings[0] = %+v", got[0])
	}
	if got[0].SrcIP != "1.2.3.4" || got[0].TraceKey != "trace-1" {
		t.Fatalf("recordings[0] src/trace = %+v", got[0])
	}
	if got[0].StartedAt == nil || !got[0].StartedAt.Equal(started) {
		t.Fatalf("recordings[0].StartedAt = %v, want %v", got[0].StartedAt, started)
	}
	// NULL 起止时间必须扫成 nil 指针,而非零值时间。
	if got[1].StartedAt != nil || got[1].EndedAt != nil {
		t.Fatalf("recordings[1] nullable times = %v/%v, want nil/nil", got[1].StartedAt, got[1].EndedAt)
	}
	if got[1].ActorUser != "" || got[1].EventCount != 0 {
		t.Fatalf("recordings[1] = %+v", got[1])
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestListRecordingsEmptyIsNonNil(t *testing.T) {
	mock, pg := newMock(t)

	// 无过滤:占位符收缩为 $1(org)、$2(limit)、$3(offset);Limit=0 -> DefaultRecordingListLimit。
	// 空结果集须返回非 nil 空切片。
	mock.ExpectQuery(`FROM session_recordings WHERE org_id=\$1.*ORDER BY created_at DESC, id DESC LIMIT \$6 OFFSET \$7`).
		WithArgs("org-1", MaxRecordingSessionKindBytes, MaxRecordingActorUserBytes,
			MaxRecordingTraceKeyBytes, MaxRecordingTimeline, DefaultRecordingListLimit, 0).
		WillReturnRows(pgxmock.NewRows(recMetaCols))

	got, err := pg.ListRecordings(context.Background(), RecordingListQuery{OrgID: "org-1"})
	if err != nil {
		t.Fatalf("ListRecordings: %v", err)
	}
	if got == nil {
		t.Fatal("ListRecordings returned nil, want empty non-nil slice")
	}
	if len(got) != 0 {
		t.Fatalf("got %d recordings, want 0", len(got))
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestListRecordingsCompositeCursor(t *testing.T) {
	mock, pg := newMock(t)
	before := time.Date(2026, 8, 18, 5, 6, 7, 8000000, time.UTC)
	mock.ExpectQuery(`FROM session_recordings WHERE org_id=\$1 AND server_id=\$6 AND \(created_at, id\) < \(\$7, \$8::uuid\).*ORDER BY created_at DESC, id DESC LIMIT \$9`).
		WithArgs("org-1", MaxRecordingSessionKindBytes, MaxRecordingActorUserBytes,
			MaxRecordingTraceKeyBytes, MaxRecordingTimeline, testRecordServer,
			before, testRecordingID, 2).
		WillReturnRows(pgxmock.NewRows(recMetaCols).
			AddRow("13500000-0000-4000-8000-000000000000", testRecordServer, "ssh_pty", "", "", "",
				0, nil, nil, before, true))

	got, err := pg.ListRecordings(context.Background(), RecordingListQuery{
		OrgID: "org-1", ServerID: testRecordServer, Limit: 2, Before: before, BeforeID: testRecordingID,
	})
	if err != nil || len(got) != 1 {
		t.Fatalf("ListRecordings cursor=(%v,%v)", got, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestListRecordingsRejectsInvalidPaginationBeforeQuery(t *testing.T) {
	for _, q := range []RecordingListQuery{
		{OrgID: "org-1", BeforeID: testRecordingID},
		{OrgID: "org-1", Before: time.Now(), BeforeID: "bad"},
		{OrgID: "org-1", Before: time.Now(), BeforeID: testRecordingID, Offset: 1},
	} {
		mock, pg := newMock(t)
		got, err := pg.ListRecordings(context.Background(), q)
		if !errors.Is(err, ErrInvalidRecordingResult) || got != nil {
			t.Fatalf("ListRecordings invalid=(%v,%v)", got, err)
		}
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Fatalf("invalid pagination reached DB: %v", err)
		}
	}
}

func TestGetRecordingFound(t *testing.T) {
	mock, pg := newMock(t)

	created := time.Date(2026, 8, 5, 10, 0, 0, 0, time.UTC)
	started := time.Date(2026, 8, 5, 8, 0, 0, 0, time.UTC)
	ended := time.Date(2026, 8, 5, 9, 0, 0, 0, time.UTC)

	// id=$2::uuid AND org_id=$1 命中;timeline JSONB 含两个动作,解码回 []RecordingEvent,
	// EventCount 由 len(Timeline) 回填。
	timeline := []byte(`[{"ts":"2026-08-05T08:00:00Z","kind":"exec","detail":"whoami"},` +
		`{"ts":"2026-08-05T08:00:05Z","kind":"file","detail":"/etc/passwd"}]`)

	mock.ExpectQuery(`FROM session_recordings WHERE id=\$2::uuid AND org_id=\$1`).
		WithArgs("org-1", testRecordingID, MaxRecordingSessionKindBytes, MaxRecordingActorUserBytes,
			MaxRecordingTraceKeyBytes, MaxRecordingTimeline, MaxRecordingTimelineJSONBytes,
			MaxRecordingStorageRefBytes).
		WillReturnRows(pgxmock.NewRows(storedRecCols).
			AddRow(testRecordingID, testRecordServer, "ssh_pty", "root", "1.2.3.4", "trace-1",
				timeline, "", &started, &ended, created, true))

	got, err := pg.GetRecording(context.Background(), "org-1", testRecordingID)
	if err != nil {
		t.Fatalf("GetRecording: %v", err)
	}
	if got.ID != testRecordingID || got.ServerID != testRecordServer || got.SessionKind != "ssh_pty" {
		t.Fatalf("GetRecording meta = %+v", got.RecordingMeta)
	}
	if got.ActorUser != "root" || got.SrcIP != "1.2.3.4" || got.TraceKey != "trace-1" {
		t.Fatalf("GetRecording actor/src/trace = %+v", got.RecordingMeta)
	}
	if len(got.Timeline) != 2 || got.EventCount != 2 {
		t.Fatalf("GetRecording timeline len = %d, event_count = %d, want 2/2", len(got.Timeline), got.EventCount)
	}
	if got.Timeline[0].Kind != "exec" || got.Timeline[0].Detail != "whoami" {
		t.Fatalf("GetRecording timeline[0] = %+v", got.Timeline[0])
	}
	if got.Timeline[1].Kind != "file" || got.Timeline[1].Detail != "/etc/passwd" {
		t.Fatalf("GetRecording timeline[1] = %+v", got.Timeline[1])
	}
	if got.StartedAt == nil || !got.StartedAt.Equal(started) {
		t.Fatalf("GetRecording StartedAt = %v, want %v", got.StartedAt, started)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestGetRecordingEmptyTimeline(t *testing.T) {
	mock, pg := newMock(t)

	created := time.Date(2026, 8, 5, 10, 0, 0, 0, time.UTC)

	// 空时间线("[]"):解码为 nil 时间线,EventCount=0;起止时间 NULL -> nil。
	mock.ExpectQuery(`FROM session_recordings WHERE id=\$2::uuid AND org_id=\$1`).
		WithArgs("org-1", "13500000-0000-4000-8000-000000000009", MaxRecordingSessionKindBytes,
			MaxRecordingActorUserBytes, MaxRecordingTraceKeyBytes, MaxRecordingTimeline,
			MaxRecordingTimelineJSONBytes, MaxRecordingStorageRefBytes).
		WillReturnRows(pgxmock.NewRows(storedRecCols).
			AddRow("13500000-0000-4000-8000-000000000009", testRecordServer, "reverse_shell", "", "", "",
				[]byte(`[]`), "", nil, nil, created, true))

	got, err := pg.GetRecording(context.Background(), "org-1", "13500000-0000-4000-8000-000000000009")
	if err != nil {
		t.Fatalf("GetRecording: %v", err)
	}
	if len(got.Timeline) != 0 || got.EventCount != 0 {
		t.Fatalf("GetRecording empty timeline len = %d, event_count = %d, want 0/0", len(got.Timeline), got.EventCount)
	}
	if got.StartedAt != nil || got.EndedAt != nil {
		t.Fatalf("GetRecording nullable times = %v/%v, want nil/nil", got.StartedAt, got.EndedAt)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestGetRecordingNotFound(t *testing.T) {
	mock, pg := newMock(t)

	// pgx.ErrNoRows(不存在或不属于该 org) => ErrNotFound,让 api 层回 404。
	mock.ExpectQuery(`FROM session_recordings WHERE id=\$2::uuid AND org_id=\$1`).
		WithArgs("org-1", "missing", MaxRecordingSessionKindBytes, MaxRecordingActorUserBytes,
			MaxRecordingTraceKeyBytes, MaxRecordingTimeline, MaxRecordingTimelineJSONBytes,
			MaxRecordingStorageRefBytes).
		WillReturnError(pgx.ErrNoRows)

	_, err := pg.GetRecording(context.Background(), "org-1", "missing")
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetRecording err = %v, want ErrNotFound", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestListRecordingsInvalidSecondRowFailsWholePage(t *testing.T) {
	mock, pg := newMock(t)
	created := time.Date(2026, 8, 17, 10, 0, 0, 0, time.UTC)
	mock.ExpectQuery(`(?s)CASE WHEN octet_length\(session_kind\).*AS fields_ok.*FROM session_recordings`).
		WithArgs("org-1", MaxRecordingSessionKindBytes, MaxRecordingActorUserBytes,
			MaxRecordingTraceKeyBytes, MaxRecordingTimeline, 2, 0).
		WillReturnRows(pgxmock.NewRows(recMetaCols).
			AddRow(testRecordingID, testRecordServer, "ssh_pty", "root", "45.9.148.99", "trace",
				1, nil, nil, created, true).
			AddRow("13500000-0000-4000-8000-000000000004", testRecordServer, "", "", "", "",
				0, nil, nil, created, false))

	got, err := pg.ListRecordings(context.Background(), RecordingListQuery{OrgID: "org-1", Limit: 2})
	if !errors.Is(err, ErrInvalidRecordingResult) || got != nil {
		t.Fatalf("list=(%v,%v), want fixed whole-page failure", got, err)
	}
}

func TestGetRecordingRejectsInvalidProjectionAndTimeline(t *testing.T) {
	created := time.Date(2026, 8, 17, 10, 0, 0, 0, time.UTC)
	args := []any{"org-1", testRecordingID, MaxRecordingSessionKindBytes, MaxRecordingActorUserBytes,
		MaxRecordingTraceKeyBytes, MaxRecordingTimeline, MaxRecordingTimelineJSONBytes,
		MaxRecordingStorageRefBytes}

	t.Run("fields false", func(t *testing.T) {
		mock, pg := newMock(t)
		mock.ExpectQuery(`(?s)jsonb_typeof\(timeline\).*octet_length\(timeline::text\).*AS fields_ok`).
			WithArgs(args...).
			WillReturnRows(pgxmock.NewRows(storedRecCols).
				AddRow(testRecordingID, testRecordServer, "ssh_pty", "", "", "",
					[]byte(`[]`), "", nil, nil, created, false))
		got, err := pg.GetRecording(context.Background(), "org-1", testRecordingID)
		if !errors.Is(err, ErrInvalidRecordingResult) || got.ID != "" {
			t.Fatalf("get=(%+v,%v), want fixed failure", got, err)
		}
	})

	t.Run("unknown event field", func(t *testing.T) {
		mock, pg := newMock(t)
		mock.ExpectQuery(`(?s)jsonb_typeof\(timeline\).*octet_length\(timeline::text\).*AS fields_ok`).
			WithArgs(args...).
			WillReturnRows(pgxmock.NewRows(storedRecCols).
				AddRow(testRecordingID, testRecordServer, "ssh_pty", "", "", "",
					[]byte(`[{"ts":"2026-08-17T10:00:00Z","kind":"exec","extra":"sentinel"}]`),
					"", nil, nil, created, true))
		got, err := pg.GetRecording(context.Background(), "org-1", testRecordingID)
		if !errors.Is(err, ErrInvalidRecordingResult) || got.ID != "" {
			t.Fatalf("get=(%+v,%v), want fixed failure", got, err)
		}
	})
}
