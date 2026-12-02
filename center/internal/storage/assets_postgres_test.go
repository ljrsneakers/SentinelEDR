package storage

// assets_postgres.go 的单元测试。复用 postgres_test.go 里的 newMock(同包),用 pgxmock
// 断言 SQL 形状、参数与行扫描,无需真实数据库。

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/pashagolub/pgxmock/v4"
)

// serverRowCols 是 ListServers/GetServer 投影的列名(顺序须与 serverColumns 一致)。
var serverRowCols = []string{
	"id", "hostname", "primary_ip", "os", "os_version", "panel",
	"risk_score", "status", "last_seen_at", "created_at", "agent_count", "fields_ok",
}

const (
	assetTestServer1 = "11111111-1111-4111-8111-111111111111"
	assetTestServer2 = "22222222-2222-4222-8222-222222222222"
	assetTestAgent1  = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	assetTestAgent2  = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
)

var agentRowCols = []string{
	"id", "server_id", "hostname", "version", "status", "lifecycle_version",
	"last_heartbeat", "enrolled_at", "revoked_at", "created_at", "fields_ok",
}

func TestListServersStatusFilter(t *testing.T) {
	mock, pg := newMock(t)

	created := time.Date(2026, 8, 5, 8, 0, 0, 0, time.UTC)
	seen := time.Date(2026, 8, 5, 9, 30, 0, 0, time.UTC)

	// 断言:动态 WHERE 携带 status 的 ANY(...) 过滤,且带 ORDER/LIMIT/OFFSET。
	pattern := `FROM servers s WHERE s.org_id=\$1 AND s.deleted_at IS NULL ` +
		`AND s.status = ANY\(\$2::agent_status_t\[\]\).*` +
		`ORDER BY s.created_at DESC, s.id DESC LIMIT \$3 OFFSET \$4`

	mock.ExpectQuery(pattern).
		WithArgs("org-1", []string{"online"}, DefaultAssetLimit, 0).
		WillReturnRows(pgxmock.NewRows(serverRowCols).
			// last_seen_at 非空 -> *time.Time 字段。pgxmock 的反射赋值要求指针目标
			// 收到指针值(它不像真实 pgx 会自动取址),故传 &seen 而非 seen。
			AddRow(assetTestServer1, "web01", "10.0.0.1", "ubuntu", "22.04", "baota",
				42, "online", &seen, created, int64(1), true).
			// last_seen_at 为 NULL -> 字段保持 nil。
			AddRow(assetTestServer2, "db01", "", "", "", "",
				0, "offline", nil, created.Add(-time.Minute), int64(0), true))

	got, err := pg.ListServers(context.Background(), AssetQuery{
		OrgID:  "org-1",
		Status: []string{"online"},
	})
	if err != nil {
		t.Fatalf("ListServers: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d servers, want 2", len(got))
	}
	if got[0].ID != assetTestServer1 || got[0].PrimaryIP != "10.0.0.1" || got[0].RiskScore != 42 {
		t.Fatalf("servers[0] = %+v", got[0])
	}
	if got[0].AgentCount != 1 {
		t.Fatalf("servers[0].AgentCount = %d, want 1", got[0].AgentCount)
	}
	if got[0].LastSeenAt == nil || !got[0].LastSeenAt.Equal(seen) {
		t.Fatalf("servers[0].LastSeenAt = %v, want %v", got[0].LastSeenAt, seen)
	}
	// NULL last_seen_at 必须扫成 nil 指针,而非零值时间。
	if got[1].LastSeenAt != nil {
		t.Fatalf("servers[1].LastSeenAt = %v, want nil", got[1].LastSeenAt)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestListServersNoFilter(t *testing.T) {
	mock, pg := newMock(t)

	// 无 status 过滤时,占位符收缩为 $1(org)、$2(limit)、$3(offset)。
	// Limit=0 -> DefaultAssetLimit;Offset<0 -> 0。
	pattern := `FROM servers s WHERE s.org_id=\$1 AND s.deleted_at IS NULL ` +
		`ORDER BY s.created_at DESC, s.id DESC LIMIT \$2 OFFSET \$3`

	mock.ExpectQuery(pattern).
		WithArgs("org-1", DefaultAssetLimit, 0).
		WillReturnRows(pgxmock.NewRows(serverRowCols))

	got, err := pg.ListServers(context.Background(), AssetQuery{OrgID: "org-1", Offset: -5})
	if err != nil {
		t.Fatalf("ListServers: %v", err)
	}
	if got == nil {
		t.Fatal("ListServers returned nil, want empty non-nil slice")
	}
	if len(got) != 0 {
		t.Fatalf("got %d servers, want 0", len(got))
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestListServersRejectsInvalidProjectedRow(t *testing.T) {
	mock, pg := newMock(t)
	created := time.Date(2026, 8, 5, 7, 0, 0, 0, time.UTC)
	pattern := `(?s)SELECT .*CASE WHEN octet_length\(s\.hostname\).*fields_ok.*` +
		`FROM servers s WHERE s\.org_id=\$1.*LIMIT \$2 OFFSET \$3`
	mock.ExpectQuery(pattern).
		WithArgs("org-1", DefaultAssetLimit, 0).
		WillReturnRows(pgxmock.NewRows(serverRowCols).
			AddRow(assetTestServer1, "web01", "", "", "", "", 0, "online", nil, created, int64(0), true).
			AddRow(assetTestServer2, "", "", "", "", "", 0, "online", nil, created, int64(0), false))

	got, err := pg.ListServers(context.Background(), AssetQuery{OrgID: "org-1"})
	if !errors.Is(err, ErrInvalidAssetResult) || got != nil {
		t.Fatalf("ListServers = %#v, %v, want nil/ErrInvalidAssetResult", got, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestListServersLocksAgentOrganizationLineageProjection(t *testing.T) {
	mock, pg := newMock(t)
	pattern := `(?s)SELECT .*count\(\*\) FROM agents a WHERE a\.server_id=s\.id AND a\.org_id=s\.org_id.*` +
		`NOT EXISTS \(\s*SELECT 1 FROM agents a\s*WHERE a\.server_id=s\.id AND a\.org_id<>s\.org_id\s*\).*` +
		`FROM servers s WHERE s\.org_id=\$1.*LIMIT \$2 OFFSET \$3`
	mock.ExpectQuery(pattern).
		WithArgs("org-1", DefaultAssetLimit, 0).
		WillReturnRows(pgxmock.NewRows(serverRowCols))

	got, err := pg.ListServers(context.Background(), AssetQuery{OrgID: "org-1"})
	if err != nil || got == nil {
		t.Fatalf("ListServers = %#v, %v, want empty non-nil result", got, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestGetServerFound(t *testing.T) {
	mock, pg := newMock(t)

	created := time.Date(2026, 8, 5, 10, 0, 0, 0, time.UTC)
	mock.ExpectQuery(`FROM servers s WHERE s.id=\$2 AND s.org_id=\$1 AND s.deleted_at IS NULL`).
		WithArgs("org-1", assetTestServer1).
		WillReturnRows(pgxmock.NewRows(serverRowCols).
			// 第一个是可空的 last_seen_at(*time.Time,传指针),第二个是 created_at
			// (time.Time 值,原样即可)。
			AddRow(assetTestServer1, "web01", "10.0.0.1", "ubuntu", "22.04", "baota",
				42, "online", &created, created, int64(1), true))

	got, err := pg.GetServer(context.Background(), "org-1", assetTestServer1)
	if err != nil {
		t.Fatalf("GetServer: %v", err)
	}
	if got.ID != assetTestServer1 || got.Hostname != "web01" || got.AgentCount != 1 {
		t.Fatalf("GetServer = %+v", got)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestGetServerNotFound(t *testing.T) {
	mock, pg := newMock(t)

	mock.ExpectQuery(`FROM servers s WHERE s.id=\$2`).
		WithArgs("org-1", "missing").
		WillReturnError(pgx.ErrNoRows)

	_, err := pg.GetServer(context.Background(), "org-1", "missing")
	if err != ErrNotFound {
		t.Fatalf("GetServer err = %v, want ErrNotFound", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestGetServerRejectsImpossibleAgentCount(t *testing.T) {
	mock, pg := newMock(t)
	created := time.Date(2026, 8, 5, 10, 0, 0, 0, time.UTC)
	mock.ExpectQuery(`FROM servers s WHERE s.id=\$2`).
		WithArgs("org-1", assetTestServer1).
		WillReturnRows(pgxmock.NewRows(serverRowCols).
			AddRow(assetTestServer1, "web01", "", "", "", "", 0, "online", nil, created, int64(2), true))

	_, err := pg.GetServer(context.Background(), "org-1", assetTestServer1)
	if !errors.Is(err, ErrInvalidAssetResult) {
		t.Fatalf("GetServer error = %v, want ErrInvalidAssetResult", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestListAgents(t *testing.T) {
	mock, pg := newMock(t)

	created := time.Date(2026, 8, 5, 7, 0, 0, 0, time.UTC)
	beat := time.Date(2026, 8, 5, 11, 0, 0, 0, time.UTC)
	enrolled := time.Date(2026, 8, 5, 8, 0, 0, 0, time.UTC)

	pattern := `FROM agents a JOIN servers s ON s.id=a.server_id WHERE a.org_id=\$1 ` +
		`AND s.deleted_at IS NULL AND a.status = ANY\(\$2::agent_status_t\[\]\).*` +
		`ORDER BY a.created_at DESC, a.id DESC LIMIT \$3 OFFSET \$4`

	mock.ExpectQuery(pattern).
		WithArgs("org-1", []string{"online"}, 10, 5).
		WillReturnRows(pgxmock.NewRows(agentRowCols).
			// last_heartbeat/enrolled_at 是 *time.Time,传指针以适配 pgxmock 反射赋值。
			AddRow(assetTestAgent1, assetTestServer1, "web01", "v1.2.3", "online", int64(1), &beat, &enrolled, nil, created, true).
			// 未上报过心跳且未入册:两个可空时间列均为 NULL -> nil。
			AddRow(assetTestAgent2, assetTestServer2, "db01", "", "enrolling", int64(1), nil, nil, nil, created.Add(-time.Minute), true))

	got, err := pg.ListAgents(context.Background(), AssetQuery{
		OrgID:  "org-1",
		Status: []string{"online"},
		Limit:  10,
		Offset: 5,
	})
	if err != nil {
		t.Fatalf("ListAgents: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d agents, want 2", len(got))
	}
	if got[0].ID != assetTestAgent1 || got[0].Hostname != "web01" || got[0].Version != "v1.2.3" {
		t.Fatalf("agents[0] = %+v", got[0])
	}
	if got[0].LastHeartbeat == nil || !got[0].LastHeartbeat.Equal(beat) {
		t.Fatalf("agents[0].LastHeartbeat = %v, want %v", got[0].LastHeartbeat, beat)
	}
	if got[1].LastHeartbeat != nil || got[1].EnrolledAt != nil {
		t.Fatalf("agents[1] nullable times = %v/%v, want nil/nil",
			got[1].LastHeartbeat, got[1].EnrolledAt)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestGetAgentFound(t *testing.T) {
	mock, pg := newMock(t)
	created := time.Date(2026, 8, 5, 7, 0, 0, 0, time.UTC)
	beat := created.Add(4 * time.Hour)
	enrolled := created.Add(time.Hour)

	mock.ExpectQuery(`FROM agents a JOIN servers s ON s.id=a.server_id WHERE a.id=\$2 AND a.org_id=\$1 AND s.deleted_at IS NULL`).
		WithArgs("org-1", assetTestAgent1).
		WillReturnRows(pgxmock.NewRows(agentRowCols).
			AddRow(assetTestAgent1, assetTestServer1, "web01", "v1.2.3", "online", int64(1), &beat, &enrolled, nil, created, true))

	got, err := pg.GetAgent(context.Background(), "org-1", assetTestAgent1)
	if err != nil {
		t.Fatalf("GetAgent: %v", err)
	}
	if got.ID != assetTestAgent1 || got.ServerID != assetTestServer1 || got.Hostname != "web01" || got.LifecycleVersion != 1 {
		t.Fatalf("GetAgent = %+v", got)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestGetAgentNotFound(t *testing.T) {
	mock, pg := newMock(t)
	mock.ExpectQuery(`FROM agents a JOIN servers s ON s.id=a.server_id WHERE a.id=\$2`).
		WithArgs("org-1", assetTestAgent1).
		WillReturnError(pgx.ErrNoRows)

	_, err := pg.GetAgent(context.Background(), "org-1", assetTestAgent1)
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetAgent error = %v, want ErrNotFound", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestGetAgentRejectsCrossOrganizationParentProjection(t *testing.T) {
	mock, pg := newMock(t)
	created := time.Date(2026, 8, 5, 7, 0, 0, 0, time.UTC)
	mock.ExpectQuery(`(?s)SELECT .*s.org_id=a.org_id.*FROM agents a JOIN servers s.*WHERE a.id=\$2`).
		WithArgs("org-1", assetTestAgent1).
		WillReturnRows(pgxmock.NewRows(agentRowCols).
			AddRow(assetTestAgent1, assetTestServer1, "", "v1", "online", int64(1), nil, nil, nil, created, false))

	_, err := pg.GetAgent(context.Background(), "org-1", assetTestAgent1)
	if !errors.Is(err, ErrInvalidAssetResult) {
		t.Fatalf("GetAgent error = %v, want ErrInvalidAssetResult", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestListAgentsServerFilter(t *testing.T) {
	mock, pg := newMock(t)

	created := time.Date(2026, 8, 5, 10, 0, 0, 0, time.UTC)

	// 仅 server_id 过滤(无 status):占位符收缩为 $1(org)、$2(server_id)、
	// $3(limit)、$4(offset)。s.deleted_at IS NULL 是无参谓词,不占位,故编号不变。
	// server_id 谓词无 ::uuid,类型由 a.server_id 对比语境推断(与 GetServer 的 s.id=$N
	// 同构)。Limit=0 -> DefaultAssetLimit。
	pattern := `FROM agents a JOIN servers s ON s.id=a.server_id WHERE a.org_id=\$1 ` +
		`AND s.deleted_at IS NULL AND a.server_id = \$2.*ORDER BY a.created_at DESC, a.id DESC LIMIT \$3 OFFSET \$4`

	mock.ExpectQuery(pattern).
		WithArgs("org-1", assetTestServer1, DefaultAssetLimit, 0).
		WillReturnRows(pgxmock.NewRows(agentRowCols).
			AddRow(assetTestAgent1, assetTestServer1, "web01", "v1.2.3", "online", int64(1), nil, nil, nil, created, true))

	got, err := pg.ListAgents(context.Background(), AssetQuery{
		OrgID:    "org-1",
		ServerID: assetTestServer1,
	})
	if err != nil {
		t.Fatalf("ListAgents: %v", err)
	}
	if len(got) != 1 || got[0].ServerID != assetTestServer1 {
		t.Fatalf("got %+v, want 1 agent scoped to test server", got)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestListAgentsRejectsInvalidProjectedRow(t *testing.T) {
	mock, pg := newMock(t)
	created := time.Date(2026, 8, 5, 10, 0, 0, 0, time.UTC)
	pattern := `(?s)SELECT .*octet_length\(s\.hostname\).*fields_ok.*` +
		`FROM agents a JOIN servers s.*LIMIT \$2 OFFSET \$3`
	mock.ExpectQuery(pattern).
		WithArgs("org-1", DefaultAssetLimit, 0).
		WillReturnRows(pgxmock.NewRows(agentRowCols).
			AddRow(assetTestAgent1, assetTestServer1, "", "", "online", int64(1), nil, nil, nil, created, false))

	got, err := pg.ListAgents(context.Background(), AssetQuery{OrgID: "org-1"})
	if !errors.Is(err, ErrInvalidAssetResult) || got != nil {
		t.Fatalf("ListAgents = %#v, %v, want nil/ErrInvalidAssetResult", got, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestListAgentsRejectsCrossOrganizationParentProjection(t *testing.T) {
	mock, pg := newMock(t)
	created := time.Date(2026, 8, 19, 10, 0, 0, 0, time.UTC)
	pattern := `(?s)SELECT .*CASE WHEN s\.org_id=a\.org_id.*THEN s\.hostname ELSE ''.*` +
		`\(s\.org_id=a\.org_id.*AS fields_ok.*FROM agents a JOIN servers s.*LIMIT \$2 OFFSET \$3`
	mock.ExpectQuery(pattern).
		WithArgs("org-1", DefaultAssetLimit, 0).
		WillReturnRows(pgxmock.NewRows(agentRowCols).
			AddRow(assetTestAgent1, assetTestServer1, "", "v1.2.3", "online", int64(1), nil, nil, nil, created, false))

	got, err := pg.ListAgents(context.Background(), AssetQuery{OrgID: "org-1"})
	if !errors.Is(err, ErrInvalidAssetResult) || got != nil {
		t.Fatalf("ListAgents = %#v, %v, want nil/ErrInvalidAssetResult", got, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestAssetListsCompositeCursor(t *testing.T) {
	before := time.Date(2026, 8, 18, 8, 0, 0, 123456000, time.UTC)

	t.Run("servers", func(t *testing.T) {
		mock, pg := newMock(t)
		pattern := `AND s.status = ANY\(\$2::agent_status_t\[\]\) ` +
			`AND \(s.created_at < \$3 OR \(s.created_at = \$3 AND s.id < \$4::uuid\)\) ` +
			`ORDER BY s.created_at DESC, s.id DESC LIMIT \$5`
		mock.ExpectQuery(pattern).
			WithArgs("org-1", []string{"online"}, before, assetTestServer2, 2).
			WillReturnRows(pgxmock.NewRows(serverRowCols))

		got, err := pg.ListServers(context.Background(), AssetQuery{
			OrgID: "org-1", Status: []string{"online"}, Limit: 2,
			Before: before, BeforeID: assetTestServer2,
		})
		if err != nil || got == nil {
			t.Fatalf("ListServers = %#v, %v", got, err)
		}
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Fatalf("unmet expectations: %v", err)
		}
	})

	t.Run("agents", func(t *testing.T) {
		mock, pg := newMock(t)
		pattern := `AND a.server_id = \$2 ` +
			`AND \(a.created_at < \$3 OR \(a.created_at = \$3 AND a.id < \$4::uuid\)\) ` +
			`ORDER BY a.created_at DESC, a.id DESC LIMIT \$5`
		mock.ExpectQuery(pattern).
			WithArgs("org-1", assetTestServer1, before, assetTestAgent2, 2).
			WillReturnRows(pgxmock.NewRows(agentRowCols))

		got, err := pg.ListAgents(context.Background(), AssetQuery{
			OrgID: "org-1", ServerID: assetTestServer1, Limit: 2,
			Before: before, BeforeID: assetTestAgent2,
		})
		if err != nil || got == nil {
			t.Fatalf("ListAgents = %#v, %v", got, err)
		}
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Fatalf("unmet expectations: %v", err)
		}
	})
}

func TestAssetListsRejectInvalidPaginationBeforeSQL(t *testing.T) {
	tests := []AssetQuery{
		{OrgID: "org-1", BeforeID: assetTestServer1},
		{OrgID: "org-1", Before: time.Now(), BeforeID: "bad-id"},
		{OrgID: "org-1", Before: time.Now(), BeforeID: assetTestServer1, Offset: 1},
	}
	for i, q := range tests {
		mock, pg := newMock(t)
		if got, err := pg.ListServers(context.Background(), q); got != nil || !errors.Is(err, ErrInvalidAssetResult) {
			t.Fatalf("case %d ListServers = %#v, %v", i, got, err)
		}
		if got, err := pg.ListAgents(context.Background(), q); got != nil || !errors.Is(err, ErrInvalidAssetResult) {
			t.Fatalf("case %d ListAgents = %#v, %v", i, got, err)
		}
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Fatalf("case %d unexpectedly touched SQL: %v", i, err)
		}
	}
}

func TestUpdateHeartbeat(t *testing.T) {
	mock, pg := newMock(t)
	fingerprint := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

	// CTE 形状:先更新 agent(status 仅从 offline/enrolling 提升,故用 CASE),再经
	// RETURNING server_id 联接刷新父服务器的 last_seen_at 并同样 CASE 提升状态。
	// (?s) 让 . 跨行匹配;外层 UPDATE servers 命中 1 行 => 成功。
	pattern := `(?s)WITH beat AS.*UPDATE agents.*status = CASE.*guard.org_id = agents.org_id.*` +
		`RETURNING server_id, org_id.*UPDATE servers s.*last_seen_at = now\(\).*` +
		`WHERE s.id = beat.server_id.*s.org_id = beat.org_id`
	mock.ExpectExec(pattern).
		WithArgs("a1", "v2.0.0", fingerprint).
		WillReturnResult(pgxmock.NewResult("UPDATE", 1))

	if err := pg.UpdateHeartbeat(context.Background(), "a1", "v2.0.0", fingerprint); err != nil {
		t.Fatalf("UpdateHeartbeat: %v", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestUpdateHeartbeatNotFound(t *testing.T) {
	mock, pg := newMock(t)
	fingerprint := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

	// 空 version -> nullStr 传 nil;agent 不存在 => CTE 无返回、外层 UPDATE servers 命中
	// 0 行 => ErrNotFound(供 ingest 回落入册)。
	mock.ExpectExec(`(?s)UPDATE agents.*UPDATE servers s`).
		WithArgs("ghost", nil, fingerprint).
		WillReturnResult(pgxmock.NewResult("UPDATE", 0))
	mock.ExpectQuery("SELECT a.status::text.*FROM agents a.*LEFT JOIN servers s").
		WithArgs("ghost").
		WillReturnError(pgx.ErrNoRows)

	err := pg.UpdateHeartbeat(context.Background(), "ghost", "", fingerprint)
	if err != ErrNotFound {
		t.Fatalf("UpdateHeartbeat err = %v, want ErrNotFound", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestUpdateHeartbeatRevokedNeverFallsIntoSelfHeal(t *testing.T) {
	mock, pg := newMock(t)
	fingerprint := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	mock.ExpectExec(`(?s)UPDATE agents.*status <> 'revoked'.*cert_fpr = \$3.*UPDATE servers s`).
		WithArgs("revoked-agent", "v1", fingerprint).
		WillReturnResult(pgxmock.NewResult("UPDATE", 0))
	mock.ExpectQuery("SELECT a.status::text.*FROM agents a.*LEFT JOIN servers s").
		WithArgs("revoked-agent").
		WillReturnRows(pgxmock.NewRows([]string{"agent_status", "server_status", "cert_fpr", "deleted", "same_org"}).
			AddRow("revoked", "online", fingerprint, false, true))

	err := pg.UpdateHeartbeat(context.Background(), "revoked-agent", "v1", fingerprint)
	if !errors.Is(err, ErrAgentUnauthorized) {
		t.Fatalf("UpdateHeartbeat error = %v, want ErrAgentUnauthorized", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestUpdateHeartbeatRejectsCrossTenantParentServer(t *testing.T) {
	mock, pg := newMock(t)
	fingerprint := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	mock.ExpectExec(`(?s)UPDATE agents.*guard.org_id = agents.org_id.*UPDATE servers s.*s.org_id = beat.org_id`).
		WithArgs("cross-org-agent", "v1", fingerprint).
		WillReturnResult(pgxmock.NewResult("UPDATE", 0))
	mock.ExpectQuery("SELECT a.status::text.*FROM agents a.*LEFT JOIN servers s").
		WithArgs("cross-org-agent").
		WillReturnRows(pgxmock.NewRows([]string{"agent_status", "server_status", "cert_fpr", "deleted", "same_org"}).
			AddRow("online", "online", fingerprint, false, false))

	err := pg.UpdateHeartbeat(context.Background(), "cross-org-agent", "v1", fingerprint)
	if !errors.Is(err, ErrAgentUnauthorized) {
		t.Fatalf("UpdateHeartbeat error = %v, want ErrAgentUnauthorized", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}
