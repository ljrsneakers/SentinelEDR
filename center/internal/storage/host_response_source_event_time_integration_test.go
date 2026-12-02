//go:build postgresintegration

package storage

// M4.515a：以部署的 API LOGIN 槽证明 M4.514a 来源事件时间查询的租户/谱系语义。
//
// GetHostResponseSourceEventTime 只读 api_event_assets（API 无 events 基础表 SELECT）。夹具由
// bootstrap owner 写入：同组织同 Server 的目标事件、同组织另一 Server 的事件、另一组织的
// 事件，以及利用 events 分区主键 (id,created_at) 写入的同一 id 两行。被测查询在 auto（同一
// 连接连续 ≥6 次，越过前 5 次定制计划）与 force_generic_plan 两种模式下必须：恰好命中一行
// 时返回精确的分区时间；跨组织、跨 Server、外组织事件 ID、未知 ID 一律 ErrNotFound（不形成
// 存在性预言机）；同 id 多行以 LIMIT 2 失败关闭。

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

const (
	m4515aITOrgA    = "51500000-0000-4000-8000-0000000001a1"
	m4515aITOrgB    = "51500000-0000-4000-8000-0000000001b1"
	m4515aITServerA = "51500000-0000-4000-8000-0000000001a2"
	m4515aITServerC = "51500000-0000-4000-8000-0000000001a3"
	m4515aITServerB = "51500000-0000-4000-8000-0000000001b2"
	// 显式 id 远离 identity 序列，避免与其它用例冲突。
	m4515aITDuplicateID = int64(9_515_000_000_001)
)

func TestHostResponseSourceEventTimeAPISlotIntegration(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	owner, _ := openDefenseDepthPools(t, ctx)

	cleanup := func() {
		c, stop := context.WithTimeout(context.Background(), 20*time.Second)
		defer stop()
		for _, statement := range []string{
			`DELETE FROM events WHERE org_id IN ($1::uuid,$2::uuid)`,
			`DELETE FROM servers WHERE org_id IN ($1::uuid,$2::uuid)`,
			`DELETE FROM organizations WHERE id IN ($1::uuid,$2::uuid)`,
		} {
			_, _ = owner.Exec(c, statement, m4515aITOrgA, m4515aITOrgB)
		}
	}
	cleanup()
	t.Cleanup(cleanup)
	for _, seed := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO organizations(id,name) VALUES ($1::uuid,'m4515a-a'),($2::uuid,'m4515a-b')`,
			[]any{m4515aITOrgA, m4515aITOrgB}},
		{`INSERT INTO servers(id,org_id,hostname,status) VALUES
		    ($1::uuid,$2::uuid,'m4515a-a1','offline'),
		    ($3::uuid,$2::uuid,'m4515a-a2','offline'),
		    ($4::uuid,$5::uuid,'m4515a-b1','offline')`,
			[]any{m4515aITServerA, m4515aITOrgA, m4515aITServerC, m4515aITServerB, m4515aITOrgB}},
	} {
		if _, err := owner.Exec(ctx, seed.sql, seed.args...); err != nil {
			t.Fatalf("seed fixture: %v", err)
		}
	}
	insert := func(org, server string, at time.Time) int64 {
		t.Helper()
		var id int64
		if err := owner.QueryRow(ctx, `INSERT INTO events(org_id,server_id,type,data,created_at)
			VALUES ($1::uuid,$2::uuid,'process'::event_type_t,
			        '{"title":"m4515a","severity":"high","score":80}'::jsonb,$3) RETURNING id`,
			org, server, at).Scan(&id); err != nil {
			t.Fatalf("insert event: %v", err)
		}
		return id
	}
	targetAt := time.Date(2026, 10, 13, 9, 0, 0, 123456000, time.UTC)
	target := insert(m4515aITOrgA, m4515aITServerA, targetAt)
	otherServer := insert(m4515aITOrgA, m4515aITServerC, targetAt.Add(time.Second))
	otherOrg := insert(m4515aITOrgB, m4515aITServerB, targetAt.Add(2*time.Second))
	for _, at := range []time.Time{targetAt.Add(time.Hour), targetAt.Add(2 * time.Hour)} {
		if _, err := owner.Exec(ctx, `INSERT INTO events(id,org_id,server_id,type,data,created_at)
			OVERRIDING SYSTEM VALUE
			VALUES ($1,$2::uuid,$3::uuid,'process'::event_type_t,
			        '{"title":"m4515a-dup","severity":"high","score":80}'::jsonb,$4)`,
			m4515aITDuplicateID, m4515aITOrgA, m4515aITServerA, at); err != nil {
			t.Fatalf("insert duplicate-id event: %v", err)
		}
	}
	var unknown int64
	if err := owner.QueryRow(ctx, `SELECT COALESCE(max(id),0)+1000 FROM events`).Scan(&unknown); err != nil {
		t.Fatalf("pick unknown id: %v", err)
	}

	cases := []struct {
		name          string
		org, server   string
		event         int64
		wantAt        time.Time
		wantNotFound  bool
		wantDuplicate bool
	}{
		{name: "exact", org: m4515aITOrgA, server: m4515aITServerA, event: target, wantAt: targetAt},
		{name: "cross-org-same-server", org: m4515aITOrgB, server: m4515aITServerA, event: target, wantNotFound: true},
		{name: "cross-server-same-org", org: m4515aITOrgA, server: m4515aITServerC, event: target, wantNotFound: true},
		{name: "foreign-org-event-id", org: m4515aITOrgA, server: m4515aITServerA, event: otherOrg, wantNotFound: true},
		{name: "foreign-org-own-server", org: m4515aITOrgB, server: m4515aITServerB, event: target, wantNotFound: true},
		{name: "sibling-server-event", org: m4515aITOrgA, server: m4515aITServerA, event: otherServer, wantNotFound: true},
		{name: "unknown-id", org: m4515aITOrgA, server: m4515aITServerA, event: unknown, wantNotFound: true},
		{name: "duplicate-id", org: m4515aITOrgA, server: m4515aITServerA, event: m4515aITDuplicateID, wantDuplicate: true},
		// 对照：各自正确的组织/Server 仍可精确读出，证明上面的 NotFound 来自谓词而非夹具缺失。
		{name: "sibling-server-own-scope", org: m4515aITOrgA, server: m4515aITServerC, event: otherServer,
			wantAt: targetAt.Add(time.Second)},
		{name: "foreign-org-own-scope", org: m4515aITOrgB, server: m4515aITServerB, event: otherOrg,
			wantAt: targetAt.Add(2 * time.Second)},
	}
	for _, mode := range integrationPlanModes {
		t.Run(mode, func(t *testing.T) {
			store := NewWithPool(openServiceIntegrationPool(t, ctx, apiIntegrationService, mode), nil)
			for round := 0; round < 7; round++ {
				for _, tc := range cases {
					got, err := store.GetHostResponseSourceEventTime(ctx, tc.org, tc.server, tc.event)
					switch {
					case tc.wantDuplicate:
						if !errors.Is(err, ErrInvalidHostResponse) || errors.Is(err, ErrNotFound) {
							t.Fatalf("round %d %s: (%v,%v), want fail-closed ErrInvalidHostResponse", round, tc.name, got, err)
						}
					case tc.wantNotFound:
						if !errors.Is(err, ErrNotFound) {
							t.Fatalf("round %d %s: (%v,%v), want ErrNotFound", round, tc.name, got, err)
						}
					default:
						if err != nil || !got.Equal(tc.wantAt) || got.Location() != time.UTC ||
							!ValidHostResponseSourceEventTime(got) {
							t.Fatalf("round %d %s: (%v,%v), want %v UTC", round, tc.name, got, err, tc.wantAt)
						}
					}
					if err != nil && strings.Contains(err.Error(), "42501") {
						t.Fatalf("round %d %s: API 槽缺权限：%v", round, tc.name, err)
					}
				}
			}
		})
	}
}
