//go:build postgresintegration

package storage

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// M4.510a 的真实 PostgreSQL 证明。daemon 升级与签名配置入队曾在 target CTE 中以冗余的
// NOT EXISTS(活动任务) 预过滤，把“该 Agent 已有活动 daemon/config/maintenance 任务”变成零行
// ErrNotFound（API 404）。删除预过滤后，冲突统一由 0101/0103 插入触发器（跨轨，无约束名固定
// 正文 23505）或本轨部分唯一索引（同轨 23505）给出，并只经 isAgentControlJobConflict 收敛为
// Conflict；吊销、父 Server 吊销/软删除、跨组织、非 Owner 操作者、同版本与非单调修订仍是 NotFound，
// 且其优先级高于冲突（不形成跨租户存在性/状态预言机）。
//
// 夹具与观察只经 owner 池；被测 Store 一律经部署的 API LOGIN 槽，在默认计划模式（同一连接 ≥6 轮）
// 与 force_generic_plan 下各跑一遍（#398）；并发用例使用多个独立连接。

const (
	m4510OrgA     = "45100000-0000-4000-8000-0000000000a0"
	m4510OrgB     = "45100000-0000-4000-8000-0000000000b0"
	m4510OwnerA   = "45100001-0000-4000-8000-0000000000a0"
	m4510AnalystA = "45100002-0000-4000-8000-0000000000a0"
	m4510OwnerB   = "45100001-0000-4000-8000-0000000000b0"

	m4510AgentVersion = "m4510a-v1"
	// m4510ReleaseV1 的版本等于 Agent 当前版本，用于证明“同版本 404”优先于冲突。
	m4510ReleaseV1 = "m4510a-rel-v1"
	m4510ReleaseV2 = "m4510a-rel-v2"
	// 修订号全局唯一，取远离其它集成用例的区段；Low < Block < High。
	m4510ConfigLow   = "m4510a-cfg-low"
	m4510ConfigBlock = "m4510a-cfg-block"
	m4510ConfigHigh  = "m4510a-cfg-high"
	m4510MaintV1     = "m4510a-mrel-v1"
	m4510MaintV2     = "m4510a-mrel-v2"
	m4510Missing     = "m4510a-missing"

	m4510RevisionLow   = int64(5_100_003)
	m4510RevisionBlock = int64(5_100_005)
	m4510RevisionHigh  = int64(5_100_009)
)

var (
	m4510DaemonActive      = []string{"pending", "delivered", "staged", "reconcile_required", "execution_unknown"}
	m4510ConfigActive      = []string{"pending", "delivered", "staged"}
	m4510MaintenanceActive = []string{"pending", "delivered", "staged", "activated", "execution_unknown"}
)

func m4510Digest(label string) string {
	sum := sha256.Sum256([]byte("m4510a-integration:" + label))
	return hex.EncodeToString(sum[:])
}

// m4510Agent 描述一个夹具 Agent：独占一台 Server（agents.server_id UNIQUE），并按序写入三轨任务。
// 每个 Agent 至多持有一个活动任务——否则夹具自身的插入就会被跨轨触发器拒绝。
type m4510Agent struct {
	key, org, agentStatus, serverStatus string
	serverDeleted                       bool
	daemon, config, maintenance         []string
}

type m4510Fixture struct {
	owner  *pgxpool.Pool
	agents map[string]string
}

func m4510Fixtures() []m4510Agent {
	agents := []m4510Agent{
		{key: "clean"},
		// 全部终态：既不阻塞任何轨道，也不改变 from_version（维护 succeeded 使用旧版本发行）。
		{key: "terminal",
			daemon:      []string{"succeeded", "failed", "rolled_back", "cancelled_before_switch"},
			config:      []string{"succeeded", "failed", "rolled_back"},
			maintenance: []string{"succeeded", "failed", "rolled_back"}},
		// 以下 NotFound 对象都带一个活动任务，证明 target 过滤优先于冲突。
		{key: "revoked-agent", agentStatus: "revoked", config: []string{"pending"}},
		{key: "revoked-server", serverStatus: "revoked", maintenance: []string{"pending"}},
		{key: "deleted-server", serverDeleted: true, daemon: []string{"delivered"}},
		{key: "foreign-blocked", org: m4510OrgB, daemon: []string{"pending"}},
		{key: "foreign-clean", org: m4510OrgB},
	}
	for _, status := range m4510DaemonActive {
		agents = append(agents, m4510Agent{key: "daemon-" + status, daemon: []string{status}})
	}
	for _, status := range m4510ConfigActive {
		agents = append(agents, m4510Agent{key: "config-" + status, config: []string{status}})
	}
	for _, status := range m4510MaintenanceActive {
		agents = append(agents, m4510Agent{key: "maint-" + status, maintenance: []string{status}})
	}
	return agents
}

func m4510Cleanup(owner *pgxpool.Pool) {
	c, stop := context.WithTimeout(context.Background(), 15*time.Second)
	defer stop()
	for _, statement := range []string{
		`DELETE FROM audit_logs WHERE org_id IN ($1::uuid,$2::uuid)`,
		`DELETE FROM agent_maintenance_upgrade_jobs WHERE org_id IN ($1::uuid,$2::uuid)`,
		`DELETE FROM agent_config_jobs WHERE org_id IN ($1::uuid,$2::uuid)`,
		`DELETE FROM agent_upgrade_reconciliation_observations WHERE org_id IN ($1::uuid,$2::uuid)`,
		`DELETE FROM agent_upgrade_jobs WHERE org_id IN ($1::uuid,$2::uuid)`,
		`DELETE FROM agents WHERE org_id IN ($1::uuid,$2::uuid)`,
		`DELETE FROM servers WHERE org_id IN ($1::uuid,$2::uuid)`,
		`DELETE FROM users WHERE org_id IN ($1::uuid,$2::uuid)`,
		`DELETE FROM organizations WHERE id IN ($1::uuid,$2::uuid)`,
	} {
		_, _ = owner.Exec(c, statement, m4510OrgA, m4510OrgB)
	}
	_, _ = owner.Exec(c, `DELETE FROM agent_releases WHERE id=ANY($1::text[])`,
		[]string{m4510ReleaseV1, m4510ReleaseV2})
	_, _ = owner.Exec(c, `DELETE FROM agent_config_bundles WHERE id=ANY($1::text[])`,
		[]string{m4510ConfigLow, m4510ConfigBlock, m4510ConfigHigh})
	_, _ = owner.Exec(c, `DELETE FROM agent_maintenance_releases WHERE id=ANY($1::text[])`,
		[]string{m4510MaintV1, m4510MaintV2})
}

func m4510Seed(t *testing.T, ctx context.Context) m4510Fixture {
	t.Helper()
	owner := openD45OwnerPool(t, ctx)
	m4510Cleanup(owner)
	t.Cleanup(func() { m4510Cleanup(owner) })
	signature := strings.Repeat("A", 86)
	d45Exec(t, ctx, owner, `INSERT INTO organizations(id,name) VALUES
	  ($1::uuid,'m4510a-control-a'),($2::uuid,'m4510a-control-b')`, m4510OrgA, m4510OrgB)
	d45Exec(t, ctx, owner, `INSERT INTO users(id,org_id,username,password_hash,role,is_active) VALUES
	  ($1::uuid,$4::uuid,'m4510a-owner-a',$6,'owner',TRUE),
	  ($2::uuid,$4::uuid,'m4510a-analyst-a',$6,'analyst',TRUE),
	  ($3::uuid,$5::uuid,'m4510a-owner-b',$6,'owner',TRUE)`,
		m4510OwnerA, m4510AnalystA, m4510OwnerB, m4510OrgA, m4510OrgB, validUserWriteHash)
	d45Exec(t, ctx, owner, `INSERT INTO agent_releases(id,version,architecture,sha256,size_bytes,signature) VALUES
	  ($1,'m4510a-v1','amd64',$2,1,$5),($3,'m4510a-v2','amd64',$4,1,$5)`,
		m4510ReleaseV1, m4510Digest(m4510ReleaseV1), m4510ReleaseV2, m4510Digest(m4510ReleaseV2), signature)
	d45Exec(t, ctx, owner, `INSERT INTO agent_config_bundles(id,revision,sha256,size_bytes,signature) VALUES
	  ($1,$2,$3,1,$10),($4,$5,$6,1,$10),($7,$8,$9,1,$10)`,
		m4510ConfigLow, m4510RevisionLow, m4510Digest(m4510ConfigLow),
		m4510ConfigBlock, m4510RevisionBlock, m4510Digest(m4510ConfigBlock),
		m4510ConfigHigh, m4510RevisionHigh, m4510Digest(m4510ConfigHigh), signature)
	d45Exec(t, ctx, owner, `INSERT INTO agent_maintenance_releases(id,version,tool,architecture,sha256,size_bytes,signature) VALUES
	  ($1,'m4510a-tool-v1','quarantinekeyctl','amd64',$2,1,$5),($3,'m4510a-tool-v2','quarantinekeyctl','amd64',$4,1,$5)`,
		m4510MaintV1, m4510Digest(m4510MaintV1), m4510MaintV2, m4510Digest(m4510MaintV2), signature)

	ids := make(map[string]string)
	for i, spec := range m4510Fixtures() {
		org, actor := m4510OrgA, m4510OwnerA
		if spec.org == m4510OrgB {
			org, actor = m4510OrgB, m4510OwnerB
		}
		agentStatus, serverStatus := spec.agentStatus, spec.serverStatus
		if agentStatus == "" {
			agentStatus = "offline"
		}
		if serverStatus == "" {
			serverStatus = "offline"
		}
		serverID := fmt.Sprintf("45100020-0000-4000-8000-%012d", i+1)
		agentID := fmt.Sprintf("45100010-0000-4000-8000-%012d", i+1)
		ids[spec.key] = agentID
		d45Exec(t, ctx, owner, `INSERT INTO servers(id,org_id,hostname,status,deleted_at)
		  VALUES ($1::uuid,$2::uuid,$3,$4::agent_status_t,CASE WHEN $5::boolean THEN now() END)`,
			serverID, org, "m4510a-"+spec.key, serverStatus, spec.serverDeleted)
		// Agent 夹具刻意不为 online，不影响任何全库离线扫描计数。
		d45Exec(t, ctx, owner, `INSERT INTO agents(id,server_id,org_id,status,cert_fpr,version)
		  VALUES ($1::uuid,$2::uuid,$3::uuid,$4::agent_status_t,$5,$6)`,
			agentID, serverID, org, agentStatus, m4510Digest("cert:"+spec.key), m4510AgentVersion)
		for _, status := range spec.daemon {
			d45Exec(t, ctx, owner, `INSERT INTO agent_upgrade_jobs
			  (org_id,agent_id,release_id,from_version,target_version,status,requested_by,claim_epoch,completed_at)
			  VALUES ($1::uuid,$2::uuid,$3,'m4510a-v1','m4510a-v2',$4::agent_upgrade_status,$5::uuid,
			    CASE WHEN $4='pending' THEN 0 ELSE 1 END,
			    CASE WHEN $4 IN ('succeeded','failed','rolled_back','cancelled_before_switch') THEN now() END)`,
				org, agentID, m4510ReleaseV2, status, actor)
		}
		for _, status := range spec.config {
			d45Exec(t, ctx, owner, `INSERT INTO agent_config_jobs
			  (org_id,agent_id,config_id,from_revision,target_revision,status,requested_by,claim_epoch,completed_at)
			  VALUES ($1::uuid,$2::uuid,$3,0,$4,$5::agent_config_status,$6::uuid,
			    CASE WHEN $5='pending' THEN 0 ELSE 1 END,
			    CASE WHEN $5 IN ('succeeded','failed','rolled_back') THEN now() END)`,
				org, agentID, m4510ConfigBlock, m4510RevisionBlock, status, actor)
		}
		for _, status := range spec.maintenance {
			release, target := m4510MaintV2, "m4510a-tool-v2"
			if status == "succeeded" {
				release, target = m4510MaintV1, "m4510a-tool-v1"
			}
			d45Exec(t, ctx, owner, `INSERT INTO agent_maintenance_upgrade_jobs
			  (org_id,agent_id,release_id,from_version,target_version,status,requested_by,completed_at)
			  VALUES ($1::uuid,$2::uuid,$3,'unknown',$4,$5::agent_maintenance_upgrade_status,$6::uuid,
			    CASE WHEN $5 IN ('succeeded','failed','rolled_back','execution_unknown') THEN now() END)`,
				org, agentID, release, target, status, actor)
		}
	}
	return m4510Fixture{owner: owner, agents: ids}
}

// m4510Facts 是两组织三轨任务与审计的行数快照；任何冲突/NotFound 都必须零写入。
func m4510Facts(t *testing.T, ctx context.Context, owner *pgxpool.Pool) [4]int {
	t.Helper()
	var facts [4]int
	if err := owner.QueryRow(ctx, `SELECT
	  (SELECT count(*) FROM agent_upgrade_jobs WHERE org_id IN ($1::uuid,$2::uuid)),
	  (SELECT count(*) FROM agent_config_jobs WHERE org_id IN ($1::uuid,$2::uuid)),
	  (SELECT count(*) FROM agent_maintenance_upgrade_jobs WHERE org_id IN ($1::uuid,$2::uuid)),
	  (SELECT count(*) FROM audit_logs WHERE org_id IN ($1::uuid,$2::uuid))`, m4510OrgA, m4510OrgB).
		Scan(&facts[0], &facts[1], &facts[2], &facts[3]); err != nil {
		t.Fatalf("read control-job facts: %v", err)
	}
	return facts
}

// m4510Discard 删除一次成功入队的任务及其 requested 审计，使下一次断言回到基线。
func m4510Discard(t *testing.T, ctx context.Context, owner *pgxpool.Pool, table, jobID string) {
	t.Helper()
	d45Exec(t, ctx, owner, `DELETE FROM audit_logs WHERE target_id=$1 AND org_id IN ($2::uuid,$3::uuid)`,
		jobID, m4510OrgA, m4510OrgB)
	d45Exec(t, ctx, owner, `DELETE FROM `+table+` WHERE id=$1::uuid`, jobID)
}

type m4510Enqueuer struct {
	store *Postgres
	ctx   context.Context
}

func (e m4510Enqueuer) upgrade(agentID, releaseID, actor string) (AgentUpgradeJob, error) {
	return e.store.EnqueueAgentUpgrade(e.ctx, AgentUpgradeRequest{
		OrgID: m4510OrgA, AgentID: agentID, ReleaseID: releaseID, ActorUserID: actor,
	})
}

func (e m4510Enqueuer) config(agentID, configID, actor string) (AgentConfigJob, error) {
	return e.store.EnqueueAgentConfig(e.ctx, AgentConfigRequest{
		OrgID: m4510OrgA, AgentID: agentID, ConfigID: configID, ActorUserID: actor,
	})
}

func (e m4510Enqueuer) maintenance(agentID, releaseID, actor string) (MaintenanceUpgradeJob, error) {
	return e.store.EnqueueMaintenanceUpgrade(e.ctx, MaintenanceUpgradeRequest{
		OrgID: m4510OrgA, AgentID: agentID, ReleaseID: releaseID, ActorUserID: actor,
	})
}

// call 统一三轨调用并丢弃成功值；成功调用在矩阵中不应出现（成功路径另行断言并清理）。
func (e m4510Enqueuer) call(track, agentID, ref, actor string) (string, error) {
	switch track {
	case "upgrade":
		job, err := e.upgrade(agentID, ref, actor)
		return job.ID, err
	case "config":
		job, err := e.config(agentID, ref, actor)
		return job.ID, err
	default:
		job, err := e.maintenance(agentID, ref, actor)
		return job.ID, err
	}
}

type m4510Attempt struct {
	label, track, agent, ref, actor string
	want                            error
}

func m4510ConflictMatrix() []m4510Attempt {
	var matrix []m4510Attempt
	add := func(label, track, agent, ref, actor string, want error) {
		matrix = append(matrix, m4510Attempt{label: label, track: track, agent: agent, ref: ref, actor: actor, want: want})
	}
	for _, status := range m4510DaemonActive {
		agent := "daemon-" + status
		// 修复前 pending/delivered/staged 为 404（预过滤），reconcile_required/execution_unknown 已为 409。
		add("config while daemon "+status, "config", agent, m4510ConfigHigh, m4510OwnerA, ErrAgentConfigConflict)
		add("daemon while daemon "+status, "upgrade", agent, m4510ReleaseV2, m4510OwnerA, ErrAgentUpgradeConflict)
		add("maintenance while daemon "+status, "maintenance", agent, m4510MaintV2, m4510OwnerA, ErrMaintenanceUpgradeConflict)
	}
	for _, status := range m4510ConfigActive {
		agent := "config-" + status
		// 修复前两者均为 404（预过滤）。
		add("daemon while config "+status, "upgrade", agent, m4510ReleaseV2, m4510OwnerA, ErrAgentUpgradeConflict)
		add("higher config while config "+status, "config", agent, m4510ConfigHigh, m4510OwnerA, ErrAgentConfigConflict)
		add("maintenance while config "+status, "maintenance", agent, m4510MaintV2, m4510OwnerA, ErrMaintenanceUpgradeConflict)
		// 请求自身无效时仍为 404，且优先于冲突：非单调修订与同版本发行。
		add("non-monotonic config while config "+status, "config", agent, m4510ConfigLow, m4510OwnerA, ErrNotFound)
		add("same-revision config while config "+status, "config", agent, m4510ConfigBlock, m4510OwnerA, ErrNotFound)
		add("same-version daemon while config "+status, "upgrade", agent, m4510ReleaseV1, m4510OwnerA, ErrNotFound)
	}
	for _, status := range m4510MaintenanceActive {
		agent := "maint-" + status
		add("daemon while maintenance "+status, "upgrade", agent, m4510ReleaseV2, m4510OwnerA, ErrAgentUpgradeConflict)
		add("config while maintenance "+status, "config", agent, m4510ConfigHigh, m4510OwnerA, ErrAgentConfigConflict)
		add("maintenance while maintenance "+status, "maintenance", agent, m4510MaintV2, m4510OwnerA, ErrMaintenanceUpgradeConflict)
	}
	// 操作者不再是同组织 active Owner：即使目标持有活动任务也只能 404。
	add("analyst daemon on active config", "upgrade", "config-pending", m4510ReleaseV2, m4510AnalystA, ErrNotFound)
	add("analyst config on active daemon", "config", "daemon-pending", m4510ConfigHigh, m4510AnalystA, ErrNotFound)
	add("analyst maintenance on active daemon", "maintenance", "daemon-pending", m4510MaintV2, m4510AnalystA, ErrNotFound)
	// 吊销 Agent、父 Server 吊销/软删除、跨组织（含持有活动任务者）：三轨全部 404，不泄露活动状态。
	for _, agent := range []string{"revoked-agent", "revoked-server", "deleted-server", "foreign-blocked", "foreign-clean"} {
		add("daemon on "+agent, "upgrade", agent, m4510ReleaseV2, m4510OwnerA, ErrNotFound)
		add("config on "+agent, "config", agent, m4510ConfigHigh, m4510OwnerA, ErrNotFound)
		add("maintenance on "+agent, "maintenance", agent, m4510MaintV2, m4510OwnerA, ErrNotFound)
	}
	add("unknown release", "upgrade", "clean", m4510Missing, m4510OwnerA, ErrNotFound)
	add("unknown config", "config", "clean", m4510Missing, m4510OwnerA, ErrNotFound)
	return matrix
}

// TestControlJobEnqueueConflictIntegration 经 API LOGIN 槽证明：任一轨道已有活动任务时，
// daemon 升级/签名配置/维护入队一律返回各自 Conflict 且零写入；无活动任务（含全部终态历史）
// 时正常入队；新建的活动任务立即阻断其它轨道；NotFound 语义与优先级保持不变。
func TestControlJobEnqueueConflictIntegration(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	fixture := m4510Seed(t, ctx)
	owner, agents := fixture.owner, fixture.agents
	matrix := m4510ConflictMatrix()

	for _, mode := range integrationPlanModes {
		t.Run(mode, func(t *testing.T) {
			e := m4510Enqueuer{store: NewWithPool(openServiceIntegrationPool(t, ctx, apiIntegrationService, mode), nil), ctx: ctx}
			baseline := m4510Facts(t, ctx, owner)
			// 同一连接连续 7 轮，跨过默认模式下第 6 次执行的通用计划切换点。
			for round := range 7 {
				for _, attempt := range matrix {
					id, err := e.call(attempt.track, agents[attempt.agent], attempt.ref, attempt.actor)
					if !errors.Is(err, attempt.want) || id != "" {
						t.Fatalf("round %d %s: id=%q err=%v, want %v", round, attempt.label, id, err, attempt.want)
					}
				}
				if got := m4510Facts(t, ctx, owner); got != baseline {
					t.Fatalf("round %d: conflict/not-found attempts wrote rows: got %v baseline %v", round, got, baseline)
				}

				// 无活动任务 → 正常入队；刚建的活动任务立即阻断其它轨道（修复前此处配置入队为 404）。
				clean := agents["clean"]
				upgradeJob, err := e.upgrade(clean, m4510ReleaseV2, m4510OwnerA)
				if err != nil || upgradeJob.AgentID != clean || upgradeJob.Status != "pending" || upgradeJob.ClaimEpoch != 0 {
					t.Fatalf("round %d clean daemon enqueue=(%+v,%v)", round, upgradeJob, err)
				}
				if _, err := e.config(clean, m4510ConfigHigh, m4510OwnerA); !errors.Is(err, ErrAgentConfigConflict) {
					t.Fatalf("round %d config after fresh daemon job err=%v, want ErrAgentConfigConflict", round, err)
				}
				if _, err := e.upgrade(clean, m4510ReleaseV2, m4510OwnerA); !errors.Is(err, ErrAgentUpgradeConflict) {
					t.Fatalf("round %d second daemon err=%v, want ErrAgentUpgradeConflict", round, err)
				}
				if _, err := e.maintenance(clean, m4510MaintV2, m4510OwnerA); !errors.Is(err, ErrMaintenanceUpgradeConflict) {
					t.Fatalf("round %d maintenance after fresh daemon job err=%v", round, err)
				}
				m4510Discard(t, ctx, owner, "agent_upgrade_jobs", upgradeJob.ID)

				configJob, err := e.config(clean, m4510ConfigHigh, m4510OwnerA)
				if err != nil || configJob.AgentID != clean || configJob.Status != "pending" ||
					configJob.Bundle.Revision != m4510RevisionHigh || configJob.FromRevision != 0 {
					t.Fatalf("round %d clean config enqueue=(%+v,%v)", round, configJob, err)
				}
				// M4.506a 探针原样：已有活动 config 时入队 daemon 升级，修复前为 404。
				if _, err := e.upgrade(clean, m4510ReleaseV2, m4510OwnerA); !errors.Is(err, ErrAgentUpgradeConflict) {
					t.Fatalf("round %d daemon after fresh config job err=%v, want ErrAgentUpgradeConflict", round, err)
				}
				m4510Discard(t, ctx, owner, "agent_config_jobs", configJob.ID)

				// 全部终态历史不阻塞任何轨道；from_version/from_revision 仍取自终态事实。
				terminal := agents["terminal"]
				upgradeJob, err = e.upgrade(terminal, m4510ReleaseV2, m4510OwnerA)
				if err != nil || upgradeJob.AgentID != terminal || upgradeJob.FromVersion != m4510AgentVersion {
					t.Fatalf("round %d terminal daemon enqueue=(%+v,%v)", round, upgradeJob, err)
				}
				m4510Discard(t, ctx, owner, "agent_upgrade_jobs", upgradeJob.ID)
				configJob, err = e.config(terminal, m4510ConfigHigh, m4510OwnerA)
				if err != nil || configJob.AgentID != terminal || configJob.FromRevision != m4510RevisionBlock {
					t.Fatalf("round %d terminal config enqueue=(%+v,%v)", round, configJob, err)
				}
				m4510Discard(t, ctx, owner, "agent_config_jobs", configJob.ID)
				maintJob, err := e.maintenance(terminal, m4510MaintV2, m4510OwnerA)
				if err != nil || maintJob.AgentID != terminal || maintJob.FromVersion != "m4510a-tool-v1" {
					t.Fatalf("round %d terminal maintenance enqueue=(%+v,%v)", round, maintJob, err)
				}
				m4510Discard(t, ctx, owner, "agent_maintenance_upgrade_jobs", maintJob.ID)

				if got := m4510Facts(t, ctx, owner); got != baseline {
					t.Fatalf("round %d: facts after discarding successes got %v baseline %v", round, got, baseline)
				}
			}
		})
	}
}

// TestControlJobEnqueueConcurrentConflictIntegration 以多个独立 API 槽连接对同一空闲 Agent
// 并发混合入队 daemon 升级、签名配置与维护 CLI：每轮恰有一个成功，其余全部是各自的 Conflict
// 哨兵，不出现 23505 以外的错误（死锁、锁超时或未分类的唯一冲突）。应用侧 advisory 锁与触发器内
// 同键锁把同一 Agent 的入队串行化，后来者的语句快照必然看到已提交的活动任务。
//
// 每轮只有一个配置请求：同一修订的第二个配置请求在赢家提交后已不满足“严格大于全部历史修订”，
// 按既有单调性语义得到 ErrNotFound（同修订用例见矩阵），不属于互斥冲突。
func TestControlJobEnqueueConcurrentConflictIntegration(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	fixture := m4510Seed(t, ctx)
	owner, clean := fixture.owner, fixture.agents["clean"]

	const workers = 6
	for _, mode := range integrationPlanModes {
		t.Run(mode, func(t *testing.T) {
			enqueuers := make([]m4510Enqueuer, workers)
			for i := range enqueuers {
				enqueuers[i] = m4510Enqueuer{
					store: NewWithPool(openServiceIntegrationPool(t, ctx, apiIntegrationService, mode), nil), ctx: ctx,
				}
			}
			baseline := m4510Facts(t, ctx, owner)
			wins := make(map[string]int)
			for round := range 8 {
				type outcome struct {
					track, id string
					err       error
				}
				results := make(chan outcome, workers)
				start := make(chan struct{})
				var wg sync.WaitGroup
				for i, e := range enqueuers {
					track, ref := "upgrade", m4510ReleaseV2
					switch {
					case i == round%workers:
						track, ref = "config", m4510ConfigHigh
					case i%2 == 1:
						track, ref = "maintenance", m4510MaintV2
					}
					wg.Add(1)
					go func(e m4510Enqueuer, track, ref string) {
						defer wg.Done()
						<-start
						id, err := e.call(track, clean, ref, m4510OwnerA)
						results <- outcome{track: track, id: id, err: err}
					}(e, track, ref)
				}
				close(start)
				wg.Wait()
				close(results)

				var winners []outcome
				for result := range results {
					want := map[string]error{
						"upgrade": ErrAgentUpgradeConflict, "config": ErrAgentConfigConflict,
						"maintenance": ErrMaintenanceUpgradeConflict,
					}[result.track]
					switch {
					case result.err == nil && result.id != "":
						winners = append(winners, result)
					case errors.Is(result.err, want) && result.id == "":
					default:
						t.Fatalf("round %d %s: id=%q err=%v, want success or %v only", round, result.track, result.id, result.err, want)
					}
				}
				if len(winners) != 1 {
					t.Fatalf("round %d winners=%+v, want exactly one", round, winners)
				}
				table := map[string]string{
					"upgrade": "agent_upgrade_jobs", "config": "agent_config_jobs",
					"maintenance": "agent_maintenance_upgrade_jobs",
				}[winners[0].track]
				m4510Discard(t, ctx, owner, table, winners[0].id)
				wins[winners[0].track]++
				if got := m4510Facts(t, ctx, owner); got != baseline {
					t.Fatalf("round %d facts=%v baseline=%v", round, got, baseline)
				}
			}
			t.Logf("winning tracks over 8 rounds: %v", wins)
		})
	}
}
