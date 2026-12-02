<script setup lang="ts">
// 服务器详情视图（/servers/:id）。
// 职责：聚合单台服务器的资产信息、关联探针、最新告警与攻击链态势，供只读研判。
// 数据来源（center 只读接口，一次 Promise.all 拉取）：
//   getServer(id)              —— 资产主体（404 会抛错，交由 AsyncState 展示）
//   listFindings({server_id})  —— 该服务器的告警（键集分页，取 items）
//   listChains({server_id})    —— 该服务器的攻击链（偏移分页，取 items）
//   listAgents({server_id})    —— 该服务器的探针（服务端按 server_id 过滤，避免全局
//                                 窗口截断漏掉本机探针）；客户端再按归属兜底一次。
// center 无统计端点，本视图所有数字均由上述列表客户端派生。
import { computed, onMounted } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { getServer, listAgents, listChains, listFindings } from '@/api'
import type { Agent, Chain, Finding, Server } from '@/api'
import { useAsync } from '@/composables/useAsync'
import { useAuthStore } from '@/stores/auth'
import { formatDateTime, formatRelative, shortId } from '@/utils/format'
import type { Column } from '@/components/table'
import StatCard from '@/components/StatCard.vue'
import SeverityBadge from '@/components/SeverityBadge.vue'
import StatusBadge from '@/components/StatusBadge.vue'
import AsyncState from '@/components/AsyncState.vue'
import DataTable from '@/components/DataTable.vue'
import ResponseActionBar from '@/components/ResponseActionBar.vue'
import BatchResponseBar from '@/components/BatchResponseBar.vue'

const route = useRoute()
const router = useRouter()
const auth = useAuthStore()

// 路由参数：目标服务器 id。
const id = route.params.id as string

// 单台服务器探针的拉取上限（服务端已按 server_id 过滤，200 远超单机探针数）。
const AGENT_WINDOW = 200
// 告警 / 攻击链的拉取上限。
const LIST_LIMIT = 50

interface Detail {
  server: Server
  findings: Finding[]
  chains: Chain[]
  agents: Agent[]
}

const { data, loading, error, reload } = useAsync<Detail>(async () => {
  const [server, findings, chains, agents] = await Promise.all([
    getServer(id),
    listFindings({ server_id: id, limit: LIST_LIMIT }),
    listChains({ server_id: id, limit: LIST_LIMIT }),
    listAgents({ server_id: id, limit: AGENT_WINDOW }),
  ])
  return {
    server,
    findings: findings.items,
    chains: chains.items,
    // 服务端已按 server_id 过滤；客户端再兜底一次，兼容后端未部署过滤时的旧行为。
    // Center 回传规范小写 UUID，路由参数可能是大写，比较前统一小写。表格保留已吊销
    // 探针作为历史事实，但它们绝不会成为下发目标（见 targetAgent）。
    agents: agents.items.filter((a) => a.server_id.toLowerCase() === id.toLowerCase()),
  }
})

onMounted(reload)

// ---- 派生数据 ----

const server = computed(() => data.value?.server ?? null)
const findings = computed(() => data.value?.findings ?? [])
const chains = computed(() => data.value?.chains ?? [])
const agents = computed(() => data.value?.agents ?? [])

// 在线探针数。
const onlineAgentCount = computed(() => agents.value.filter((a) => a.status === 'online').length)
// 待处理告警数（status === 'open'）。
const openCount = computed(() => findings.value.filter((f) => f.status === 'open').length)
// 活跃攻击链数（未进入终态 resolved / false_positive）。
const activeChainCount = computed(
  () => chains.value.filter((c) => c.status !== 'resolved' && c.status !== 'false_positive').length,
)

// 风险评分分段：>=70 严重、>=40 高、否则默认（对齐 Dashboard 的 band 写法）。
const riskTone = computed<'critical' | 'high' | 'default'>(() => {
  const r = server.value?.risk_score ?? 0
  return r >= 70 ? 'critical' : r >= 40 ? 'high' : 'default'
})
const riskSub = computed(() => {
  const r = server.value?.risk_score ?? 0
  return r >= 70 ? '高风险资产' : r >= 40 ? '需关注' : '风险较低'
})
// 待处理告警的强调色：有未处置时高亮。
const openTone = computed<'high' | 'default'>(() => (openCount.value > 0 ? 'high' : 'default'))

// 操作系统展示：os 与 os_version 拼接，均缺省则回退破折号。
const osText = computed(() => {
  const s = server.value
  if (!s) return '—'
  return [s.os, s.os_version].filter(Boolean).join(' ') || '—'
})

// ---- 响应处置（手动封禁/解封）----

// 处置权限：analyst 及以上（与 center RequireRole(RoleAnalyst) 对齐）。前端门禁仅为
// UX 便利，服务端才是最终裁决——viewer 即便伪造请求也会被 center 以 403 拒绝。
const RESPOND_ROLES = new Set(['analyst', 'admin', 'owner'])
const canRespond = computed(() => RESPOND_ROLES.has(auth.role))

// 下发目标探针：命令按 per-agent 投递，优先在线探针，否则退回第一个未吊销探针；
// 已吊销探针是永久墓碑，Center 会拒绝为其入队，故绝不选作目标；无则不可下发。
const targetAgent = computed<Agent | null>(() => {
  const list = agents.value.filter((a) => a.status !== 'revoked')
  return list.find((a) => a.status === 'online') ?? list[0] ?? null
})

// 该服务器攻击链中出现过的攻击源 IP（去重、非空），作为一键处置候选目标。
const attackerIps = computed<string[]>(() => {
  const seen = new Set<string>()
  for (const c of chains.value) {
    const ip = c.src_ip?.trim()
    if (ip) seen.add(ip)
  }
  return [...seen]
})

// 攻击链综合评分分段（对齐 ChainsView）。
function band(score: number): 'high' | 'mid' | 'low' {
  if (score >= 70) return 'high'
  if (score >= 40) return 'mid'
  return 'low'
}

function goChain(item: Chain) {
  router.push({ name: 'chain-detail', params: { id: item.id } })
}

function goAgent(item: Agent) {
  router.push({ name: 'agent-detail', params: { id: item.id } })
}

// ---- 各区块列定义 ----

const agentCols: Column<Agent>[] = [
  { key: 'hostname', label: '主机名' },
  { key: 'version', label: '版本', width: '120px', mono: true },
  { key: 'status', label: '状态', width: '110px' },
  { key: 'last_heartbeat', label: '最近心跳', width: '140px', align: 'right' },
  { key: 'enrolled_at', label: '注册时间', width: '160px', align: 'right' },
]

const findingCols: Column<Finding>[] = [
  { key: 'severity', label: '严重度', width: '96px' },
  { key: 'title', label: '标题' },
  { key: 'status', label: '状态', width: '110px' },
  { key: 'created_at', label: '发现时间', width: '150px', align: 'right' },
]

const chainCols: Column<Chain>[] = [
  { key: 'severity', label: '严重度', width: '96px' },
  { key: 'title', label: '攻击链' },
  { key: 'stage', label: '阶段', width: '130px' },
  { key: 'total_score', label: '综合评分', width: '110px', align: 'center' },
  { key: 'status', label: '状态', width: '110px' },
  { key: 'last_at', label: '最近活动', width: '140px', align: 'right' },
]
</script>

<template>
  <div class="page">
    <div class="page-head">
      <div class="head-left">
        <RouterLink to="/servers" class="back-link">← 返回资产列表</RouterLink>
        <div class="title-row">
          <span class="page-title truncate">{{ server?.hostname ?? '服务器详情' }}</span>
          <StatusBadge v-if="server" kind="agent" :status="server.status" />
        </div>
        <div class="page-subtitle">
          资产 <span class="mono">{{ shortId(id) }}</span> 的探针、告警与攻击链态势
        </div>
      </div>
      <button class="btn btn-sm" type="button" :disabled="loading" @click="reload">刷新</button>
    </div>

    <AsyncState :loading="loading && !data" :error="error" @retry="reload">
      <template v-if="server">
        <!-- KPI 行 -->
        <div class="grid kpis">
          <StatCard
            label="风险评分"
            :value="server.risk_score"
            :tone="riskTone"
            :sub="riskSub"
            :loading="loading"
          />
          <StatCard
            label="探针在线/总数"
            :value="`${onlineAgentCount}/${agents.length}`"
            tone="good"
            sub="近期上报窗口"
            :loading="loading"
          />
          <StatCard
            label="待处理告警"
            :value="openCount"
            :tone="openTone"
            sub="状态为待处理"
            :loading="loading"
          />
          <StatCard
            label="活跃攻击链"
            :value="activeChainCount"
            tone="accent"
            sub="未处置的攻击链"
            :loading="loading"
          />
        </div>

        <!-- 资产信息卡 -->
        <section class="card meta-card">
          <div class="card-header">
            <span class="card-title">资产信息</span>
          </div>
          <div class="card-pad meta-grid">
            <div class="meta-item">
              <span class="meta-k">资产 ID</span>
              <span class="meta-v mono">{{ server.id }}</span>
            </div>
            <div class="meta-item">
              <span class="meta-k">主 IP</span>
              <span class="meta-v mono">{{ server.primary_ip ?? '—' }}</span>
            </div>
            <div class="meta-item">
              <span class="meta-k">操作系统</span>
              <span class="meta-v">{{ osText }}</span>
            </div>
            <div class="meta-item">
              <span class="meta-k">管理面板</span>
              <span class="meta-v">{{ server.panel ?? '—' }}</span>
            </div>
            <div class="meta-item">
              <span class="meta-k">探针数量</span>
              <span class="meta-v">{{ server.agent_count }}</span>
            </div>
            <div class="meta-item">
              <span class="meta-k">站点清册</span>
              <RouterLink class="meta-v" :to="{ name: 'sites', query: { server_id: server.id } }">
                查看该服务器站点 →
              </RouterLink>
            </div>
            <div class="meta-item">
              <span class="meta-k">原始事件</span>
              <RouterLink class="meta-v" :to="{ name: 'events', query: { server_id: server.id } }">
                查看该服务器事件 →
              </RouterLink>
            </div>
            <div class="meta-item">
              <span class="meta-k">创建时间</span>
              <span class="meta-v">{{ formatDateTime(server.created_at) }}</span>
            </div>
            <div class="meta-item">
              <span class="meta-k">最近上报</span>
              <span class="meta-v" :title="formatDateTime(server.last_seen_at)">
                {{ formatRelative(server.last_seen_at) }}
              </span>
            </div>
          </div>
        </section>

        <!-- 响应处置（手动封禁/解封）：仅 analyst 及以上可见，服务端二次鉴权。 -->
        <section v-if="canRespond" class="card respond-card">
          <div class="card-header">
            <span class="card-title">响应处置</span>
            <span class="faint">手动封禁 / 解封攻击源 · 指令经探针心跳下发并本地执行</span>
          </div>
          <div class="card-pad">
            <template v-if="targetAgent">
              <p class="respond-target muted">
                下发目标探针：
                <span class="mono">{{ targetAgent.hostname || shortId(targetAgent.id) }}</span>
                <StatusBadge kind="agent" :status="targetAgent.status" />
              </p>

              <!-- 一键批量封禁：仅当来源 IP 多于一个时出现，复用 blockIp 逐条入队。 -->
              <div v-if="attackerIps.length > 1" class="respond-batch">
                <span class="respond-batch-label muted"
                  >共 {{ attackerIps.length }} 个来源 IP，可一键全部封禁</span
                >
                <BatchResponseBar :agent-id="targetAgent.id" :ips="attackerIps" />
              </div>

              <div v-if="attackerIps.length" class="respond-list">
                <div v-for="ip in attackerIps" :key="ip" class="respond-row">
                  <span class="respond-ip mono">{{ ip }}</span>
                  <ResponseActionBar :agent-id="targetAgent.id" :ip="ip" />
                </div>
              </div>
              <div v-else class="mini-empty muted">
                暂无攻击链源 IP;可在攻击链详情中对具体来源执行处置
              </div>
            </template>
            <div v-else class="mini-empty muted">无可下发的探针，暂不能执行处置</div>
          </div>
        </section>

        <div class="grid sections">
          <!-- 探针 -->
          <section class="card" data-agent-section>
            <div class="card-header">
              <span class="card-title">探针</span>
              <span class="faint">近期上报窗口 · 共 {{ agents.length }}</span>
            </div>
            <DataTable
              v-if="agents.length"
              :columns="agentCols"
              :rows="agents"
              :row-key="(a) => a.id"
              clickable
              @row-click="goAgent"
            >
              <template #cell-status="{ item }">
                <StatusBadge kind="agent" :status="item.status" />
              </template>
              <template #cell-last_heartbeat="{ item }">
                <span :title="formatDateTime(item.last_heartbeat)">{{
                  formatRelative(item.last_heartbeat)
                }}</span>
              </template>
              <template #cell-enrolled_at="{ item }">
                {{ formatDateTime(item.enrolled_at) }}
              </template>
            </DataTable>
            <div v-else class="mini-empty muted">该窗口内未发现关联探针</div>
          </section>

          <!-- 最新告警 -->
          <section class="card" data-finding-section>
            <div class="card-header">
              <span class="card-title">最新告警</span>
              <span class="faint">近 {{ findings.length }} 条</span>
            </div>
            <DataTable
              v-if="findings.length"
              :columns="findingCols"
              :rows="findings"
              :row-key="(f) => f.id"
            >
              <template #cell-severity="{ item }">
                <SeverityBadge :severity="item.severity" />
              </template>
              <template #cell-title="{ item }">
                <span class="cell-title truncate" :title="item.title">{{ item.title }}</span>
              </template>
              <template #cell-status="{ item }">
                <StatusBadge kind="finding" :status="item.status" />
              </template>
              <template #cell-created_at="{ item }">
                <span :title="formatDateTime(item.created_at)">{{
                  formatRelative(item.created_at)
                }}</span>
              </template>
            </DataTable>
            <div v-else class="mini-empty muted">该服务器近期无告警</div>
          </section>

          <!-- 攻击链 -->
          <section class="card" data-chain-section>
            <div class="card-header">
              <span class="card-title">攻击链</span>
              <span class="faint">近 {{ chains.length }} 条 · 点击查看溯源</span>
            </div>
            <DataTable
              v-if="chains.length"
              :columns="chainCols"
              :rows="chains"
              :row-key="(c) => c.id"
              clickable
              @row-click="goChain"
            >
              <template #cell-severity="{ item }">
                <SeverityBadge :severity="item.severity" />
              </template>
              <template #cell-title="{ item }">
                <span class="cell-title truncate" :title="item.title || '未命名攻击链'">
                  {{ item.title || '未命名攻击链' }}
                </span>
              </template>
              <template #cell-total_score="{ item }">
                <span class="score-pill" :data-band="band(item.total_score)">{{
                  item.total_score
                }}</span>
              </template>
              <template #cell-status="{ item }">
                <StatusBadge kind="chain" :status="item.status" />
              </template>
              <template #cell-last_at="{ item }">
                <span :title="formatDateTime(item.last_at)">{{
                  formatRelative(item.last_at)
                }}</span>
              </template>
            </DataTable>
            <div v-else class="mini-empty muted">该服务器近期无攻击链</div>
          </section>
        </div>
      </template>
    </AsyncState>
  </div>
</template>

<style scoped>
/* 页头左侧不撑破布局，长主机名可截断。 */
.head-left {
  min-width: 0;
}
.back-link {
  font-size: var(--fs-sm);
}
.title-row {
  display: flex;
  align-items: center;
  gap: var(--sp-3);
  margin-top: var(--sp-2);
  flex-wrap: wrap;
}
.title-row .page-title {
  max-width: 520px;
}

/* KPI 行：四列，窄屏折两列（对齐 DashboardView）。 */
.kpis {
  grid-template-columns: repeat(4, 1fr);
  margin-bottom: var(--sp-5);
}
@media (max-width: 1100px) {
  .kpis {
    grid-template-columns: repeat(2, 1fr);
  }
}

/* 资产信息卡：键值对自适应网格。 */
.meta-card {
  margin-bottom: var(--sp-5);
}
.meta-grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(220px, 1fr));
  gap: var(--sp-4) var(--sp-5);
}
.meta-item {
  display: flex;
  flex-direction: column;
  gap: 2px;
  min-width: 0;
}
.meta-k {
  font-size: var(--fs-xs);
  color: var(--c-text-faint);
  text-transform: uppercase;
  letter-spacing: 0.04em;
}
.meta-v {
  font-size: var(--fs-md);
  color: var(--c-text);
  word-break: break-all;
}

/* 响应处置卡：与资产信息卡同样的下间距，攻击源逐行排列。 */
.respond-card {
  margin-bottom: var(--sp-5);
}
.respond-target {
  display: flex;
  align-items: center;
  gap: var(--sp-2);
  font-size: var(--fs-sm);
  margin: 0 0 var(--sp-4);
  flex-wrap: wrap;
}
/* 批量封禁行：说明文案与一键操作条分列两端，与逐条列表以分隔线区隔。 */
.respond-batch {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: var(--sp-4);
  margin-bottom: var(--sp-4);
  padding-bottom: var(--sp-4);
  border-bottom: 1px solid var(--c-border);
  flex-wrap: wrap;
}
.respond-batch-label {
  font-size: var(--fs-sm);
}
.respond-list {
  display: flex;
  flex-direction: column;
  gap: var(--sp-3);
}
.respond-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: var(--sp-4);
  padding: var(--sp-3) var(--sp-4);
  background: var(--c-surface-2);
  border: 1px solid var(--c-border);
  border-radius: var(--r-md);
  flex-wrap: wrap;
}
.respond-ip {
  font-size: var(--fs-md);
}

/* 三个区块纵向堆叠。 */
.sections {
  grid-template-columns: 1fr;
}

/* 表内长标题截断，完整值见 title 悬浮。 */
.cell-title {
  display: block;
  max-width: 360px;
}

/* 区块空态提示。 */
.mini-empty {
  padding: var(--sp-6);
  text-align: center;
  font-size: var(--fs-md);
}

/* 攻击链综合评分徽标：分段底色对齐 ChainsView / DashboardView。 */
.score-pill {
  display: inline-grid;
  place-items: center;
  min-width: 40px;
  padding: 2px var(--sp-2);
  border-radius: var(--r-md);
  font-weight: 700;
  font-variant-numeric: tabular-nums;
  color: var(--c-text-muted);
  background: var(--c-surface-2);
}
.score-pill[data-band='high'] {
  color: var(--c-critical);
  background: var(--c-critical-soft);
}
.score-pill[data-band='mid'] {
  color: var(--c-high);
  background: var(--c-high-soft);
}
.score-pill[data-band='low'] {
  color: var(--c-text-muted);
}
</style>
