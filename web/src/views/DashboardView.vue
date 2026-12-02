<script setup lang="ts">
// Console overview. Capped pages remain previews; the two queue totals come from
// a separate JWT-scoped exact workload endpoint and never fall back to page length.
import { computed, onMounted } from 'vue'
import { useRouter } from 'vue-router'
import { getFindingWorkload, listAgents, listChains, listFindings, listServers } from '@/api'
import type { Agent, Chain, Finding, FindingWorkload, Server } from '@/api'
import { useAsync } from '@/composables/useAsync'
import { severityLabels, severityOrder } from '@/utils/labels'
import { formatRelative, shortId } from '@/utils/format'
import { bucketByDay } from '@/utils/charts'
import StatCard from '@/components/StatCard.vue'
import SeverityBadge from '@/components/SeverityBadge.vue'
import StatusBadge from '@/components/StatusBadge.vue'
import AsyncState from '@/components/AsyncState.vue'
import ChartDonut from '@/components/charts/ChartDonut.vue'
import ChartTrend from '@/components/charts/ChartTrend.vue'

const router = useRouter()

// Recent window sizes: capped pages, computed client-side. Kept modest so the
// dashboard stays a couple of cheap requests.
const FINDINGS_WINDOW = 100
const ASSET_WINDOW = 200
const MY_FINDINGS_WINDOW = 8
const UNASSIGNED_FINDINGS_WINDOW = 8

interface Overview {
  findings: Finding[]
  servers: Server[]
  agents: Agent[]
  chains: Chain[]
}

const { data, loading, error, reload } = useAsync<Overview>(async () => {
  const [findings, servers, agents, chains] = await Promise.all([
    listFindings({ limit: FINDINGS_WINDOW }),
    listServers({ limit: ASSET_WINDOW }),
    listAgents({ limit: ASSET_WINDOW }),
    listChains({ limit: FINDINGS_WINDOW }),
  ])
  return {
    findings: findings.items,
    servers: servers.items,
    agents: agents.items,
    chains: chains.items,
  }
})

// 个人队列独立加载：它失败时只降级自己的卡片，不能让共享Promise.all拖垮总览。
const {
  data: myFindingsData,
  loading: myFindingsLoading,
  error: myFindingsError,
  reload: reloadMyFindings,
} = useAsync<Finding[]>(async () => {
  const page = await listFindings({
    assignee: 'me',
    status: ['open', 'investigating', 'contained'],
    limit: MY_FINDINGS_WINDOW,
  })
  return page.items
})

// 精确总量独立于两张8条预览卡；统计失败时必须明确显示不可用，不能拿page.length冒充。
const {
  data: workloadData,
  loading: workloadLoading,
  error: workloadError,
  reload: reloadWorkload,
} = useAsync<FindingWorkload>(() => getFindingWorkload())

// 未分配队列同样独立加载：这是团队漏接风险的近期预览，不是总量、未读数或 SLA。
const {
  data: unassignedFindingsData,
  loading: unassignedFindingsLoading,
  error: unassignedFindingsError,
  reload: reloadUnassignedFindings,
} = useAsync<Finding[]>(async () => {
  const page = await listFindings({
    assignee: 'unassigned',
    status: ['open', 'investigating', 'contained'],
    limit: UNASSIGNED_FINDINGS_WINDOW,
  })
  return page.items
})

function reloadAll(): void {
  void reload()
  void reloadMyFindings()
  void reloadUnassignedFindings()
  void reloadWorkload()
}

onMounted(reloadAll)

// ---- derived KPIs ----

const findings = computed(() => data.value?.findings ?? [])
const servers = computed(() => data.value?.servers ?? [])
const agents = computed(() => data.value?.agents ?? [])
const chains = computed(() => data.value?.chains ?? [])
const myFindings = computed(() => myFindingsData.value ?? [])
const unassignedFindings = computed(() => unassignedFindingsData.value ?? [])

const openFindings = computed(() => findings.value.filter((f) => f.status === 'open'))
const criticalOpen = computed(
  () => openFindings.value.filter((f) => f.severity === 'critical').length,
)
const highOpen = computed(() => openFindings.value.filter((f) => f.severity === 'high').length)

const onlineServers = computed(() => servers.value.filter((s) => s.status === 'online').length)
const onlineAgents = computed(() => agents.value.filter((a) => a.status === 'online').length)

// Active chains = not yet terminal (resolved / false_positive).
const activeChains = computed(
  () => chains.value.filter((c) => c.status !== 'resolved' && c.status !== 'false_positive').length,
)

// Severity histogram over the recent findings window (all statuses).
const severityHistogram = computed(() => {
  const counts: Record<string, number> = {}
  for (const sev of severityOrder) counts[sev] = 0
  for (const f of findings.value) counts[f.severity] = (counts[f.severity] ?? 0) + 1
  return severityOrder.map((sev) => ({
    sev,
    label: severityLabels[sev],
    count: counts[sev],
  }))
})

// Donut segments from the same histogram — token-driven colors via `sev`.
const donutSegments = computed(() =>
  severityHistogram.value.map((s) => ({ key: s.sev, label: s.label, value: s.count, sev: s.sev })),
)

// Findings-per-day over the last 14 days, bucketed client-side from created_at.
// `Date.now()` is read here (not inside the pure helper) so the trend stays
// deterministic to test at the helper level.
const trendPoints = computed(() =>
  bucketByDay(
    findings.value.map((f) => f.created_at),
    { days: 14, nowMs: Date.now() },
  ).map((b) => ({ label: b.label, value: b.value })),
)

// Latest 8 alerts for the preview table.
const recentFindings = computed(() => findings.value.slice(0, 8))

// Top 6 servers by risk score (desc), only those with any risk.
const riskyServers = computed(() =>
  [...servers.value]
    .filter((s) => s.risk_score > 0)
    .sort((a, b) => b.risk_score - a.risk_score)
    .slice(0, 6),
)

function goServer(id: string) {
  router.push({ name: 'server-detail', params: { id } })
}
</script>

<template>
  <div class="page">
    <div class="page-head">
      <div>
        <div class="page-title">安全概览</div>
        <div class="page-subtitle">近期威胁态势与资产健康度</div>
      </div>
      <button
        class="btn btn-sm"
        type="button"
        :disabled="loading || myFindingsLoading || unassignedFindingsLoading || workloadLoading"
        @click="reloadAll"
      >
        刷新
      </button>
    </div>

    <AsyncState :loading="loading && !data" :error="error" @retry="reload">
      <!-- KPI row -->
      <div class="grid kpis">
        <StatCard
          label="严重告警（待处理）"
          :value="criticalOpen"
          tone="critical"
          sub="近期窗口内 critical 未处置"
          :loading="loading"
        />
        <StatCard
          label="高危告警（待处理）"
          :value="highOpen"
          tone="high"
          sub="近期窗口内 high 未处置"
          :loading="loading"
        />
        <StatCard
          label="在线服务器"
          :value="`${onlineServers}/${servers.length}`"
          tone="good"
          :sub="`探针在线 ${onlineAgents}/${agents.length}`"
          :loading="loading"
        />
        <StatCard
          label="活跃攻击链"
          :value="activeChains"
          tone="accent"
          sub="未处置的攻击链"
          :loading="loading"
        />
      </div>

      <!-- severity distribution (donut) + findings trend -->
      <div class="grid two-col charts-row">
        <section class="card">
          <div class="card-header">
            <span class="card-title">告警严重度分布</span>
            <span class="faint">近 {{ findings.length }} 条</span>
          </div>
          <div class="card-pad sev-body">
            <div class="donut-slot">
              <ChartDonut
                :segments="donutSegments"
                :center-value="findings.length"
                center-label="告警"
                aria-label="告警严重度分布"
              />
            </div>
            <div class="sev-legend sev-legend-col">
              <div v-for="seg in severityHistogram" :key="seg.sev" class="sev-legend-item">
                <span class="sev-swatch" :data-sev="seg.sev"></span>
                <span class="muted">{{ seg.label }}</span>
                <span class="sev-count">{{ seg.count }}</span>
              </div>
            </div>
          </div>
        </section>

        <section class="card">
          <div class="card-header">
            <span class="card-title">近 14 天告警趋势</span>
            <span class="faint">按日统计</span>
          </div>
          <div class="card-pad">
            <ChartTrend :points="trendPoints" :height="72" aria-label="近 14 天告警趋势" />
          </div>
        </section>
      </div>

      <div class="grid work-grid">
        <!-- personal queue: independent failure boundary from the overview -->
        <section class="card personal-queue">
          <div class="card-header">
            <div class="queue-heading">
              <span class="card-title">近期我的告警</span>
              <span v-if="workloadData" class="workload-count"
                >共 {{ workloadData.my_active }} 条</span
              >
              <span v-else-if="workloadError" class="workload-unavailable">总数暂不可用</span>
              <span v-else class="faint">总数加载中</span>
            </div>
            <RouterLink :to="{ path: '/findings', query: { assignee: 'me' } }" class="link-more">
              查看全部 →
            </RouterLink>
          </div>
          <AsyncState
            :loading="myFindingsLoading && !myFindingsData"
            :error="myFindingsError"
            @retry="reloadMyFindings"
          >
            <div v-if="myFindings.length" class="mini-list">
              <RouterLink
                v-for="f in myFindings"
                :key="f.id"
                :to="{
                  name: 'finding-detail',
                  params: { id: f.id },
                  query: { return_to: 'dashboard' },
                }"
                class="mini-row mini-row-link personal-finding-row"
              >
                <SeverityBadge :severity="f.severity" />
                <div class="mini-main">
                  <div class="mini-title truncate" :title="f.title">{{ f.title }}</div>
                  <div class="mini-meta faint">
                    <span class="mono">{{ shortId(f.server_id) }}</span>
                    · {{ formatRelative(f.created_at) }}
                  </div>
                </div>
                <StatusBadge :status="f.status" kind="finding" />
              </RouterLink>
            </div>
            <div v-else class="mini-empty muted">近期没有分配给我的未终结告警</div>
            <div class="queue-window faint">最多展示近期 {{ MY_FINDINGS_WINDOW }} 条</div>
          </AsyncState>
        </section>

        <!-- unassigned queue: team intake remains independent from overview and personal queue -->
        <section class="card unassigned-queue">
          <div class="card-header">
            <div class="queue-heading">
              <span class="card-title">近期未分配告警</span>
              <span v-if="workloadData" class="workload-count"
                >共 {{ workloadData.unassigned_active }} 条</span
              >
              <span v-else-if="workloadError" class="workload-unavailable">总数暂不可用</span>
              <span v-else class="faint">总数加载中</span>
            </div>
            <RouterLink
              :to="{ path: '/findings', query: { assignee: 'unassigned' } }"
              class="link-more"
            >
              查看全部 →
            </RouterLink>
          </div>
          <AsyncState
            :loading="unassignedFindingsLoading && !unassignedFindingsData"
            :error="unassignedFindingsError"
            @retry="reloadUnassignedFindings"
          >
            <div v-if="unassignedFindings.length" class="mini-list">
              <RouterLink
                v-for="f in unassignedFindings"
                :key="f.id"
                :to="{
                  name: 'finding-detail',
                  params: { id: f.id },
                  query: { return_to: 'dashboard' },
                }"
                class="mini-row mini-row-link unassigned-finding-row"
              >
                <SeverityBadge :severity="f.severity" />
                <div class="mini-main">
                  <div class="mini-title truncate" :title="f.title">{{ f.title }}</div>
                  <div class="mini-meta faint">
                    <span class="mono">{{ shortId(f.server_id) }}</span>
                    · {{ formatRelative(f.created_at) }}
                  </div>
                </div>
                <StatusBadge :status="f.status" kind="finding" />
              </RouterLink>
            </div>
            <div v-else class="mini-empty muted">近期没有待认领的未终结告警</div>
            <div class="queue-window faint">最多展示近期 {{ UNASSIGNED_FINDINGS_WINDOW }} 条</div>
          </AsyncState>
        </section>

        <!-- recent findings -->
        <section class="card recent-findings">
          <div class="card-header">
            <span class="card-title">最新告警</span>
            <RouterLink to="/findings" class="link-more">查看全部 →</RouterLink>
          </div>
          <div v-if="recentFindings.length" class="mini-list">
            <RouterLink
              v-for="f in recentFindings"
              :key="f.id"
              :to="{
                name: 'finding-detail',
                params: { id: f.id },
                query: { return_to: 'dashboard' },
              }"
              class="mini-row mini-row-link"
            >
              <SeverityBadge :severity="f.severity" />
              <div class="mini-main">
                <div class="mini-title truncate" :title="f.title">{{ f.title }}</div>
                <div class="mini-meta faint">
                  <span class="mono">{{ shortId(f.server_id) }}</span>
                  · {{ formatRelative(f.created_at) }}
                </div>
              </div>
              <StatusBadge :status="f.status" kind="finding" />
            </RouterLink>
          </div>
          <div v-else class="mini-empty muted">近期无告警</div>
        </section>

        <!-- risky servers -->
        <section class="card">
          <div class="card-header">
            <span class="card-title">高风险服务器</span>
            <RouterLink to="/servers" class="link-more">全部资产 →</RouterLink>
          </div>
          <div v-if="riskyServers.length" class="mini-list">
            <button
              v-for="s in riskyServers"
              :key="s.id"
              type="button"
              class="mini-row mini-row-btn"
              @click="goServer(s.id)"
            >
              <div
                class="risk-score"
                :data-band="s.risk_score >= 70 ? 'high' : s.risk_score >= 40 ? 'mid' : 'low'"
              >
                {{ s.risk_score }}
              </div>
              <div class="mini-main">
                <div class="mini-title truncate" :title="s.hostname">{{ s.hostname }}</div>
                <div class="mini-meta faint">
                  <span v-if="s.primary_ip" class="mono">{{ s.primary_ip }}</span>
                  <span v-else class="mono">{{ shortId(s.id) }}</span>
                </div>
              </div>
              <StatusBadge :status="s.status" kind="agent" />
            </button>
          </div>
          <div v-else class="mini-empty muted">暂无风险服务器</div>
        </section>
      </div>
    </AsyncState>
  </div>
</template>

<style scoped>
.kpis {
  grid-template-columns: repeat(4, 1fr);
  margin-bottom: var(--sp-5);
}
@media (max-width: 1100px) {
  .kpis {
    grid-template-columns: repeat(2, 1fr);
  }
}
.charts-row {
  margin-bottom: var(--sp-5);
}
.work-grid {
  grid-template-columns: repeat(3, minmax(0, 1fr));
}
.queue-window {
  padding: 0 var(--sp-4) var(--sp-3);
  font-size: var(--fs-xs);
}
.queue-heading {
  display: flex;
  align-items: baseline;
  gap: var(--sp-2);
  min-width: 0;
}
.workload-count {
  color: var(--c-accent);
  font-size: var(--fs-sm);
  font-variant-numeric: tabular-nums;
  font-weight: 600;
}
.workload-unavailable {
  color: var(--c-text-muted);
  font-size: var(--fs-xs);
}
@media (max-width: 1250px) {
  .work-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}
@media (max-width: 780px) {
  .work-grid {
    grid-template-columns: 1fr;
  }
}
.sev-body {
  display: flex;
  align-items: center;
  gap: var(--sp-5);
}
.donut-slot {
  flex: 0 0 132px;
  width: 132px;
}
.sev-legend {
  display: flex;
  flex-wrap: wrap;
  gap: var(--sp-4);
  margin-top: var(--sp-4);
}
/* vertical legend beside the donut */
.sev-legend-col {
  flex: 1;
  flex-direction: column;
  flex-wrap: nowrap;
  gap: var(--sp-2);
  margin-top: 0;
  min-width: 0;
}
.sev-legend-col .sev-legend-item {
  width: 100%;
}
.sev-legend-col .sev-count {
  margin-left: auto;
}
.sev-legend-item {
  display: flex;
  align-items: center;
  gap: var(--sp-2);
  font-size: var(--fs-sm);
}
.sev-swatch {
  width: 10px;
  height: 10px;
  border-radius: var(--r-sm);
}
.sev-swatch[data-sev='critical'] {
  background: var(--c-critical);
}
.sev-swatch[data-sev='high'] {
  background: var(--c-high);
}
.sev-swatch[data-sev='medium'] {
  background: var(--c-medium);
}
.sev-swatch[data-sev='low'] {
  background: var(--c-low);
}
.sev-swatch[data-sev='info'] {
  background: var(--c-info);
}
.sev-count {
  font-variant-numeric: tabular-nums;
  font-weight: 600;
}
.two-col {
  grid-template-columns: 1fr 1fr;
}
@media (max-width: 1100px) {
  .two-col {
    grid-template-columns: 1fr;
  }
}
.mini-list {
  display: flex;
  flex-direction: column;
}
.mini-row {
  display: flex;
  align-items: center;
  gap: var(--sp-3);
  padding: var(--sp-3) var(--sp-5);
  border-bottom: 1px solid var(--c-border);
  text-align: left;
}
.mini-row:last-child {
  border-bottom: none;
}
.mini-row-btn {
  width: 100%;
  background: transparent;
  border-left: none;
  border-right: none;
  border-top: none;
  color: inherit;
  cursor: pointer;
  font: inherit;
  transition: background var(--t-fast);
}
.mini-row-link {
  color: inherit;
  text-decoration: none;
}
.mini-row-link:hover,
.mini-row-link:focus-visible {
  background: var(--c-surface-2);
}
.mini-row-btn:hover {
  background: var(--c-surface-3);
}
.mini-main {
  flex: 1;
  min-width: 0;
}
.mini-title {
  font-size: var(--fs-md);
  font-weight: 500;
}
.mini-meta {
  font-size: var(--fs-xs);
  margin-top: 2px;
  display: flex;
  gap: var(--sp-1);
}
.mini-empty {
  padding: var(--sp-6);
  text-align: center;
  font-size: var(--fs-md);
}
.link-more {
  font-size: var(--fs-sm);
}
.risk-score {
  width: 38px;
  height: 38px;
  border-radius: var(--r-md);
  display: grid;
  place-items: center;
  font-weight: 700;
  font-variant-numeric: tabular-nums;
  background: var(--c-surface-2);
}
.risk-score[data-band='high'] {
  color: var(--c-critical);
  background: var(--c-critical-soft);
}
.risk-score[data-band='mid'] {
  color: var(--c-high);
  background: var(--c-high-soft);
}
.risk-score[data-band='low'] {
  color: var(--c-text-muted);
}
</style>
