<script setup lang="ts">
// 攻击链详情视图（/chains/:id）。
// 职责：展示单条攻击链的概要（严重度/状态/阶段）、元信息卡片，以及按 seq 升序
// 渲染的竖向攻击时间线（含战术、动作、描述、关联告警与实体前后演进）。除线性的
// 「攻击链推进」条外，当按实体溯源（entity_before/after）推断出非线性结构时，另
// 展示「攻击链拓扑」DAG 卡片凸显分支（一个实体分叉出多路后续）与汇聚（多路收束
// 到一步）。另提供
// 「响应处置」卡片：仅 analyst 及以上可见，可对攻击链来源 IP（chain.src_ip 及
// 时间线中的 "ip" 实体）一键封禁/解封（复用 ResponseActionBar，走 M2.6b 写入
// 端点 POST /api/v1/commands，前端门禁仅为 UX 便利，服务端二次鉴权）。当候选来源
// IP 多于一个时，另在逐行处置之上提供 BatchResponseBar「封禁全部」一键批量封禁
// 入口（复用同一 blockIp 绑定逐 IP 入队、结果聚合，无新增后端/命令路径）。
// 数据来源（center 只读接口，先取攻击链再按其 server_id 取探针）：
//   getChain(id) => ChainDetail（内嵌 timeline）
//   loadActiveAgentCatalog({server_id}) —— 服务端按 chain.server_id 与非 revoked 状态过滤、
//                               复合游标有界翻页取全；客户端再按归属与状态兜底，用于选出
//                               下发处置指令的目标探针（已吊销探针绝不作为目标）。
// 加载失败（含 404）统一交由 <AsyncState> 呈现服务端错误文案并支持重试。
import { computed, onMounted, onUnmounted, ref } from 'vue'
import { useRoute } from 'vue-router'
import { getChain } from '@/api'
import type { Agent, ChainDetail, ChainEvent } from '@/api'
import { useAsync } from '@/composables/useAsync'
import { useAuthStore } from '@/stores/auth'
import { formatDateTime, formatNumber, shortId } from '@/utils/format'
import { buildDag } from '@/utils/charts'
import { extractIocs } from '@/utils/iocs'
import { diffEntities } from '@/utils/entitydiff'
import { scrollBehavior } from '@/utils/motion'
import { loadActiveAgentCatalog } from '@/utils/agentCatalog'
import SeverityBadge from '@/components/SeverityBadge.vue'
import StatusBadge from '@/components/StatusBadge.vue'
import AsyncState from '@/components/AsyncState.vue'
import ChainFlow from '@/components/charts/ChainFlow.vue'
import ChainDag from '@/components/charts/ChainDag.vue'
import ChainIocs from '@/components/ChainIocs.vue'
import ResponseActionBar from '@/components/ResponseActionBar.vue'
import BatchResponseBar from '@/components/BatchResponseBar.vue'

const route = useRoute()
const auth = useAuthStore()
const id = route.params.id as string

interface Detail {
  chain: ChainDetail
  agents: Agent[]
}

// 先取攻击链（得到所属 server_id），再只读取该服务器的未吊销探针：前者供概要/时间线
// 渲染，后者选出下发处置指令的目标探针。server_id 为空时绝不退回全局列表。
const { data, loading, error, reload } = useAsync<Detail>(async () => {
  const chain = await getChain(id)
  const serverID = chain.server_id?.trim().toLowerCase() ?? ''
  if (!serverID) return { chain, agents: [] }
  const catalog = await loadActiveAgentCatalog({ server_id: serverID })
  return {
    chain,
    agents: catalog.items.filter(
      (a) => a.server_id.toLowerCase() === serverID && a.status !== 'revoked',
    ),
  }
})
onMounted(reload)

// 便于模板中做空值收窄。
const chain = computed(() => data.value?.chain ?? null)

// 时间线复制后按 seq 升序排序，避免原地修改响应数据。
const timeline = computed(() =>
  [...(data.value?.chain?.timeline ?? [])].sort((a, b) => a.seq - b.seq),
)

// 按实体溯源推断的攻击链 DAG 拓扑。仅在推断出真正的分支/汇聚（branching）时才
// 展示拓扑卡片——纯线性推进已由上方「攻击链推进」条覆盖，无需重复。ChainDag 组件
// 内部会再次以 timeline 构建同一布局（buildDag 为纯函数，重算开销可忽略）。
const chainDag = computed(() => buildDag(timeline.value))

// 从整条攻击链蒸馏出的去重、分类 IOC（失陷指标）汇总，供应急响应交接（工单/防火墙/
// 情报平台）。纯前端只读推断（extractIocs），无任何处置/写入/网络；仅在提取出至少一个
// 指标时展示汇总卡片。ChainIocs 组件内部会以同一入参重算（extractIocs 为纯函数）。
const chainIocs = computed(() =>
  extractIocs({ src_ip: chain.value?.src_ip, timeline: timeline.value }),
)

// ---- 响应处置（手动封禁/解封该攻击链来源）----

// 处置权限：analyst 及以上（与 center RequireRole(RoleAnalyst) 对齐）。前端门禁仅为
// UX 便利，服务端才是最终裁决——viewer 即便伪造请求也会被 center 以 403 拒绝。
const RESPOND_ROLES = new Set(['analyst', 'admin', 'owner'])
const canRespond = computed(() => RESPOND_ROLES.has(auth.role))

// 该攻击链所属服务器的未吊销探针（服务端 server_id + status 过滤）。
const agents = computed(() => data.value?.agents ?? [])

// 下发目标探针：命令按 per-agent 投递，优先在线探针，否则退回第一个未吊销探针；无则不可下发。
const targetAgent = computed<Agent | null>(() => {
  const list = agents.value
  return list.find((a) => a.status === 'online') ?? list[0] ?? null
})

// 候选攻击源 IP：chain.src_ip 加上时间线中每个 "ip" 实体值，去重且保序（src_ip 优先）。
// center 会在封禁时二次校验并拒绝保留/私有目标，故此处宽松地全部呈现是安全的。
const attackerIps = computed<string[]>(() => {
  const seen = new Set<string>()
  const push = (v?: string) => {
    const ip = v?.trim()
    if (ip) seen.add(ip)
  }
  push(chain.value?.src_ip)
  for (const ev of timeline.value) {
    push(ev.entity_before?.ip)
    push(ev.entity_after?.ip)
  }
  return [...seen]
})

// 将实体快照（key->value 映射）转成可迭代的条目数组。
function entries(rec?: Record<string, string>): Array<{ k: string; v: string }> {
  if (!rec) return []
  return Object.entries(rec).map(([k, v]) => ({ k, v }))
}

// 事件是否含有任一侧实体快照。
function hasEntities(ev: ChainEvent): boolean {
  return entries(ev.entity_before).length > 0 || entries(ev.entity_after).length > 0
}

// 每个事件的实体前→后 diff（新增/移除/变更/未变），按 seq 预算一次，供时间线逐行
// 着色与「本步变化」摘要复用（diffEntities 为纯函数，此处仅避免模板内重复计算）。
const entityDiffBySeq = computed(
  () =>
    new Map(timeline.value.map((ev) => [ev.seq, diffEntities(ev.entity_before, ev.entity_after)])),
)
function diffOf(ev: ChainEvent) {
  return entityDiffBySeq.value.get(ev.seq)!
}
// 该事件是否发生了实质变化（新增/变更/移除任一），用于门控「本步变化」摘要条。
function hasChanges(ev: ChainEvent): boolean {
  const s = diffOf(ev).summary
  return s.added > 0 || s.changed > 0 || s.removed > 0
}

// ---- IOC → 时间线联动（点击 IOC 面板的步骤徽标滚动并高亮对应事件）----

// 时间线 <ol> 的模板引用：跳转时在其子树内按 data-seq 定位目标行（避免逐行 ref
// 抖动，jsdom 亦支持 querySelector，便于单测）。
const timelineEl = ref<HTMLElement | null>(null)
// 当前被联动高亮的事件 seq（一过性，到点自动清除）。
const flashSeq = ref<number | null>(null)
let flashTimer: ReturnType<typeof setTimeout> | undefined

// 处理 ChainIocs 的 jump(seq)：把对应时间线行滚入视口并短暂高亮，帮助分析师从
// 某个失陷指标一键回到产生它的确切步骤。纯前端只读交互——不触发任何网络/处置。
function jumpToStep(seq: number): void {
  const root = timelineEl.value
  if (!root) return
  const row = root.querySelector<HTMLElement>(`[data-seq="${seq}"]`)
  if (!row) return
  // scrollIntoView 在无布局环境（jsdom）下可能缺失，可选链保证不抛。滚动动效尊重
  // 系统「减弱动态」偏好：偏好开启时 scrollBehavior() 返回 'auto'（瞬时跳转），与
  // 时间线脉冲高亮的同名 CSS 媒体查询降级保持一致（JS 驱动的滚动不受 CSS 约束，需自查）。
  row.scrollIntoView?.({ behavior: scrollBehavior(), block: 'center' })
  flashSeq.value = seq
  if (flashTimer) clearTimeout(flashTimer)
  flashTimer = setTimeout(() => {
    flashSeq.value = null
  }, 1600)
}

onUnmounted(() => {
  if (flashTimer) clearTimeout(flashTimer)
})
</script>

<template>
  <div class="page">
    <div class="page-head">
      <div class="head-main">
        <RouterLink :to="{ name: 'chains' }" class="back-link">← 返回攻击链溯源</RouterLink>
        <div class="title-row">
          <h1 class="page-title truncate">{{ chain?.title || '未命名攻击链' }}</h1>
          <template v-if="chain">
            <SeverityBadge :severity="chain.severity" />
            <StatusBadge :status="chain.status" kind="chain" />
            <span v-if="chain.stage" class="pill stage-pill">{{ chain.stage }}</span>
          </template>
        </div>
      </div>
      <button class="btn btn-sm" type="button" :disabled="loading" @click="reload">刷新</button>
    </div>

    <AsyncState :loading="loading && !data" :error="error" @retry="reload">
      <template v-if="chain">
        <!-- 元信息卡片 -->
        <section class="card meta-card">
          <div class="card-header">
            <span class="card-title">攻击链概要</span>
            <span class="faint">总评分 {{ formatNumber(chain.total_score) }}</span>
          </div>
          <div class="meta-grid card-pad">
            <div class="meta-item">
              <div class="meta-k">攻击链 ID</div>
              <div class="meta-v mono">{{ chain.id }}</div>
            </div>
            <div class="meta-item">
              <div class="meta-k">所属服务器</div>
              <div class="meta-v">
                <RouterLink
                  class="mono"
                  :to="{ name: 'server-detail', params: { id: chain.server_id } }"
                >
                  {{ chain.server_id }}
                </RouterLink>
              </div>
            </div>
            <div class="meta-item">
              <div class="meta-k">来源 IP</div>
              <div class="meta-v mono">{{ chain.src_ip ?? '—' }}</div>
            </div>
            <div class="meta-item">
              <div class="meta-k">总评分</div>
              <div class="meta-v">{{ formatNumber(chain.total_score) }}</div>
            </div>
            <div class="meta-item">
              <div class="meta-k">事件数</div>
              <div class="meta-v">{{ formatNumber(chain.event_count) }}</div>
            </div>
            <div class="meta-item">
              <div class="meta-k">首次事件</div>
              <div class="meta-v">{{ formatDateTime(chain.started_at) }}</div>
            </div>
            <div class="meta-item">
              <div class="meta-k">最近事件</div>
              <div class="meta-v">{{ formatDateTime(chain.last_at) }}</div>
            </div>
            <div class="meta-item">
              <div class="meta-k">创建时间</div>
              <div class="meta-v">{{ formatDateTime(chain.created_at) }}</div>
            </div>
          </div>
        </section>

        <!-- 响应处置（手动封禁/解封该攻击链来源）：仅 analyst 及以上可见，服务端二次鉴权。 -->
        <section v-if="canRespond" class="card respond-card">
          <div class="card-header">
            <span class="card-title">响应处置</span>
            <span class="faint">手动封禁 / 解封该攻击链来源 · 指令经探针心跳下发并本地执行</span>
          </div>
          <div class="card-pad">
            <template v-if="targetAgent">
              <p class="respond-target muted">
                下发目标探针：
                <span class="mono">{{ targetAgent.hostname || shortId(targetAgent.id) }}</span>
                <StatusBadge kind="agent" :status="targetAgent.status" />
              </p>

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
              <div v-else class="mini-empty muted">该攻击链暂无可处置的来源 IP</div>
            </template>
            <div v-else class="mini-empty muted">无可下发的探针，暂不能执行处置</div>
          </div>
        </section>

        <!-- 攻击链推进（横向击杀链，概览攻击"形状"，与下方详细时间线互补） -->
        <section class="card flow-card">
          <div class="card-header">
            <span class="card-title">攻击链推进</span>
            <span class="faint">按 seq 顺序，共 {{ timeline.length }} 步</span>
          </div>
          <div class="card-pad">
            <ChainFlow :events="timeline" />
          </div>
        </section>

        <!-- 攻击链拓扑（分支/汇聚）：仅当按实体溯源推断出非线性结构时展示，与上方
             线性推进条互补——凸显攻击在同一实体上的分叉与多路汇聚。 -->
        <section v-if="chainDag.branching" class="card dag-card">
          <div class="card-header">
            <span class="card-title">攻击链拓扑</span>
            <span class="faint">按实体溯源推断的分支 / 汇聚结构</span>
          </div>
          <div class="card-pad">
            <ChainDag :events="timeline" />
          </div>
        </section>

        <!-- IOC 指标汇总：从整条攻击链蒸馏出的去重、分类失陷指标，供应急响应交接。
             仅当提取出至少一个指标时展示。纯前端只读，无任何处置/写入/网络。 -->
        <section v-if="chainIocs.total" class="card ioc-card">
          <div class="card-header">
            <span class="card-title">IOC 指标汇总</span>
            <span class="faint">按类别去重，供应急响应交接</span>
          </div>
          <div class="card-pad">
            <ChainIocs :src-ip="chain?.src_ip" :events="timeline" @jump="jumpToStep" />
          </div>
        </section>

        <!-- 攻击时间线 -->
        <section class="card timeline-card">
          <div class="card-header">
            <span class="card-title">攻击时间线</span>
            <span class="faint">共 {{ timeline.length }} 个事件</span>
          </div>
          <div class="card-pad">
            <ol v-if="timeline.length" ref="timelineEl" class="timeline">
              <li
                v-for="ev in timeline"
                :key="ev.seq"
                class="tl-item"
                :class="{ 'tl-flash': ev.seq === flashSeq }"
                :data-seq="ev.seq"
              >
                <span class="tl-dot" aria-hidden="true"></span>
                <div class="tl-body">
                  <div class="tl-head">
                    <span class="tl-time mono">{{ formatDateTime(ev.occurred_at) }}</span>
                    <span v-if="ev.tactic" class="pill tactic-pill">{{ ev.tactic }}</span>
                    <span class="tl-seq faint">#{{ ev.seq }}</span>
                  </div>
                  <div class="tl-action">{{ ev.action }}</div>
                  <div v-if="ev.description" class="tl-desc muted">{{ ev.description }}</div>
                  <div v-if="ev.finding_id" class="tl-finding">
                    关联告警 <span class="mono">{{ shortId(ev.finding_id) }}</span>
                  </div>
                  <div v-if="hasEntities(ev)" class="tl-entities">
                    <!-- 本步变化摘要：一眼看清该步改动了哪些实体（新增/变更/移除）。 -->
                    <div v-if="hasChanges(ev)" class="ent-summary">
                      <span class="ent-summary-label faint">本步变化</span>
                      <span v-if="diffOf(ev).summary.added" class="ent-chip chip-added">
                        +{{ diffOf(ev).summary.added }} 新增
                      </span>
                      <span v-if="diffOf(ev).summary.changed" class="ent-chip chip-changed">
                        ~{{ diffOf(ev).summary.changed }} 变更
                      </span>
                      <span v-if="diffOf(ev).summary.removed" class="ent-chip chip-removed">
                        −{{ diffOf(ev).summary.removed }} 移除
                      </span>
                    </div>
                    <!-- 前→后实体快照，逐行按 diff 状态着色（变更/新增高亮、移除删除线）。 -->
                    <div class="ent-sides">
                      <div v-if="entries(ev.entity_before).length" class="ent-group">
                        <span class="ent-label ent-before">前</span>
                        <div class="ent-list">
                          <div
                            v-for="e in entries(ev.entity_before)"
                            :key="e.k"
                            class="ent-row"
                            :class="'ent-' + diffOf(ev).before[e.k]"
                          >
                            <span class="ent-k mono">{{ e.k }}</span>
                            <span class="ent-v mono">{{ e.v }}</span>
                          </div>
                        </div>
                      </div>
                      <span
                        v-if="entries(ev.entity_before).length && entries(ev.entity_after).length"
                        class="ent-arrow"
                        aria-hidden="true"
                        >→</span
                      >
                      <div v-if="entries(ev.entity_after).length" class="ent-group">
                        <span class="ent-label ent-after">后</span>
                        <div class="ent-list">
                          <div
                            v-for="e in entries(ev.entity_after)"
                            :key="e.k"
                            class="ent-row"
                            :class="'ent-' + diffOf(ev).after[e.k]"
                          >
                            <span class="ent-k mono">{{ e.k }}</span>
                            <span class="ent-v mono">{{ e.v }}</span>
                          </div>
                        </div>
                      </div>
                    </div>
                  </div>
                </div>
              </li>
            </ol>
            <div v-else class="tl-empty muted">该攻击链暂无时间线事件</div>
          </div>
        </section>
      </template>
    </AsyncState>
  </div>
</template>

<style scoped>
.head-main {
  min-width: 0;
}
.back-link {
  display: inline-block;
  font-size: var(--fs-sm);
  color: var(--c-text-muted);
  margin-bottom: var(--sp-2);
}
.back-link:hover {
  color: var(--c-accent);
}
.title-row {
  display: flex;
  align-items: center;
  gap: var(--sp-3);
  flex-wrap: wrap;
}
.title-row .page-title {
  max-width: 640px;
}

/* stage / tactic 是自由文本，覆盖 .pill 的大写与字距 */
.stage-pill,
.tactic-pill {
  text-transform: none;
  letter-spacing: 0;
  background: var(--c-surface-2);
  color: var(--c-text-muted);
  border: 1px solid var(--c-border);
  font-weight: 500;
}

/* ---- 元信息卡 ---- */
.meta-card {
  margin-bottom: var(--sp-5);
}
.flow-card {
  margin-bottom: var(--sp-5);
}
.dag-card {
  margin-bottom: var(--sp-5);
}
.meta-grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(200px, 1fr));
  gap: var(--sp-4) var(--sp-5);
}
.meta-k {
  font-size: var(--fs-sm);
  color: var(--c-text-muted);
  margin-bottom: var(--sp-1);
}
.meta-v {
  font-size: var(--fs-md);
  font-variant-numeric: tabular-nums;
  word-break: break-all;
}

/* ---- 响应处置卡：与元信息卡同样的下间距，攻击源逐行排列。 ---- */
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
.mini-empty {
  padding: var(--sp-6);
  text-align: center;
  font-size: var(--fs-md);
}

/* ---- 时间线 ---- */
.timeline {
  list-style: none;
  margin: 0;
  padding: 0;
}
.tl-item {
  position: relative;
  margin-left: 5px;
  padding-left: var(--sp-5);
  padding-bottom: var(--sp-5);
  border-left: 2px solid var(--c-border);
}
.tl-item:last-child {
  padding-bottom: 0;
  border-left-color: transparent;
}
/* 从 IOC 步骤徽标跳转到此步时的一过性高亮（provenance→时间线联动）。背景脉冲不受
   :last-child 的 border 覆盖影响，任意行都能稳定呈现。 */
.tl-flash {
  animation: tl-flash-pulse 1.6s ease-out;
}
@keyframes tl-flash-pulse {
  from {
    background: var(--c-accent-soft);
  }
  to {
    background: transparent;
  }
}
/* 尊重减弱动态偏好：不做脉冲动画，改为一过性静态底色（随 flashSeq 到点清除）。 */
@media (prefers-reduced-motion: reduce) {
  .tl-flash {
    animation: none;
    background: var(--c-accent-soft);
  }
}
.tl-dot {
  position: absolute;
  left: -7px;
  top: 3px;
  width: 12px;
  height: 12px;
  border-radius: var(--r-full);
  background: var(--c-accent);
  border: 2px solid var(--c-surface);
}
.tl-head {
  display: flex;
  align-items: center;
  gap: var(--sp-2);
  flex-wrap: wrap;
}
.tl-time {
  font-size: var(--fs-sm);
  color: var(--c-text-muted);
}
.tl-seq {
  font-size: var(--fs-xs);
}
.tl-action {
  font-weight: 600;
  font-size: var(--fs-md);
  margin-top: var(--sp-1);
}
.tl-desc {
  font-size: var(--fs-sm);
  margin-top: var(--sp-1);
}
.tl-finding {
  margin-top: var(--sp-2);
  font-size: var(--fs-sm);
  color: var(--c-text-muted);
}

/* ---- 实体前后演进 ---- */
.tl-entities {
  display: flex;
  flex-direction: column;
  gap: var(--sp-3);
  margin-top: var(--sp-3);
  padding: var(--sp-3);
  background: var(--c-surface-2);
  border: 1px solid var(--c-border);
  border-radius: var(--r-md);
}
/* 前→后两侧快照的横向布局（原 .tl-entities 的 flex 行现下沉到此内层）。 */
.ent-sides {
  display: flex;
  flex-wrap: wrap;
  align-items: flex-start;
  gap: var(--sp-3);
}
/* 本步变化摘要条：标签 + 新增/变更/移除计数徽标。 */
.ent-summary {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: var(--sp-2);
}
.ent-summary-label {
  font-size: var(--fs-xs);
}
.ent-chip {
  flex: none;
  height: 18px;
  padding: 0 var(--sp-2);
  border-radius: var(--r-full);
  font-size: var(--fs-xs);
  font-weight: 600;
  display: inline-flex;
  align-items: center;
  white-space: nowrap;
}
.chip-added {
  color: var(--c-online);
  background: var(--c-online-soft);
}
.chip-changed {
  color: var(--c-medium);
  background: var(--c-medium-soft);
}
.chip-removed {
  color: var(--c-text-faint);
  background: var(--c-surface-3);
}
.ent-group {
  display: flex;
  align-items: flex-start;
  gap: var(--sp-2);
}
.ent-label {
  flex: none;
  height: 18px;
  padding: 0 var(--sp-2);
  border-radius: var(--r-full);
  font-size: var(--fs-xs);
  font-weight: 600;
  display: inline-flex;
  align-items: center;
}
.ent-before {
  color: var(--c-text-muted);
  background: var(--c-surface-3);
}
.ent-after {
  color: var(--c-online);
  background: var(--c-online-soft);
}
.ent-list {
  display: flex;
  flex-direction: column;
  gap: 2px;
  min-width: 0;
}
.ent-row {
  display: flex;
  gap: var(--sp-2);
  font-size: var(--fs-sm);
}
.ent-k {
  color: var(--c-text-muted);
}
.ent-v {
  color: var(--c-text);
  word-break: break-all;
}
/* 逐行 diff 着色：变更/新增的值高亮，移除的行删除线+淡化，未变的保持默认。 */
.ent-changed .ent-v {
  color: var(--c-medium);
  font-weight: 600;
}
.ent-added .ent-v {
  color: var(--c-online);
  font-weight: 600;
}
.ent-removed .ent-k,
.ent-removed .ent-v {
  color: var(--c-text-faint);
  text-decoration: line-through;
}
.ent-arrow {
  align-self: center;
  color: var(--c-text-faint);
}

.tl-empty {
  padding: var(--sp-6);
  text-align: center;
  font-size: var(--fs-md);
}
</style>
