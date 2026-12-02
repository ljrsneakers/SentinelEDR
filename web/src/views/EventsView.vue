<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { listEvents } from '@/api'
import type { EventAsset, EventAssetListParams, EventType } from '@/api'
import { toMessage } from '@/composables/useAsync'
import { formatDateTime, shortId } from '@/utils/format'
import type { Column } from '@/components/table'
import AsyncState from '@/components/AsyncState.vue'
import DataTable from '@/components/DataTable.vue'
import SeverityBadge from '@/components/SeverityBadge.vue'

const route = useRoute()
const router = useRouter()
const LIMIT = 30

const eventTypes: Array<{ value: EventType; label: string }> = [
  { value: 'fim', label: '文件完整性' },
  { value: 'webshell', label: 'WebShell' },
  { value: 'ssh', label: 'SSH' },
  { value: 'process', label: '进程' },
  { value: 'network', label: '网络' },
  { value: 'weblog', label: 'Web 日志' },
  { value: 'honeypot', label: '蜜罐' },
  { value: 'integrity', label: '系统完整性' },
  { value: 'vuln', label: '弱点' },
  { value: 'other', label: '其它' },
]
const typeLabel = Object.fromEntries(eventTypes.map((item) => [item.value, item.label])) as Record<
  EventType,
  string
>

const rows = ref<EventAsset[]>([])
const selectedType = ref<EventType | ''>('')
const fromLocal = ref('')
const untilLocal = ref('')
const nextBefore = ref<string>()
const nextBeforeID = ref<string>()
const loading = ref(false)
const loadingMore = ref(false)
const error = ref<string | null>(null)
// Filters that produced the current rows and cursor. "Load more" must reuse exactly
// these: mixing a cursor from one filter set with another would splice two
// unrelated timelines and silently skip or duplicate events.
const appliedParams = ref<EventAssetListParams | null>(null)

const scopedServerID = computed(() => queryString('server_id'))
const scopedSiteID = computed(() => queryString('site_id'))
const criticalCount = computed(
  () => rows.value.filter((item) => item.severity === 'critical').length,
)
const highCount = computed(() => rows.value.filter((item) => item.severity === 'high').length)
const typeCount = computed(() => new Set(rows.value.map((item) => item.type)).size)

const columns: Column<EventAsset>[] = [
  { key: 'created_at', label: '观测时间', width: '178px' },
  { key: 'title', label: '事件索引' },
  { key: 'type', label: '类型', width: '120px' },
  { key: 'severity', label: '严重度', width: '105px' },
  { key: 'score', label: '评分', width: '90px', align: 'right' },
  { key: 'hostname', label: '资产血缘', width: '210px' },
]

function queryString(key: string): string | undefined {
  const value = route.query[key]
  return typeof value === 'string' && value.trim() ? value.trim() : undefined
}

function toISO(value: string): string | undefined {
  if (!value) return undefined
  const parsed = new Date(value)
  return Number.isNaN(parsed.valueOf()) ? undefined : parsed.toISOString()
}

function params(): EventAssetListParams {
  return {
    server_id: scopedServerID.value,
    site_id: scopedSiteID.value,
    type: selectedType.value || undefined,
    from: toISO(fromLocal.value),
    until: toISO(untilLocal.value),
    limit: LIMIT,
  }
}

function sameParams(a: EventAssetListParams, b: EventAssetListParams): boolean {
  return (
    a.server_id === b.server_id &&
    a.site_id === b.site_id &&
    a.type === b.type &&
    a.from === b.from &&
    a.until === b.until &&
    a.limit === b.limit
  )
}

// true when the visible filter inputs no longer match the rows on screen; the cursor
// then belongs to a different query and paging is blocked until "应用过滤".
const filtersDirty = computed(() => {
  const applied = appliedParams.value
  return applied !== null && !sameParams(applied, params())
})

async function load(): Promise<void> {
  rows.value = []
  nextBefore.value = undefined
  nextBeforeID.value = undefined
  appliedParams.value = null
  error.value = null
  const next = params()
  // Center requires from < until strictly; reject locally instead of a 400 round-trip.
  if (next.from && next.until && Date.parse(next.from) >= Date.parse(next.until)) {
    error.value = '起始时间必须早于截止时间'
    return
  }
  loading.value = true
  try {
    const page = await listEvents(next)
    appliedParams.value = next
    rows.value = page.items
    nextBefore.value = page.next_before
    nextBeforeID.value = page.next_before_id
  } catch (cause) {
    error.value = toMessage(cause)
  } finally {
    loading.value = false
  }
}

async function loadMore(): Promise<void> {
  const applied = appliedParams.value
  if (!applied || filtersDirty.value || !nextBefore.value || !nextBeforeID.value) return
  loadingMore.value = true
  error.value = null
  try {
    const page = await listEvents({
      ...applied,
      before: nextBefore.value,
      before_id: nextBeforeID.value,
    })
    rows.value = rows.value.concat(page.items)
    nextBefore.value = page.next_before
    nextBeforeID.value = page.next_before_id
  } catch (cause) {
    error.value = toMessage(cause)
  } finally {
    loadingMore.value = false
  }
}

function goEvent(item: EventAsset): void {
  void router.push({
    name: 'event-detail',
    params: { id: item.id },
    query: { at: item.created_at },
  })
}

function clearScope(): void {
  void router.replace({ name: 'events' }).then(load)
}

onMounted(load)
</script>

<template>
  <div class="page event-ledger">
    <header class="ledger-head">
      <div>
        <div class="ledger-kicker">IMMUTABLE TELEMETRY / SAFE INDEX</div>
        <h1 class="page-title">原始事件</h1>
        <p class="page-subtitle">统一时间线只展示可研判索引；采集器原始正文保持隔离</p>
      </div>
      <button class="btn btn-sm" type="button" :disabled="loading" @click="load">刷新时间线</button>
    </header>

    <section class="ledger-strip" aria-label="当前已加载事件窗口摘要">
      <div>
        <span>已加载</span><strong>{{ rows.length }}</strong>
      </div>
      <div class="critical">
        <span>严重</span><strong>{{ criticalCount }}</strong>
      </div>
      <div class="high">
        <span>高危</span><strong>{{ highCount }}</strong>
      </div>
      <div>
        <span>事件类型</span><strong>{{ typeCount }}</strong>
      </div>
      <p>数字仅对应当前已加载窗口，不代表组织总量或留存周期。</p>
    </section>

    <div v-if="scopedServerID || scopedSiteID" class="scope-banner">
      <span class="scope-pulse" aria-hidden="true"></span>
      <span>资产范围已锁定</span>
      <RouterLink v-if="scopedServerID" :to="`/servers/${scopedServerID}`" class="mono">
        Server {{ shortId(scopedServerID) }} ↗
      </RouterLink>
      <RouterLink v-if="scopedSiteID" :to="`/sites/${scopedSiteID}`" class="mono">
        Site {{ shortId(scopedSiteID) }} ↗
      </RouterLink>
      <button type="button" @click="clearScope">清除范围</button>
    </div>

    <section class="card filter-rail" aria-label="事件过滤器">
      <label>
        <span>事件类型</span>
        <select v-model="selectedType" class="input">
          <option value="">全部类型</option>
          <option v-for="item in eventTypes" :key="item.value" :value="item.value">
            {{ item.label }}
          </option>
        </select>
      </label>
      <label>
        <span>起始时间</span>
        <input v-model="fromLocal" class="input" type="datetime-local" />
      </label>
      <label>
        <span>截止时间</span>
        <input v-model="untilLocal" class="input" type="datetime-local" />
      </label>
      <button class="btn" type="button" :disabled="loading" @click="load">应用过滤</button>
    </section>

    <section class="card ledger-table">
      <AsyncState
        :loading="loading && !rows.length"
        :error="error"
        :empty="!loading && !rows.length"
        empty-text="当前范围暂无原始事件索引"
        @retry="load"
      >
        <DataTable
          :columns="columns"
          :rows="rows"
          :row-key="(item) => `${item.id}@${item.created_at}`"
          clickable
          @row-click="goEvent"
        >
          <template #cell-created_at="{ item }">
            <time class="event-time">{{ formatDateTime(item.created_at) }}</time>
          </template>
          <template #cell-title="{ item }">
            <div class="event-identity">
              <strong>{{ item.title }}</strong>
              <span class="mono">EVT-{{ item.id }}</span>
            </div>
          </template>
          <template #cell-type="{ item }">
            <span class="type-chip" :data-type="item.type">{{ typeLabel[item.type] }}</span>
          </template>
          <template #cell-severity="{ item }">
            <SeverityBadge :severity="item.severity" />
          </template>
          <template #cell-score="{ item }">
            <span class="score" :data-hot="item.score >= 80">{{ item.score }}</span>
          </template>
          <template #cell-hostname="{ item }">
            <div class="lineage-cell">
              <strong>{{ item.hostname }}</strong>
              <small>{{ item.site_domain || 'Server 级事件' }}</small>
            </div>
          </template>
        </DataTable>

        <div v-if="nextBefore && nextBeforeID" class="load-more">
          <span v-if="filtersDirty" class="dirty-note" role="status">
            过滤条件已修改；请先点击「应用过滤」重新加载，再继续翻页。
          </span>
          <button
            class="btn"
            type="button"
            :disabled="loadingMore || filtersDirty"
            @click="loadMore"
          >
            {{ loadingMore ? '读取中…' : '加载更早事件' }}
          </button>
        </div>
      </AsyncState>
    </section>
  </div>
</template>

<style scoped>
.event-ledger {
  --ledger-line: color-mix(in srgb, var(--c-accent) 30%, var(--c-border));
}
.ledger-head {
  display: flex;
  align-items: flex-end;
  justify-content: space-between;
  gap: var(--sp-5);
  margin-bottom: var(--sp-5);
}
.ledger-kicker {
  color: var(--c-accent);
  font-family: var(--font-mono);
  font-size: var(--fs-xs);
  letter-spacing: 0.17em;
  margin-bottom: var(--sp-2);
}
.ledger-strip {
  display: grid;
  grid-template-columns: repeat(4, 1fr);
  margin-bottom: var(--sp-4);
  border: 1px solid var(--ledger-line);
  border-top: 2px solid var(--c-accent);
  background: linear-gradient(
    105deg,
    color-mix(in srgb, var(--c-accent) 8%, var(--c-surface)),
    var(--c-surface)
  );
}
.ledger-strip > div {
  display: flex;
  align-items: baseline;
  justify-content: space-between;
  padding: var(--sp-4);
  border-right: 1px solid var(--c-border);
}
.ledger-strip span {
  color: var(--c-text-muted);
  font-size: var(--fs-sm);
}
.ledger-strip strong {
  font: 600 1.4rem var(--font-mono);
}
.ledger-strip .critical strong {
  color: var(--c-critical);
}
.ledger-strip .high strong {
  color: var(--c-high);
}
.ledger-strip p {
  grid-column: 1 / -1;
  margin: 0;
  padding: var(--sp-2) var(--sp-4);
  border-top: 1px solid var(--c-border);
  color: var(--c-text-faint);
  font-size: var(--fs-xs);
}
.scope-banner {
  display: flex;
  align-items: center;
  gap: var(--sp-3);
  min-height: 40px;
  padding: 0 var(--sp-4);
  margin-bottom: var(--sp-4);
  border: 1px solid var(--c-border);
  background: var(--c-surface-2);
  font-size: var(--fs-sm);
}
.scope-pulse {
  width: 7px;
  height: 7px;
  border-radius: 50%;
  background: var(--c-accent);
  box-shadow: 0 0 0 4px color-mix(in srgb, var(--c-accent) 15%, transparent);
}
.scope-banner button {
  margin-left: auto;
  border: 0;
  background: none;
  color: var(--c-accent);
  cursor: pointer;
}
.filter-rail {
  display: grid;
  grid-template-columns: minmax(170px, 0.8fr) minmax(210px, 1fr) minmax(210px, 1fr) auto;
  align-items: end;
  gap: var(--sp-3);
  padding: var(--sp-4);
  margin-bottom: var(--sp-4);
}
.filter-rail label {
  display: grid;
  gap: var(--sp-2);
  color: var(--c-text-muted);
  font-size: var(--fs-xs);
}
.ledger-table {
  overflow: hidden;
}
.event-time {
  color: var(--c-text-muted);
  font-family: var(--font-mono);
  font-size: var(--fs-xs);
}
.event-identity,
.lineage-cell {
  display: flex;
  flex-direction: column;
  gap: 3px;
}
.event-identity strong {
  color: var(--c-text);
  font-weight: 600;
}
.event-identity span,
.lineage-cell small {
  color: var(--c-text-faint);
  font-size: var(--fs-xs);
}
.type-chip {
  display: inline-flex;
  padding: 3px 8px;
  border: 1px solid var(--c-border-strong);
  color: var(--c-text-muted);
  font-size: var(--fs-xs);
  letter-spacing: 0.04em;
}
.type-chip[data-type='webshell'],
.type-chip[data-type='honeypot'] {
  border-color: color-mix(in srgb, var(--c-high) 55%, var(--c-border));
  color: var(--c-high);
}
.score {
  font-family: var(--font-mono);
  font-weight: 600;
}
.score[data-hot='true'] {
  color: var(--c-high);
}
.load-more {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: center;
  gap: var(--sp-3);
  padding: var(--sp-4);
  border-top: 1px solid var(--c-border);
}
.dirty-note {
  color: var(--c-warn);
  font-size: var(--fs-sm);
}
@media (max-width: 900px) {
  .ledger-strip {
    grid-template-columns: repeat(2, 1fr);
  }
  .filter-rail {
    grid-template-columns: 1fr 1fr;
  }
}
@media (max-width: 620px) {
  .ledger-head {
    align-items: flex-start;
  }
  .filter-rail {
    grid-template-columns: 1fr;
  }
  .scope-banner {
    align-items: flex-start;
    flex-wrap: wrap;
    padding-block: var(--sp-3);
  }
}
</style>
