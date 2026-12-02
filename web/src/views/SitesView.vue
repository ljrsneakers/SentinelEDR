<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { listSites } from '@/api'
import type { SiteAsset, SiteAssetListParams } from '@/api'
import { toMessage } from '@/composables/useAsync'
import { formatDateTime, shortId } from '@/utils/format'
import type { Column } from '@/components/table'
import AsyncState from '@/components/AsyncState.vue'
import DataTable from '@/components/DataTable.vue'

const route = useRoute()
const router = useRouter()
const LIMIT = 25

const rows = ref<SiteAsset[]>([])
const nextBefore = ref<string>()
const nextBeforeID = ref<string>()
const loading = ref(false)
const loadingMore = ref(false)
const error = ref<string | null>(null)

const scopedServerID = computed(() => {
  const value = route.query.server_id
  return typeof value === 'string' && value.trim() ? value.trim() : undefined
})

const cmsCount = computed(() => rows.value.filter((item) => item.cms).length)
const runtimeCount = computed(
  () => new Set(rows.value.map((item) => item.php_version).filter(Boolean)).size,
)
const hostCount = computed(() => new Set(rows.value.map((item) => item.server_id)).size)

const columns: Column<SiteAsset>[] = [
  { key: 'domain', label: '站点 / 域名' },
  { key: 'hostname', label: '父服务器', width: '180px' },
  { key: 'doc_root', label: '文档根目录' },
  { key: 'cms', label: '运行栈', width: '170px' },
  { key: 'system_user', label: '系统用户', width: '120px' },
  { key: 'created_at', label: '首次入册', width: '170px', align: 'right' },
]

function params(): SiteAssetListParams {
  return { server_id: scopedServerID.value, limit: LIMIT }
}

async function load(): Promise<void> {
  rows.value = []
  nextBefore.value = undefined
  nextBeforeID.value = undefined
  loading.value = true
  error.value = null
  try {
    const page = await listSites(params())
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
  if (!nextBefore.value || !nextBeforeID.value) return
  loadingMore.value = true
  error.value = null
  try {
    const page = await listSites({
      ...params(),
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

function goSite(item: SiteAsset): void {
  void router.push({ name: 'site-detail', params: { id: item.id } })
}

function clearServerScope(): void {
  void router.replace({ name: 'sites' }).then(load)
}

onMounted(load)
</script>

<template>
  <div class="page site-registry">
    <header class="registry-head">
      <div>
        <div class="registry-kicker">SITE TOPOLOGY / LIVE CENSUS</div>
        <h1 class="page-title">站点资产</h1>
        <p class="page-subtitle">由 Agent 清册确认的站点、父服务器与运行时归属</p>
      </div>
      <button class="btn btn-sm" type="button" :disabled="loading" @click="load">刷新清册</button>
    </header>

    <section class="registry-strip" aria-label="当前已加载窗口摘要">
      <div>
        <span>已加载站点</span><strong>{{ rows.length }}</strong>
      </div>
      <div>
        <span>识别 CMS</span><strong>{{ cmsCount }}</strong>
      </div>
      <div>
        <span>PHP 版本型</span><strong>{{ runtimeCount }}</strong>
      </div>
      <div>
        <span>父服务器</span><strong>{{ hostCount }}</strong>
      </div>
      <p>以上仅统计当前已加载窗口，不代表全组织总量。</p>
    </section>

    <div v-if="scopedServerID" class="scope-banner">
      <span class="scope-pulse" aria-hidden="true"></span>
      <span>父服务器过滤</span>
      <RouterLink :to="`/servers/${scopedServerID}`" class="mono">
        {{ shortId(scopedServerID) }} ↗
      </RouterLink>
      <button type="button" @click="clearServerScope">清除过滤</button>
    </div>

    <section class="card registry-table">
      <AsyncState
        :loading="loading && !rows.length"
        :error="error"
        :empty="!loading && !rows.length"
        empty-text="当前范围暂无站点清册"
        @retry="load"
      >
        <DataTable
          :columns="columns"
          :rows="rows"
          :row-key="(item) => item.id"
          clickable
          @row-click="goSite"
        >
          <template #cell-domain="{ item }">
            <div class="site-identity">
              <strong>{{ item.domain }}</strong>
              <span class="mono">{{ shortId(item.id) }}</span>
            </div>
          </template>
          <template #cell-hostname="{ item }">
            <div class="parent-host">
              <span class="host-mark" aria-hidden="true"></span>
              <span>{{ item.hostname }}</span>
            </div>
          </template>
          <template #cell-doc_root="{ item }">
            <code class="path-value">{{ item.doc_root }}</code>
          </template>
          <template #cell-cms="{ item }">
            <div class="runtime-stack">
              <span>{{ item.cms || '未识别 CMS' }}</span>
              <small>{{ item.php_version ? `PHP ${item.php_version}` : 'PHP —' }}</small>
            </div>
          </template>
          <template #cell-system_user="{ item }">
            <code>{{ item.system_user || '—' }}</code>
          </template>
          <template #cell-created_at="{ item }">{{ formatDateTime(item.created_at) }}</template>
        </DataTable>

        <div v-if="nextBefore && nextBeforeID" class="load-more">
          <button class="btn" type="button" :disabled="loadingMore" @click="loadMore">
            {{ loadingMore ? '读取中…' : '加载下一批' }}
          </button>
        </div>
      </AsyncState>
    </section>
  </div>
</template>

<style scoped>
.site-registry {
  --site-line: color-mix(in srgb, var(--c-accent) 28%, var(--c-border));
}
.registry-head {
  display: flex;
  align-items: flex-end;
  justify-content: space-between;
  gap: var(--sp-6);
  margin-bottom: var(--sp-5);
}
.registry-kicker {
  color: var(--c-accent);
  font-family: var(--font-mono);
  font-size: var(--fs-xs);
  letter-spacing: 0.16em;
  margin-bottom: var(--sp-2);
}
.registry-strip {
  display: grid;
  grid-template-columns: repeat(4, minmax(120px, 1fr));
  border: 1px solid var(--site-line);
  border-left: 3px solid var(--c-accent);
  background: linear-gradient(
    90deg,
    color-mix(in srgb, var(--c-accent) 8%, var(--c-surface)),
    var(--c-surface) 55%
  );
  margin-bottom: var(--sp-4);
}
.registry-strip > div {
  display: flex;
  align-items: baseline;
  justify-content: space-between;
  gap: var(--sp-3);
  padding: var(--sp-4);
  border-right: 1px solid var(--c-border);
}
.registry-strip span {
  color: var(--c-text-muted);
  font-size: var(--fs-sm);
}
.registry-strip strong {
  font-family: var(--font-mono);
  font-size: 1.35rem;
  font-weight: 600;
}
.registry-strip p {
  grid-column: 1 / -1;
  margin: 0;
  padding: var(--sp-2) var(--sp-4);
  color: var(--c-text-faint);
  font-size: var(--fs-xs);
  border-top: 1px solid var(--c-border);
}
.scope-banner {
  display: flex;
  align-items: center;
  gap: var(--sp-3);
  min-height: 38px;
  padding: 0 var(--sp-4);
  margin-bottom: var(--sp-4);
  background: var(--c-surface-2);
  border: 1px solid var(--c-border);
  font-size: var(--fs-sm);
}
.scope-banner button {
  margin-left: auto;
  padding: 0;
  border: 0;
  background: none;
  color: var(--c-accent);
  cursor: pointer;
}
.scope-pulse,
.host-mark {
  width: 7px;
  height: 7px;
  border-radius: 50%;
  background: var(--c-accent);
  box-shadow: 0 0 0 3px color-mix(in srgb, var(--c-accent) 18%, transparent);
}
.registry-table {
  overflow: hidden;
}
.site-identity,
.runtime-stack {
  display: flex;
  flex-direction: column;
  gap: 2px;
}
.site-identity strong {
  font-weight: 600;
  color: var(--c-text);
}
.site-identity span,
.runtime-stack small {
  color: var(--c-text-faint);
  font-size: var(--fs-xs);
}
.parent-host {
  display: flex;
  align-items: center;
  gap: var(--sp-2);
}
.host-mark {
  flex: 0 0 auto;
  background: var(--c-online);
  box-shadow: none;
}
.path-value {
  color: var(--c-text-muted);
  white-space: nowrap;
}
.load-more {
  display: flex;
  justify-content: center;
  padding: var(--sp-4);
  border-top: 1px solid var(--c-border);
}
@media (max-width: 800px) {
  .registry-strip {
    grid-template-columns: repeat(2, 1fr);
  }
  .registry-head {
    align-items: flex-start;
  }
}
</style>
