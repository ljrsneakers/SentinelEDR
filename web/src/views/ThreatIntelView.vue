<script setup lang="ts">
// 威胁情报查询视图（/threat-intel）。
// 职责：按需查询单个 IP 的信誉情报，只读展示。数据来源：center 的
// getThreatIntel(ip) => ThreatIntel。挂载时不自动请求。center 只回放 Worker 富化
// 路径沉淀的未过期信誉：非法 IP => 400；没有记录（含保留/私有地址——写穿路径本就
// 跳过它们，查询也绝不触发外部情报源）=> 404，本视图把 404 呈现为“未查询到情报”
// 空态而非错误。绝不做任何封禁/处置动作。
import { computed, ref } from 'vue'
import { ApiError, getThreatIntel } from '@/api'
import type { ThreatIntel } from '@/api'
import { toMessage } from '@/composables/useAsync'
import { formatDateTime } from '@/utils/format'
import AsyncState from '@/components/AsyncState.vue'

const ip = ref('')
const result = ref<ThreatIntel | null>(null)
const loading = ref(false)
const err = ref<string | null>(null)
const searched = ref(false)

// band —— 依据信誉分给出严重度分段，驱动分数配色（对齐 SeverityBadge 的语义色）。
function band(score: number): 'critical' | 'high' | 'medium' | 'low' {
  if (score >= 80) return 'critical'
  if (score >= 50) return 'high'
  if (score >= 20) return 'medium'
  return 'low'
}

// sources 是 Record<string,number>，转成可 v-for 的数组（含稳定 key）。
const sourceList = computed(() =>
  Object.entries(result.value?.sources ?? {}).map(([name, value]) => ({ name, value })),
)

async function search(): Promise<void> {
  const query = ip.value.trim()
  if (!query) {
    err.value = '请输入 IP 地址'
    return
  }
  loading.value = true
  err.value = null
  searched.value = true
  try {
    result.value = await getThreatIntel(query)
  } catch (e) {
    result.value = null
    if (e instanceof ApiError && e.status === 404) {
      // 404 只表示本地信誉库没有未过期记录，不是故障：交给空态展示。
      err.value = null
    } else if (e instanceof ApiError && e.status === 400) {
      err.value = 'IP 地址格式无效'
    } else {
      err.value = toMessage(e)
    }
  } finally {
    loading.value = false
  }
}
</script>

<template>
  <div class="page">
    <div class="page-head">
      <div>
        <div class="page-title">威胁情报</div>
        <div class="page-subtitle">IP 信誉查询（只读）</div>
      </div>
    </div>

    <!-- 查询表单：回车（表单提交）或点击「查询」均触发 -->
    <form class="filter-bar" @submit.prevent="search">
      <input
        v-model="ip"
        class="input ti-input"
        type="text"
        placeholder="输入 IPv4/IPv6 地址，如 203.0.113.10"
        autocomplete="off"
        spellcheck="false"
        aria-label="IP 地址"
      />
      <button class="btn btn-primary" type="submit" :disabled="loading">查询</button>
    </form>

    <AsyncState
      :loading="loading"
      :error="err"
      :empty="searched && !loading && !err && !result"
      empty-text="未查询到该 IP 的情报"
      loading-text="查询中…"
      @retry="search"
    >
      <!-- 未查询：引导提示 -->
      <section v-if="!searched" class="card">
        <div class="card-pad ti-guide muted">
          输入一个公网 IP
          地址后点击「查询」，查看其信誉评分、命中分类与情报来源。仅供研判参考，本页不做任何封禁动作。
        </div>
      </section>

      <!-- 结果卡 -->
      <section v-else-if="result" class="card">
        <div class="card-header">
          <span class="card-title mono ti-ip">{{ result.ip }}</span>
          <span v-if="result.country" class="pill ti-country">{{ result.country }}</span>
        </div>
        <div class="card-pad ti-body">
          <!-- 信誉评分 -->
          <div class="ti-score" :data-band="band(result.score)">
            <div class="ti-score-num">{{ result.score }}</div>
            <div class="ti-score-label">信誉评分</div>
          </div>

          <!-- 命中分类 -->
          <div class="ti-field">
            <div class="label">命中分类</div>
            <div v-if="result.categories?.length" class="ti-pills">
              <span v-for="c in result.categories" :key="c" class="pill ti-cat">{{ c }}</span>
            </div>
            <div v-else class="faint">无</div>
          </div>

          <!-- 情报来源 -->
          <div class="ti-field">
            <div class="label">情报来源</div>
            <div v-if="sourceList.length" class="ti-sources">
              <div v-for="s in sourceList" :key="s.name" class="ti-source-row">
                <span class="mono truncate ti-source-name">{{ s.name }}</span>
                <span class="ti-source-val" :data-band="band(s.value)">{{ s.value }}</span>
              </div>
            </div>
            <div v-else class="faint">无</div>
          </div>

          <!-- 有效期 -->
          <div v-if="result.expires_at" class="ti-field">
            <div class="label">情报有效期至</div>
            <div class="mono">{{ formatDateTime(result.expires_at) }}</div>
          </div>
        </div>
      </section>
    </AsyncState>
  </div>
</template>

<style scoped>
.ti-input {
  max-width: 420px;
}

.ti-guide {
  font-size: var(--fs-md);
  line-height: var(--lh-normal);
}

.ti-ip {
  font-size: var(--fs-xl);
}
.ti-country {
  color: var(--c-text-muted);
  background: var(--c-surface-2);
  border: 1px solid var(--c-border);
}

.ti-body {
  display: flex;
  flex-direction: column;
  gap: var(--sp-5);
}

/* 信誉评分：大号数字，按分段着色（前景 --c-*，背景 -soft） */
.ti-score {
  display: inline-flex;
  flex-direction: column;
  align-items: center;
  gap: var(--sp-1);
  align-self: flex-start;
  padding: var(--sp-4) var(--sp-6);
  border-radius: var(--r-lg);
  border: 1px solid transparent;
}
.ti-score-num {
  font-size: var(--fs-3xl);
  font-weight: 700;
  line-height: 1;
  font-variant-numeric: tabular-nums;
}
.ti-score-label {
  font-size: var(--fs-sm);
  color: var(--c-text-muted);
}
.ti-score[data-band='critical'] {
  color: var(--c-critical);
  background: var(--c-critical-soft);
  border-color: var(--c-critical);
}
.ti-score[data-band='high'] {
  color: var(--c-high);
  background: var(--c-high-soft);
  border-color: var(--c-high);
}
.ti-score[data-band='medium'] {
  color: var(--c-medium);
  background: var(--c-medium-soft);
}
.ti-score[data-band='low'] {
  color: var(--c-low);
  background: var(--c-low-soft);
}

.ti-field {
  display: flex;
  flex-direction: column;
}

.ti-pills {
  display: flex;
  flex-wrap: wrap;
  gap: var(--sp-2);
}
.ti-cat {
  color: var(--c-accent);
  background: var(--c-accent-soft);
  text-transform: none;
  letter-spacing: 0;
}

.ti-sources {
  display: flex;
  flex-direction: column;
  gap: var(--sp-1);
  max-width: 420px;
}
.ti-source-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: var(--sp-4);
  padding: var(--sp-2) var(--sp-3);
  background: var(--c-surface-2);
  border-radius: var(--r-md);
}
.ti-source-name {
  color: var(--c-text-muted);
  min-width: 0;
}
.ti-source-val {
  font-family: var(--font-mono);
  font-weight: 700;
  font-variant-numeric: tabular-nums;
}
.ti-source-val[data-band='critical'] {
  color: var(--c-critical);
}
.ti-source-val[data-band='high'] {
  color: var(--c-high);
}
.ti-source-val[data-band='medium'] {
  color: var(--c-medium);
}
.ti-source-val[data-band='low'] {
  color: var(--c-low);
}
</style>
