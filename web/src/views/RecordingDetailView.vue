<script setup lang="ts">
// 录像回放视图（/recordings/:id）。
// 职责：拉取单条会话录像（getRecording -> StoredRecording，含 timeline），
// 展示会话元信息，并提供一个「逐步回放」播放器，沿动作时间线依次高亮。
// 数据来源：center 只读接口 getRecording(id)。不存在的 id 由 AsyncState 呈现 404。
import { computed, onMounted, onUnmounted, ref, watch } from 'vue'
import { useRoute } from 'vue-router'
import { getRecording } from '@/api'
import { useAsync } from '@/composables/useAsync'
import { formatDateTime, formatNumber } from '@/utils/format'
import { labelOf, recordingEventKindLabels, sessionKindLabels } from '@/utils/labels'
import AsyncState from '@/components/AsyncState.vue'

const route = useRoute()
const id = route.params.id as string

const { data, loading, error, reload } = useAsync(() => getRecording(id))

// 便捷派生：录像本体与时间线（缺省为空数组，模板可安全取 length）。
const rec = computed(() => data.value)
const timeline = computed(() => data.value?.timeline ?? [])
const title = computed(() =>
  data.value ? `${labelOf(sessionKindLabels, data.value.session_kind)} · 会话回放` : '录像回放',
)

// ---- 逐步回放播放器状态 ----
const cursor = ref(0) // 当前已回放到的事件下标
const playing = ref(false)
const STEP_MS = 800
let timer: number | null = null // setInterval 句柄，onUnmounted 时清理防泄漏

// 停止自动播放并清除定时器。
function stop(): void {
  if (timer !== null) {
    window.clearInterval(timer)
    timer = null
  }
  playing.value = false
}

// 开始自动播放；若已在末尾则从头重放。
function play(): void {
  if (!timeline.value.length) return
  if (cursor.value >= timeline.value.length - 1) cursor.value = 0
  playing.value = true
  timer = window.setInterval(() => {
    if (cursor.value >= timeline.value.length - 1) {
      stop()
      return
    }
    cursor.value++
  }, STEP_MS)
}

function toggle(): void {
  if (playing.value) stop()
  else play()
}

function prev(): void {
  if (cursor.value > 0) cursor.value--
}

function next(): void {
  if (cursor.value < timeline.value.length - 1) cursor.value++
}

function reset(): void {
  stop()
  cursor.value = 0
}

// 手动拖动进度条时暂停自动播放，避免与定时器抢占。
function onScrub(): void {
  if (playing.value) stop()
}

// 数据刷新（重试/刷新）后复位播放器。
watch(data, () => {
  stop()
  cursor.value = 0
})

onMounted(reload)
onUnmounted(() => {
  if (timer !== null) window.clearInterval(timer)
})
</script>

<template>
  <div class="page">
    <div class="page-head">
      <div>
        <RouterLink to="/recordings" class="back-link">← 返回录像列表</RouterLink>
        <div class="page-title">{{ title }}</div>
        <div class="page-subtitle">会话动作时间线逐步回放</div>
      </div>
      <button class="btn btn-sm" type="button" :disabled="loading" @click="reload">刷新</button>
    </div>

    <AsyncState :loading="loading && !data" :error="error" @retry="reload">
      <template v-if="rec">
        <!-- 会话元信息 -->
        <section class="card meta-card">
          <div class="card-header">
            <span class="card-title">会话信息</span>
            <span class="faint">{{ labelOf(sessionKindLabels, rec.session_kind) }}</span>
          </div>
          <div class="card-pad">
            <dl class="meta-grid">
              <div class="meta-item">
                <dt>录像 ID</dt>
                <dd class="mono">{{ rec.id }}</dd>
              </div>
              <div class="meta-item">
                <dt>服务器</dt>
                <dd>
                  <RouterLink
                    class="mono"
                    :to="{ name: 'server-detail', params: { id: rec.server_id } }"
                  >
                    {{ rec.server_id }}
                  </RouterLink>
                </dd>
              </div>
              <div class="meta-item">
                <dt>操作用户</dt>
                <dd>{{ rec.actor_user || '—' }}</dd>
              </div>
              <div class="meta-item">
                <dt>来源 IP</dt>
                <dd class="mono">{{ rec.src_ip || '—' }}</dd>
              </div>
              <div class="meta-item">
                <dt>Trace Key</dt>
                <dd class="mono">{{ rec.trace_key || '—' }}</dd>
              </div>
              <div class="meta-item">
                <dt>事件数</dt>
                <dd>{{ formatNumber(rec.event_count) }}</dd>
              </div>
              <div class="meta-item">
                <dt>开始时间</dt>
                <dd>{{ formatDateTime(rec.started_at) }}</dd>
              </div>
              <div class="meta-item">
                <dt>结束时间</dt>
                <dd>{{ rec.ended_at ? formatDateTime(rec.ended_at) : '进行中' }}</dd>
              </div>
            </dl>
          </div>
        </section>

        <!-- 动作回放 -->
        <section class="card replay-card">
          <div class="card-header">
            <span class="card-title">动作回放</span>
            <span class="faint">共 {{ timeline.length }} 个事件</span>
          </div>
          <div class="card-pad">
            <div v-if="!timeline.length" class="replay-empty muted">该录像暂无事件记录</div>
            <template v-else>
              <!-- 播放器控制条 -->
              <div class="player">
                <div class="player-btns">
                  <button
                    class="btn btn-sm"
                    type="button"
                    :disabled="cursor === 0 && !playing"
                    @click="reset"
                  >
                    重置
                  </button>
                  <button class="btn btn-sm" type="button" :disabled="cursor === 0" @click="prev">
                    上一步
                  </button>
                  <button class="btn btn-primary btn-sm" type="button" @click="toggle">
                    {{ playing ? '暂停' : '播放' }}
                  </button>
                  <button
                    class="btn btn-sm"
                    type="button"
                    :disabled="cursor >= timeline.length - 1"
                    @click="next"
                  >
                    下一步
                  </button>
                </div>
                <div class="player-scrub">
                  <input
                    v-model.number="cursor"
                    class="range"
                    type="range"
                    min="0"
                    :max="timeline.length - 1"
                    aria-label="回放进度"
                    @input="onScrub"
                  />
                  <span class="player-pos mono">{{ cursor + 1 }} / {{ timeline.length }}</span>
                </div>
              </div>

              <!-- 时间线列表：<= cursor 高亮，> cursor 淡化 -->
              <ol class="tl">
                <li
                  v-for="(ev, idx) in timeline"
                  :key="idx"
                  class="tl-row"
                  :data-state="idx <= cursor ? 'on' : 'off'"
                  :class="{ 'tl-cur': idx === cursor }"
                >
                  <div class="tl-seq mono">{{ idx + 1 }}</div>
                  <div class="tl-main">
                    <div class="tl-head">
                      <span class="tl-kind" :data-kind="ev.kind">
                        {{ labelOf(recordingEventKindLabels, ev.kind) }}
                      </span>
                      <span class="tl-ts mono faint">{{ formatDateTime(ev.ts) }}</span>
                    </div>
                    <pre v-if="ev.detail" class="tl-detail mono">{{ ev.detail }}</pre>
                    <div v-else class="tl-detail-empty faint">（无详情）</div>
                  </div>
                </li>
              </ol>
            </template>
          </div>
        </section>
      </template>
    </AsyncState>
  </div>
</template>

<style scoped>
.back-link {
  display: inline-block;
  font-size: var(--fs-sm);
  margin-bottom: var(--sp-2);
}

/* ---- 元信息卡 ---- */
.meta-card {
  margin-bottom: var(--sp-5);
}
.meta-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: var(--sp-4) var(--sp-5);
  margin: 0;
}
@media (max-width: 720px) {
  .meta-grid {
    grid-template-columns: 1fr;
  }
}
.meta-item {
  display: flex;
  flex-direction: column;
  gap: var(--sp-1);
  min-width: 0;
}
.meta-item dt {
  font-size: var(--fs-xs);
  color: var(--c-text-muted);
  letter-spacing: 0.02em;
}
.meta-item dd {
  margin: 0;
  font-size: var(--fs-md);
  word-break: break-all;
}

/* ---- 回放区 ---- */
.replay-empty {
  padding: var(--sp-6);
  text-align: center;
  font-size: var(--fs-md);
}
.player {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: var(--sp-3);
  padding-bottom: var(--sp-4);
  margin-bottom: var(--sp-4);
  border-bottom: 1px solid var(--c-border);
}
.player-btns {
  display: flex;
  gap: var(--sp-2);
  flex-wrap: wrap;
}
.player-scrub {
  display: flex;
  align-items: center;
  gap: var(--sp-3);
  flex: 1;
  min-width: 220px;
}
.range {
  flex: 1;
  height: 4px;
  cursor: pointer;
  accent-color: var(--c-accent);
  background: transparent;
}
.player-pos {
  white-space: nowrap;
  color: var(--c-text-muted);
  font-variant-numeric: tabular-nums;
}

/* ---- 时间线 ---- */
.tl {
  list-style: none;
  margin: 0;
  padding: 0;
  display: flex;
  flex-direction: column;
  gap: var(--sp-2);
}
.tl-row {
  display: flex;
  gap: var(--sp-3);
  padding: var(--sp-3);
  border-left: 3px solid transparent;
  border-radius: var(--r-md);
  background: var(--c-surface-2);
  transition:
    background var(--t-fast),
    opacity var(--t-fast),
    border-color var(--t-fast);
}
.tl-row[data-state='off'] {
  opacity: 0.45;
}
.tl-row[data-state='on'] {
  border-left-color: var(--c-accent);
  background: var(--c-surface-3);
}
.tl-cur {
  box-shadow: 0 0 0 1px var(--c-accent-soft);
}
.tl-seq {
  width: 24px;
  flex-shrink: 0;
  text-align: right;
  padding-top: 2px;
  color: var(--c-text-faint);
  font-variant-numeric: tabular-nums;
}
.tl-main {
  flex: 1;
  min-width: 0;
}
.tl-head {
  display: flex;
  align-items: center;
  gap: var(--sp-3);
}
.tl-kind {
  display: inline-flex;
  align-items: center;
  height: 20px;
  padding: 0 var(--sp-2);
  border-radius: var(--r-full);
  font-size: var(--fs-xs);
  font-weight: 600;
  letter-spacing: 0.02em;
  white-space: nowrap;
  color: var(--c-text-muted);
  background: var(--c-surface-3);
}
.tl-kind[data-kind='exec'] {
  color: var(--c-high);
  background: var(--c-high-soft);
}
.tl-kind[data-kind='file'] {
  color: var(--c-low);
  background: var(--c-low-soft);
}
.tl-kind[data-kind='net'] {
  color: var(--c-accent);
  background: var(--c-accent-soft);
}
.tl-kind[data-kind='other'] {
  color: var(--c-text-muted);
  background: var(--c-surface-3);
}
.tl-ts {
  font-size: var(--fs-xs);
}
.tl-detail {
  margin: var(--sp-2) 0 0;
  padding: var(--sp-2) var(--sp-3);
  font-size: var(--fs-sm);
  color: var(--c-text);
  background: var(--c-surface);
  border: 1px solid var(--c-border);
  border-radius: var(--r-sm);
  white-space: pre-wrap;
  word-break: break-all;
  overflow-x: auto;
}
.tl-detail-empty {
  margin-top: var(--sp-1);
  font-size: var(--fs-xs);
}
</style>
