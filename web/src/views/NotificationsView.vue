<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import {
  ApiError,
  getNotificationPreferences,
  listNotifications,
  markNotificationRead,
  markNotificationsReadThrough,
  updateNotificationPreferences,
} from '@/api'
import type { NotificationItem, NotificationPreferences } from '@/api'
import { toMessage } from '@/composables/useAsync'
import { formatDateTime, formatRelative } from '@/utils/format'
import AsyncState from '@/components/AsyncState.vue'
import { useNotificationStore } from '@/stores/notifications'

const LIMIT = 25
const router = useRouter()
const notificationStore = useNotificationStore()
const items = ref<NotificationItem[]>([])
const nextBeforeID = ref<string>()
const loading = ref(false)
const loadingMore = ref(false)
const markingID = ref<string>()
const markingThrough = ref(false)
const snapshotReady = ref(false)
const retryThroughID = ref<string>()
const error = ref<string | null>(null)
const preferences = ref<NotificationPreferences>()
const preferenceStatusChanged = ref(true)
const preferenceCommentAdded = ref(true)
const preferencesLoading = ref(false)
const preferencesSaving = ref(false)
const preferencesMessage = ref<string | null>(null)
const preferencesError = ref<string | null>(null)

const loadedUnreadCount = computed(() => items.value.filter((item) => !item.read_at).length)
const unreadCount = computed(() => notificationStore.unreadCount ?? loadedUnreadCount.value)
const unreadLabel = computed(() =>
  notificationStore.unreadCount === null ? '当前窗口未读' : '全部未读',
)
const throughID = computed(
  () => retryThroughID.value ?? (snapshotReady.value ? items.value[0]?.id : undefined),
)
const canMarkThrough = computed(
  () =>
    Boolean(retryThroughID.value) ||
    (snapshotReady.value &&
      notificationStore.unreadCount !== null &&
      notificationStore.unreadCount > 0 &&
      Boolean(items.value[0])),
)
const preferencesDirty = computed(
  () =>
    Boolean(preferences.value) &&
    (preferenceStatusChanged.value !== preferences.value?.status_changed ||
      preferenceCommentAdded.value !== preferences.value?.comment_added),
)

function validPreferences(value: NotificationPreferences): boolean {
  return (
    value.assigned === true &&
    typeof value.status_changed === 'boolean' &&
    typeof value.comment_added === 'boolean' &&
    Number.isSafeInteger(value.version) &&
    value.version >= 0
  )
}

function applyPreferences(value: NotificationPreferences): void {
  if (!validPreferences(value)) throw new Error('invalid notification preferences')
  preferences.value = value
  preferenceStatusChanged.value = value.status_changed
  preferenceCommentAdded.value = value.comment_added
}

async function loadPreferences(): Promise<void> {
  preferencesLoading.value = true
  preferencesError.value = null
  try {
    applyPreferences(await getNotificationPreferences())
  } catch {
    preferencesError.value = '通知偏好读取失败；现有通知与未读状态不受影响'
  } finally {
    preferencesLoading.value = false
  }
}

async function savePreferences(): Promise<void> {
  if (!preferences.value || !preferencesDirty.value || preferencesSaving.value) return
  const target = {
    status_changed: preferenceStatusChanged.value,
    comment_added: preferenceCommentAdded.value,
    expected_version: preferences.value.version,
  }
  preferencesSaving.value = true
  preferencesError.value = null
  preferencesMessage.value = null
  try {
    applyPreferences(await updateNotificationPreferences(target))
    preferencesMessage.value = '偏好已保存，仅影响之后发生的新通知。'
  } catch (e) {
    if (e instanceof ApiError && e.status === 409) {
      await loadPreferences()
      preferencesError.value = '偏好已在其它窗口变更；已载入最新设置，请确认后重试'
    } else {
      preferencesError.value = '保存结果未确认；可保持当前选择并安全重试'
    }
  } finally {
    preferencesSaving.value = false
  }
}

function validReadThroughResult(
  result: { through_id: string; marked: string },
  expected: string,
): boolean {
  return (
    result.through_id === expected &&
    /^[1-9]\d*$/.test(result.through_id) &&
    /^(0|[1-9]\d*)$/.test(result.marked) &&
    Number.isSafeInteger(Number(result.marked))
  )
}

function notificationTitle(item: NotificationItem): string {
  if (item.kind === 'status_changed') return '你负责的告警状态已变更'
  if (item.kind === 'comment_added') return '你负责的告警有新评论'
  return '新的告警负责人任务'
}

function notificationBody(item: NotificationItem): string {
  if (item.kind === 'status_changed') return '该告警的处置状态已经更新，请查看最新详情。'
  if (item.kind === 'comment_added') return '该告警新增了一条协作评论，请进入详情查看。'
  return '你已被指定为该告警的负责人，请查看详情并推进处置。'
}

async function refreshSnapshot(): Promise<boolean> {
  const page = await listNotifications({ limit: LIMIT })
  items.value = page.items
  nextBeforeID.value = page.next_before_id
  snapshotReady.value = true
  return notificationStore.refreshUnreadCount()
}

async function load(): Promise<void> {
  loading.value = true
  error.value = null
  snapshotReady.value = false
  try {
    await refreshSnapshot()
  } catch (e) {
    error.value = toMessage(e)
  } finally {
    loading.value = false
  }
}

async function loadMore(): Promise<void> {
  if (!nextBeforeID.value || markingThrough.value) return
  loadingMore.value = true
  error.value = null
  try {
    const page = await listNotifications({ limit: LIMIT, before_id: nextBeforeID.value })
    items.value = items.value.concat(page.items)
    nextBeforeID.value = page.next_before_id
  } catch (e) {
    error.value = toMessage(e)
  } finally {
    loadingMore.value = false
  }
}

async function openFinding(item: NotificationItem): Promise<void> {
  if (markingID.value || markingThrough.value) return
  if (!item.read_at) {
    markingID.value = item.id
    error.value = null
    try {
      const updated = await markNotificationRead(item.id)
      const index = items.value.findIndex((candidate) => candidate.id === item.id)
      if (index >= 0) items.value[index] = updated
      await notificationStore.refreshUnreadCount()
    } catch (e) {
      error.value = `已读状态保存失败：${toMessage(e)}`
      markingID.value = undefined
      return
    }
    markingID.value = undefined
  }
  await router.push({ name: 'finding-detail', params: { id: item.finding_id } })
}

async function markAllVisibleRead(): Promise<void> {
  if (!canMarkThrough.value || !throughID.value || markingID.value || markingThrough.value) return
  const frozen = retryThroughID.value ?? throughID.value
  retryThroughID.value = frozen
  markingThrough.value = true
  error.value = null
  try {
    const result = await markNotificationsReadThrough(frozen)
    if (!validReadThroughResult(result, frozen)) throw new Error('invalid read-through result')
    if (!(await refreshSnapshot())) throw new Error('unread count refresh failed')
    retryThroughID.value = undefined
  } catch {
    try {
      await refreshSnapshot()
    } catch {
      // Keep both the last-known-good page and the frozen retry watermark.
    }
    error.value = '全部已读结果未确认；将使用同一快照水位安全重试'
  } finally {
    markingThrough.value = false
  }
}

onMounted(() => {
  void load()
  void loadPreferences()
})
</script>

<template>
  <div class="page notification-page">
    <header class="page-head">
      <div>
        <div class="eyebrow">PERSONAL INBOX</div>
        <h1 class="page-title">通知中心</h1>
        <p class="page-subtitle">与你负责的告警相关的持久提醒，仅显示与你本人相关的安全任务</p>
      </div>
      <div class="inbox-actions">
        <button
          class="btn btn-sm mark-all-button"
          type="button"
          :disabled="!canMarkThrough || markingThrough || Boolean(markingID)"
          :title="
            retryThroughID
              ? '重试同一快照水位，不会影响之后到达的新通知'
              : '只标记当前快照及之前的通知'
          "
          @click="markAllVisibleRead"
        >
          {{ markingThrough ? '保存中…' : retryThroughID ? '重试全部已读' : '当前及之前全部已读' }}
        </button>
        <div class="inbox-summary" aria-live="polite">
          <span class="summary-value">{{ unreadCount }}</span>
          <span class="summary-label">{{ unreadLabel }}</span>
        </div>
      </div>
    </header>

    <section class="card preferences-card" aria-labelledby="notification-preferences-title">
      <div class="preferences-head">
        <div>
          <div class="eyebrow">DELIVERY POLICY</div>
          <h2 id="notification-preferences-title">站内通知偏好</h2>
          <p>只影响保存后新产生的通知；不会删除、补发或改写历史记录。</p>
        </div>
        <button
          class="btn btn-primary btn-sm"
          type="button"
          :disabled="preferencesLoading || preferencesSaving || !preferences || !preferencesDirty"
          @click="savePreferences"
        >
          {{ preferencesSaving ? '保存中…' : '保存偏好' }}
        </button>
      </div>

      <div class="preference-list" :aria-busy="preferencesLoading">
        <label class="preference-row mandatory-row">
          <span>
            <strong>负责人分配</strong>
            <small>必要任务通知，始终开启且不可关闭</small>
          </span>
          <input type="checkbox" checked disabled data-testid="preference-assigned" />
        </label>
        <label class="preference-row">
          <span>
            <strong>状态变化</strong>
            <small>你负责的告警处置状态发生真实变化时提醒</small>
          </span>
          <input
            v-model="preferenceStatusChanged"
            type="checkbox"
            :disabled="preferencesLoading || preferencesSaving || !preferences"
            data-testid="preference-status"
          />
        </label>
        <label class="preference-row">
          <span>
            <strong>新评论</strong>
            <small>其他协作者在你负责的告警下首次提交评论时提醒</small>
          </span>
          <input
            v-model="preferenceCommentAdded"
            type="checkbox"
            :disabled="preferencesLoading || preferencesSaving || !preferences"
            data-testid="preference-comment"
          />
        </label>
      </div>
      <p v-if="preferencesLoading" class="preference-note">正在读取本人偏好…</p>
      <p v-else-if="preferencesError" class="preference-note error-text" role="alert">
        {{ preferencesError }}
      </p>
      <p v-else-if="preferencesMessage" class="preference-note success-text" role="status">
        {{ preferencesMessage }}
      </p>
    </section>

    <section class="card inbox-card">
      <AsyncState
        :loading="loading && !items.length"
        :error="error"
        :empty="!loading && !items.length"
        empty-text="暂无告警通知"
        @retry="load"
      >
        <ol class="notification-list" aria-label="通知列表">
          <li
            v-for="item in items"
            :key="item.id"
            class="notification-row"
            :class="{ unread: !item.read_at }"
          >
            <span class="state-rail" aria-hidden="true"></span>
            <div class="notification-copy">
              <div class="notification-heading">
                <span v-if="!item.read_at" class="unread-dot" aria-label="未读"></span>
                <strong>{{ notificationTitle(item) }}</strong>
              </div>
              <p>{{ notificationBody(item) }}</p>
              <div class="notification-meta">
                <time :datetime="item.created_at" :title="formatDateTime(item.created_at)">
                  {{ formatRelative(item.created_at) }}
                </time>
                <span class="finding-id">{{ item.finding_id }}</span>
              </div>
            </div>
            <button
              class="btn btn-sm open-button"
              type="button"
              :disabled="Boolean(markingID) || markingThrough"
              @click="openFinding(item)"
            >
              {{ markingID === item.id ? '保存中…' : '查看告警' }}
            </button>
          </li>
        </ol>

        <div v-if="nextBeforeID" class="load-more">
          <button
            class="btn btn-sm"
            type="button"
            :disabled="loadingMore || markingThrough"
            @click="loadMore"
          >
            {{ loadingMore ? '加载中…' : '加载更早通知' }}
          </button>
        </div>
      </AsyncState>
    </section>
  </div>
</template>

<style scoped>
.notification-page {
  max-width: 1040px;
}

.eyebrow {
  margin-bottom: var(--sp-1);
  color: var(--c-accent);
  font-family: var(--font-mono);
  font-size: var(--fs-xs);
  letter-spacing: 0.14em;
}

.inbox-summary {
  min-width: 116px;
  padding: var(--sp-3) var(--sp-4);
  border: 1px solid var(--c-border);
  border-left: 3px solid var(--c-accent);
  background: linear-gradient(110deg, var(--c-accent-soft), transparent 75%);
}

.inbox-actions {
  display: flex;
  gap: var(--sp-3);
  align-items: stretch;
}

.mark-all-button {
  max-width: 176px;
  white-space: normal;
}

.summary-value,
.summary-label {
  display: block;
}

.summary-value {
  font-family: var(--font-mono);
  font-size: 24px;
  font-weight: 700;
  line-height: 1;
}

.summary-label {
  margin-top: var(--sp-1);
  color: var(--c-text-muted);
  font-size: var(--fs-xs);
}

.inbox-card {
  overflow: hidden;
}

.preferences-card {
  margin-bottom: var(--sp-4);
  padding: var(--sp-5);
}

.preferences-head {
  display: flex;
  gap: var(--sp-4);
  align-items: flex-start;
  justify-content: space-between;
  padding-bottom: var(--sp-4);
  border-bottom: 1px solid var(--c-border);
}

.preferences-head h2 {
  margin: 0;
  font-size: var(--fs-lg);
}

.preferences-head p,
.preference-note {
  margin: var(--sp-2) 0 0;
  color: var(--c-text-muted);
  font-size: var(--fs-sm);
}

.preference-list {
  display: grid;
}

.preference-row {
  display: flex;
  gap: var(--sp-4);
  align-items: center;
  justify-content: space-between;
  min-height: 72px;
  border-bottom: 1px solid var(--c-border);
}

.preference-row:last-child {
  border-bottom: 0;
}

.preference-row span,
.preference-row small {
  display: block;
}

.preference-row small {
  margin-top: var(--sp-1);
  color: var(--c-text-muted);
}

.preference-row input {
  width: 18px;
  height: 18px;
  accent-color: var(--c-accent);
}

.mandatory-row {
  color: var(--c-text-muted);
}

.error-text {
  color: var(--c-danger);
}

.success-text {
  color: var(--c-online);
}

.notification-list {
  margin: 0;
  padding: 0;
  list-style: none;
}

.notification-row {
  position: relative;
  display: grid;
  grid-template-columns: 3px minmax(0, 1fr) auto;
  gap: var(--sp-4);
  align-items: center;
  min-height: 116px;
  padding: var(--sp-4) var(--sp-5) var(--sp-4) 0;
  border-bottom: 1px solid var(--c-border);
  background: var(--c-surface);
}

.notification-row:last-child {
  border-bottom: 0;
}

.notification-row.unread {
  background: linear-gradient(90deg, var(--c-accent-soft), var(--c-surface) 42%);
}

.state-rail {
  align-self: stretch;
  background: transparent;
}

.unread .state-rail {
  background: var(--c-accent);
  box-shadow: 0 0 16px color-mix(in srgb, var(--c-accent) 55%, transparent);
}

.notification-heading {
  display: flex;
  align-items: center;
  gap: var(--sp-2);
  color: var(--c-text);
}

.unread-dot {
  width: 7px;
  height: 7px;
  border-radius: 50%;
  background: var(--c-accent);
}

.notification-copy p {
  margin: var(--sp-2) 0;
  color: var(--c-text-muted);
}

.notification-meta {
  display: flex;
  flex-wrap: wrap;
  gap: var(--sp-3);
  color: var(--c-text-faint);
  font-size: var(--fs-xs);
}

.finding-id {
  overflow: hidden;
  max-width: 340px;
  font-family: var(--font-mono);
  text-overflow: ellipsis;
  white-space: nowrap;
}

.open-button {
  margin-right: var(--sp-1);
}

.load-more {
  display: flex;
  justify-content: center;
  padding: var(--sp-4);
  border-top: 1px solid var(--c-border);
}

@media (max-width: 720px) {
  .inbox-actions {
    width: 100%;
    flex-direction: column-reverse;
  }

  .preferences-head {
    flex-direction: column;
  }

  .mark-all-button {
    max-width: none;
  }

  .notification-row {
    grid-template-columns: 3px minmax(0, 1fr);
  }

  .open-button {
    grid-column: 2;
    justify-self: start;
  }
}
</style>
