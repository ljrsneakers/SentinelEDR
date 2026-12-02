<script setup lang="ts">
// 威胁告警列表视图（/findings）。
// 职责：展示 center 检测到的主机与 Web 侧安全告警，支持按严重度、状态、服务器
// 过滤；采用键集（游标）分页，通过“加载更多”向后翻页；点击某行在表格上方
// 展开详情面板（含描述、AI 研判与实体）；analyst 及以上还可用版本 CAS 更新处置状态。
// 数据来源：GET /api/v1/findings；状态写入：PATCH /api/v1/findings/{id}/status。
import { computed, onMounted, ref, watch } from 'vue'
import { useRoute, useRouter, type LocationQuery, type LocationQueryRaw } from 'vue-router'
import {
  ApiError,
  batchUpdateFindingAssignment,
  batchUpdateFindingStatus,
  createFindingComment,
  getFinding,
  getFindingAssignment,
  listFindingAssignees,
  listFindingComments,
  listFindingAssignmentHistory,
  listFindings,
  listFindingStatusHistory,
  updateFindingAssignment,
  updateFindingStatus,
} from '@/api'
import type {
  AssignableFindingUser,
  Finding,
  FindingAssignment,
  FindingAssignmentHistoryEntry,
  FindingComment,
  FindingListParams,
  FindingStatus,
  FindingStatusHistoryEntry,
  Severity,
} from '@/api'
import { useAuthStore } from '@/stores/auth'
import { toMessage } from '@/composables/useAsync'
import { useCopy } from '@/composables/useCopy'
import { extractIocs } from '@/utils/iocs'
import { defangedCopyText } from '@/utils/defang'
import { findingStatusLabels, severityLabels, severityOrder } from '@/utils/labels'
import { formatDateTime, formatNumber, formatRelative, shortId } from '@/utils/format'
import type { Column } from '@/components/table'
import DataTable from '@/components/DataTable.vue'
import SeverityBadge from '@/components/SeverityBadge.vue'
import StatusBadge from '@/components/StatusBadge.vue'
import AsyncState from '@/components/AsyncState.vue'

const router = useRouter()
const route = useRoute()
const auth = useAuthStore()
const isDedicatedDetail = computed(
  () => typeof route.params.id === 'string' && route.params.id.trim() !== '',
)

const LIMIT = 25
const HISTORY_LIMIT = 10
const COMMENT_LIMIT = 20
const MAX_COMMENT_BYTES = 4096

// ---- 过滤器（'' 表示不过滤；枚举值则作为单元素数组传给接口） ----
const severity = ref<Severity | ''>('')
const status = ref<FindingStatus | ''>('')
const serverId = ref('')
const assigneeFilter = ref('')
const detailReturnTo = ref<'' | 'dashboard'>('')
// `finding`只表示当前筛选首屏中的详情焦点，不进入Center查询，也不触发自动翻页。
const focusedFindingID = ref('')
const focusNotice = ref<string | null>(null)

// 状态下拉全量选项（键即枚举值，值为中文标签）。
const statusOptions = Object.entries(findingStatusLabels) as [FindingStatus, string][]

// ---- 键集分页与加载状态（手写，不用 Pagination 组件） ----
const rows = ref<Finding[]>([])
const nextBefore = ref<string | undefined>(undefined)
const nextBeforeId = ref<string | undefined>(undefined)
const loading = ref(false)
const loadingMore = ref(false)
const err = ref<string | null>(null)

// 当前展开的详情行；为空则不渲染详情面板。
const active = ref<Finding | null>(null)
const triageStatus = ref<FindingStatus>('open')
const updatingStatus = ref(false)
const statusUpdateError = ref<string | null>(null)
const assignment = ref<FindingAssignment | null>(null)
const assigneeUsers = ref<AssignableFindingUser[]>([])
const selectedAssigneeID = ref('')
const assignmentLoading = ref(false)
const assigneesLoading = ref(false)
const updatingAssignment = ref(false)
const assignmentError = ref<string | null>(null)
const historyItems = ref<FindingStatusHistoryEntry[]>([])
const historyNextBeforeID = ref<string | undefined>(undefined)
const historyLoading = ref(false)
const historyLoadingMore = ref(false)
const historyError = ref<string | null>(null)
const assignmentHistoryItems = ref<FindingAssignmentHistoryEntry[]>([])
const assignmentHistoryNextBeforeID = ref<string | undefined>(undefined)
const assignmentHistoryLoading = ref(false)
const assignmentHistoryLoadingMore = ref(false)
const assignmentHistoryError = ref<string | null>(null)
const comments = ref<FindingComment[]>([])
const commentsNextBeforeID = ref<string | undefined>(undefined)
const commentsLoading = ref(false)
const commentsLoadingMore = ref(false)
const commentSubmitting = ref(false)
const commentError = ref<string | null>(null)
const commentDraft = ref('')
const commentRequestID = ref('')
const selectedFindingIDs = ref<Set<string>>(new Set())
const batchStatus = ref<FindingStatus>('investigating')
const batchAssigneeID = ref('')
const batchUpdating = ref(false)
const batchAssignmentUpdating = ref(false)
const batchError = ref<string | null>(null)
const triageRoles = new Set(['analyst', 'admin', 'owner'])
const canTriage = computed(() => triageRoles.has(auth.role))
const commentBodyBytes = computed(() => new TextEncoder().encode(commentDraft.value.trim()).length)
const canSubmitComment = computed(
  () =>
    canTriage.value &&
    !commentSubmitting.value &&
    commentBodyBytes.value > 0 &&
    commentBodyBytes.value <= MAX_COMMENT_BYTES,
)
const selectedFindings = computed(() =>
  rows.value.filter((item) => selectedFindingIDs.value.has(item.id)),
)
const allLoadedSelected = computed(
  () => rows.value.length > 0 && rows.value.every((item) => selectedFindingIDs.value.has(item.id)),
)
const canSubmitBatch = computed(
  () =>
    canTriage.value &&
    !batchUpdating.value &&
    selectedFindings.value.length > 0 &&
    selectedFindings.value.some((item) => item.status !== batchStatus.value),
)
const canSubmitBatchAssignment = computed(
  () =>
    canTriage.value &&
    !batchAssignmentUpdating.value &&
    !batchUpdating.value &&
    selectedFindings.value.length > 0 &&
    selectedFindings.value.some((item) => (item.assignee_user_id ?? '') !== batchAssigneeID.value),
)

// 依据当前过滤器构造请求参数：空值一律转为 undefined，避免把空串发给后端。
function buildParams(): FindingListParams {
  const params: FindingListParams = { limit: LIMIT }
  if (severity.value) params.severity = [severity.value]
  if (status.value) params.status = [status.value]
  if (assigneeFilter.value) params.assignee = assigneeFilter.value
  const sid = serverId.value.trim()
  if (sid) params.server_id = sid
  return params
}

const uuidSelectorPattern =
  /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/
const findingStatuses = new Set<FindingStatus>(statusOptions.map(([value]) => value))
const findingSeverities = new Set<Severity>(severityOrder)

function singletonRouteValue(query: LocationQuery, key: string): string | null {
  const value = query[key]
  if (value === undefined || value === null) return ''
  if (Array.isArray(value)) return null
  return value.trim()
}

function normalizedRouteUUID(value: string): string | null {
  return uuidSelectorPattern.test(value) ? value.toLowerCase() : null
}

// hydrateRouteFilters只接受当前控制台可无歧义表达的单值筛选。重复键、未知枚举和
// 坏UUID不会被静默忽略或猜测；深链失败时保留固定错误且不发Finding列表请求。
function hydrateRouteFilters(query: LocationQuery): boolean {
  const severityValue = singletonRouteValue(query, 'severity')
  const statusValue = singletonRouteValue(query, 'status')
  const serverValue = singletonRouteValue(query, 'server_id')
  const assigneeValue = singletonRouteValue(query, 'assignee')
  const returnToValue = singletonRouteValue(query, 'return_to')
  const queryFindingValue = singletonRouteValue(query, 'finding')
  const pathFindingValue =
    typeof route.params.id === 'string'
      ? route.params.id.trim()
      : route.params.id === undefined
        ? ''
        : null
  if (
    severityValue === null ||
    statusValue === null ||
    serverValue === null ||
    assigneeValue === null ||
    returnToValue === null ||
    queryFindingValue === null ||
    pathFindingValue === null
  )
    return false
  if (severityValue && !findingSeverities.has(severityValue as Severity)) return false
  if (statusValue && !findingStatuses.has(statusValue as FindingStatus)) return false
  if (returnToValue && (returnToValue !== 'dashboard' || !isDedicatedDetail.value)) return false

  const normalizedServer = serverValue ? normalizedRouteUUID(serverValue) : ''
  if (normalizedServer === null) return false
  let normalizedAssignee = assigneeValue
  if (assigneeValue && assigneeValue !== 'me' && assigneeValue !== 'unassigned') {
    const id = normalizedRouteUUID(assigneeValue)
    if (id === null) return false
    normalizedAssignee = id
  }
  const normalizedQueryFinding = queryFindingValue ? normalizedRouteUUID(queryFindingValue) : ''
  const normalizedPathFinding = pathFindingValue ? normalizedRouteUUID(pathFindingValue) : ''
  if (normalizedQueryFinding === null || normalizedPathFinding === null) return false
  if (
    normalizedQueryFinding &&
    normalizedPathFinding &&
    normalizedQueryFinding !== normalizedPathFinding
  )
    return false
  const normalizedFinding = normalizedPathFinding || normalizedQueryFinding

  severity.value = severityValue as Severity | ''
  status.value = statusValue as FindingStatus | ''
  serverId.value = normalizedServer
  assigneeFilter.value = normalizedAssignee
  detailReturnTo.value = returnToValue as '' | 'dashboard'
  focusedFindingID.value = normalizedFinding
  return true
}

function filterRouteQuery(findingID = ''): LocationQueryRaw {
  const query: LocationQueryRaw = {}
  if (severity.value) query.severity = severity.value
  if (status.value) query.status = status.value
  const sid = serverId.value.trim()
  if (sid) query.server_id = sid
  if (assigneeFilter.value) query.assignee = assigneeFilter.value
  if (findingID) query.finding = findingID
  return query
}

function filterSignature(): string {
  return [severity.value, status.value, serverId.value.trim(), assigneeFilter.value].join('\u0000')
}

// UI筛选先写入URL，再读第一页；程序化replace触发的watch看到同一签名时不会重复请求。
// 浏览器前进/后退则由watch恢复不同签名并重新读取，选择集和双游标由load统一清空。
async function applyFilters(): Promise<void> {
  try {
    focusedFindingID.value = ''
    focusNotice.value = null
    await router.replace({ path: route.path, query: filterRouteQuery() })
    await load()
  } catch (e) {
    err.value = toMessage(e)
  }
}

// 首屏 / 刷新 / 改过滤：重置游标与列表，从头拉取第一页。
async function load(): Promise<void> {
  rows.value = []
  nextBefore.value = undefined
  nextBeforeId.value = undefined
  resetActiveFinding()
  selectedFindingIDs.value = new Set()
  loading.value = true
  err.value = null
  focusNotice.value = null
  try {
    if (isDedicatedDetail.value) {
      await restoreFocusedFinding(true)
      return
    }
    const page = await listFindings(buildParams())
    rows.value = page.items
    nextBefore.value = page.next_before
    nextBeforeId.value = page.next_before_id
    await restoreFocusedFinding()
  } catch (e) {
    err.value = toMessage(e)
  } finally {
    loading.value = false
  }
}

function toggleFindingSelection(id: string, checked: boolean): void {
  const next = new Set(selectedFindingIDs.value)
  if (checked) {
    if (!next.has(id) && next.size >= 100) {
      batchError.value = '单次最多选择 100 条告警'
      return
    }
    next.add(id)
  } else {
    next.delete(id)
  }
  selectedFindingIDs.value = next
  batchError.value = null
}

function toggleLoadedSelection(): void {
  if (allLoadedSelected.value) {
    selectedFindingIDs.value = new Set()
    batchError.value = null
    return
  }
  if (rows.value.length > 100) {
    batchError.value = '当前已加载超过 100 条，请手动选择不超过 100 条'
    return
  }
  selectedFindingIDs.value = new Set(rows.value.map((item) => item.id))
  batchError.value = null
}

async function saveBatchStatus(): Promise<void> {
  const selected = selectedFindings.value
  if (!canSubmitBatch.value || selected.length > 100) return
  batchUpdating.value = true
  batchError.value = null
  try {
    const result = await batchUpdateFindingStatus(
      batchStatus.value,
      selected.map((item) => ({ id: item.id, expected_version: item.version })),
    )
    const byID = new Map(result.items.map((item) => [item.id, item]))
    rows.value = rows.value.map((item) => {
      const updated = byID.get(item.id)
      return updated ? { ...item, status: updated.status, version: updated.version } : item
    })
    if (active.value) {
      const updated = byID.get(active.value.id)
      if (updated) {
        active.value = { ...active.value, status: updated.status, version: updated.version }
        triageStatus.value = updated.status
        await loadStatusHistory(active.value.id)
      }
    }
    selectedFindingIDs.value = new Set()
  } catch (e) {
    if (e instanceof ApiError && (e.status === 404 || e.status === 409)) {
      replaceFocusedFinding('')
      await load()
      batchError.value = '部分告警已变化或不可用，列表已刷新，请重新选择'
    } else {
      batchError.value = toMessage(e)
    }
  } finally {
    batchUpdating.value = false
  }
}

async function saveBatchAssignment(): Promise<void> {
  const selected = selectedFindings.value
  if (!canSubmitBatchAssignment.value || selected.length > 100) return
  batchAssignmentUpdating.value = true
  batchError.value = null
  try {
    const result = await batchUpdateFindingAssignment(
      batchAssigneeID.value || null,
      selected.map((item) => ({
        id: item.id,
        expected_assignment_version: item.assignment_version,
      })),
    )
    const byID = new Map(result.items.map((item) => [item.finding_id, item]))
    rows.value = rows.value.map((item) => {
      const updated = byID.get(item.id)
      return updated
        ? {
            ...item,
            assignee_user_id: updated.assignee_user_id,
            assignee_username: updated.assignee_username,
            assignee_active: updated.assignee_active,
            assignment_version: updated.assignment_version,
          }
        : item
    })
    if (active.value) {
      const updated = byID.get(active.value.id)
      if (updated) {
        active.value = {
          ...active.value,
          assignee_user_id: updated.assignee_user_id,
          assignee_username: updated.assignee_username,
          assignee_active: updated.assignee_active,
          assignment_version: updated.assignment_version,
        }
        assignment.value = updated
        selectedAssigneeID.value = updated.assignee_user_id ?? ''
        await loadAssignmentHistory(active.value.id)
      }
    }
    selectedFindingIDs.value = new Set()
  } catch (e) {
    if (e instanceof ApiError && (e.status === 404 || e.status === 409)) {
      replaceFocusedFinding('')
      await load()
      batchError.value = '部分告警负责人已变化或不可用，列表已刷新，请重新选择'
    } else {
      batchError.value = toMessage(e)
    }
  } finally {
    batchAssignmentUpdating.value = false
  }
}

// 加载更多：时间与 UUID 必须成对回传；缺一时失败关闭，避免退回会漏同时间戳行的旧游标。
async function loadMore(): Promise<void> {
  if (!nextBefore.value || !nextBeforeId.value) return
  loadingMore.value = true
  err.value = null
  try {
    const page = await listFindings({
      ...buildParams(),
      before: nextBefore.value,
      before_id: nextBeforeId.value,
    })
    rows.value = rows.value.concat(page.items)
    nextBefore.value = page.next_before
    nextBeforeId.value = page.next_before_id
    if (focusedFindingID.value && !active.value) void restoreFocusedFinding()
  } catch (e) {
    err.value = toMessage(e)
  } finally {
    loadingMore.value = false
  }
}

onMounted(() => {
  if (hydrateRouteFilters(route.query)) void load()
  else err.value = '筛选链接参数无效'
  if (canTriage.value) void loadAssignees()
})

watch(
  () => [route.query, route.params.id] as const,
  ([query, routeID], previousRoute) => {
    const previous = filterSignature()
    const previousFocus = focusedFindingID.value
    if (!hydrateRouteFilters(query)) {
      rows.value = []
      focusedFindingID.value = ''
      detailReturnTo.value = ''
      focusNotice.value = null
      resetActiveFinding()
      selectedFindingIDs.value = new Set()
      nextBefore.value = undefined
      nextBeforeId.value = undefined
      err.value = '筛选链接参数无效'
      return
    }
    const wasDedicated = typeof previousRoute?.[1] === 'string' && previousRoute[1].trim() !== ''
    const nowDedicated = typeof routeID === 'string' && routeID.trim() !== ''
    if (filterSignature() !== previous || wasDedicated !== nowDedicated) void load()
    else if (focusedFindingID.value !== previousFocus)
      void restoreFocusedFinding(isDedicatedDetail.value)
  },
)

// 详情切换统一清理所有异步子面板。各加载函数还会在await后复核active ID，旧请求
// 即使晚返回也不能覆盖浏览器前进/后退刚恢复的新告警。
function resetActiveFinding(): void {
  copiedKey.value = null
  statusUpdateError.value = null
  assignmentError.value = null
  assignment.value = null
  selectedAssigneeID.value = ''
  active.value = null
  historyItems.value = []
  historyNextBeforeID.value = undefined
  historyError.value = null
  assignmentHistoryItems.value = []
  assignmentHistoryNextBeforeID.value = undefined
  assignmentHistoryError.value = null
  comments.value = []
  commentsNextBeforeID.value = undefined
  commentError.value = null
  commentDraft.value = ''
  commentRequestID.value = ''
}

function activateFinding(item: Finding): void {
  if (active.value?.id === item.id) {
    active.value = item
    return
  }
  resetActiveFinding()
  active.value = item
  triageStatus.value = item.status
  void loadStatusHistory(item.id)
  void loadAssignmentHistory(item.id)
  void loadAssignment(item.id)
  void loadComments(item.id)
}

async function restoreFocusedFinding(forceExact = false): Promise<void> {
  focusNotice.value = null
  if (!focusedFindingID.value) {
    resetActiveFinding()
    return
  }
  const requestedID = focusedFindingID.value
  const match = rows.value.find((item) => item.id.toLowerCase() === requestedID)
  if (match && !forceExact) {
    activateFinding(match)
    return
  }
  resetActiveFinding()
  focusNotice.value = '正在加载告警详情…'
  try {
    const item = await getFinding(requestedID)
    if (focusedFindingID.value !== requestedID) return
    activateFinding(item)
    focusNotice.value = null
  } catch (e) {
    if (focusedFindingID.value !== requestedID) return
    focusNotice.value =
      e instanceof ApiError && e.status === 404
        ? '告警不存在或无权访问'
        : '告警详情加载失败，请重试'
  }
}

function replaceFocusedFinding(id: string): void {
  focusedFindingID.value = id
  focusNotice.value = null
  const target = id
    ? { name: 'finding-detail', params: { id }, query: filterRouteQuery() }
    : { path: '/findings', query: filterRouteQuery() }
  void router.replace(target).catch((e: unknown) => (focusNotice.value = toMessage(e)))
}

// 点击行：展开/收起详情，同时把焦点写入可复制、可前进/后退恢复的URL。
function onRowClick(item: Finding): void {
  if (active.value?.id === item.id) {
    resetActiveFinding()
    replaceFocusedFinding('')
    return
  }
  activateFinding(item)
  replaceFocusedFinding(item.id.toLowerCase())
}

function closeActiveFinding(): void {
  resetActiveFinding()
  if (isDedicatedDetail.value && detailReturnTo.value === 'dashboard') {
    detailReturnTo.value = ''
    void router
      .replace({ name: 'dashboard' })
      .catch((e: unknown) => (focusNotice.value = toMessage(e)))
    return
  }
  replaceFocusedFinding('')
}

async function loadComments(id: string, append = false): Promise<void> {
  if (append) commentsLoadingMore.value = true
  else commentsLoading.value = true
  commentError.value = null
  try {
    const page = await listFindingComments(id, {
      limit: COMMENT_LIMIT,
      ...(append && commentsNextBeforeID.value ? { before_id: commentsNextBeforeID.value } : {}),
    })
    if (active.value?.id !== id) return
    comments.value = append ? comments.value.concat(page.items) : page.items
    commentsNextBeforeID.value = page.next_before_id
  } catch (e) {
    if (active.value?.id === id) commentError.value = toMessage(e)
  } finally {
    if (active.value?.id === id) {
      commentsLoading.value = false
      commentsLoadingMore.value = false
    }
  }
}

function newCommentRequestID(): string {
  const bytes = new Uint8Array(16)
  globalThis.crypto.getRandomValues(bytes)
  bytes[6] = (bytes[6] & 0x0f) | 0x40
  bytes[8] = (bytes[8] & 0x3f) | 0x80
  const hex = Array.from(bytes, (value) => value.toString(16).padStart(2, '0')).join('')
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`
}

function onCommentInput(): void {
  // 编辑正文后不能复用旧正文的幂等身份；网络失败且正文未变时则保留该身份。
  commentRequestID.value = ''
  commentError.value = null
}

async function submitComment(): Promise<void> {
  const current = active.value
  const body = commentDraft.value.trim()
  if (!current || !canSubmitComment.value) return
  if (!commentRequestID.value) commentRequestID.value = newCommentRequestID()
  commentSubmitting.value = true
  commentError.value = null
  try {
    await createFindingComment(current.id, commentRequestID.value, body)
    if (active.value?.id !== current.id) return
    commentDraft.value = ''
    commentRequestID.value = ''
    await loadComments(current.id)
  } catch (e) {
    if (active.value?.id !== current.id) return
    if (e instanceof ApiError && e.status === 409) {
      commentRequestID.value = ''
      commentError.value = '评论请求标识已冲突，请重新提交'
    } else {
      commentError.value = toMessage(e)
    }
  } finally {
    if (active.value?.id === current.id) commentSubmitting.value = false
  }
}

async function loadAssignees(): Promise<void> {
  if (!canTriage.value || assigneesLoading.value) return
  assigneesLoading.value = true
  try {
    const page = await listFindingAssignees()
    assigneeUsers.value = page.items
  } catch (e) {
    const message = toMessage(e)
    assignmentError.value = message
    batchError.value = message
  } finally {
    assigneesLoading.value = false
  }
}

async function loadAssignment(id: string): Promise<void> {
  assignmentLoading.value = true
  assignmentError.value = null
  try {
    const current = await getFindingAssignment(id)
    if (active.value?.id !== id) return
    assignment.value = current
    selectedAssigneeID.value = current.assignee_user_id ?? ''
    applyAssignmentToFinding(current)
  } catch (e) {
    if (active.value?.id === id) assignmentError.value = toMessage(e)
  } finally {
    if (active.value?.id === id) assignmentLoading.value = false
  }
}

function applyAssignmentToFinding(current: FindingAssignment): void {
  rows.value = rows.value.map((item) =>
    item.id === current.finding_id
      ? {
          ...item,
          assignee_user_id: current.assignee_user_id,
          assignee_username: current.assignee_username,
          assignee_active: current.assignee_active,
          assignment_version: current.assignment_version,
        }
      : item,
  )
  if (active.value?.id === current.finding_id) {
    active.value = {
      ...active.value,
      assignee_user_id: current.assignee_user_id,
      assignee_username: current.assignee_username,
      assignee_active: current.assignee_active,
      assignment_version: current.assignment_version,
    }
  }
}

async function loadStatusHistory(id: string, append = false): Promise<void> {
  if (append) historyLoadingMore.value = true
  else historyLoading.value = true
  historyError.value = null
  try {
    const page = await listFindingStatusHistory(id, {
      limit: HISTORY_LIMIT,
      ...(append && historyNextBeforeID.value ? { before_id: historyNextBeforeID.value } : {}),
    })
    // A rapid row switch may finish an older request after the new detail opened.
    if (active.value?.id !== id) return
    historyItems.value = append ? historyItems.value.concat(page.items) : page.items
    historyNextBeforeID.value = page.next_before_id
  } catch (e) {
    if (active.value?.id === id) historyError.value = toMessage(e)
  } finally {
    if (active.value?.id === id) {
      historyLoading.value = false
      historyLoadingMore.value = false
    }
  }
}

async function loadAssignmentHistory(id: string, append = false): Promise<void> {
  if (append) assignmentHistoryLoadingMore.value = true
  else assignmentHistoryLoading.value = true
  assignmentHistoryError.value = null
  try {
    const page = await listFindingAssignmentHistory(id, {
      limit: HISTORY_LIMIT,
      ...(append && assignmentHistoryNextBeforeID.value
        ? { before_id: assignmentHistoryNextBeforeID.value }
        : {}),
    })
    if (active.value?.id !== id) return
    assignmentHistoryItems.value = append
      ? assignmentHistoryItems.value.concat(page.items)
      : page.items
    assignmentHistoryNextBeforeID.value = page.next_before_id
  } catch (e) {
    if (active.value?.id === id) assignmentHistoryError.value = toMessage(e)
  } finally {
    if (active.value?.id === id) {
      assignmentHistoryLoading.value = false
      assignmentHistoryLoadingMore.value = false
    }
  }
}

function assignmentHistoryLabel(id?: string, username?: string): string {
  if (!id) return '未分配'
  return username || shortId(id)
}

async function saveStatus(): Promise<void> {
  const current = active.value
  if (!current || !canTriage.value || triageStatus.value === current.status) return
  updatingStatus.value = true
  statusUpdateError.value = null
  try {
    const updated = await updateFindingStatus(current.id, triageStatus.value, current.version)
    rows.value = rows.value.map((item) =>
      item.id === updated.id ? { ...item, status: updated.status, version: updated.version } : item,
    )
    active.value = { ...current, status: updated.status, version: updated.version }
    triageStatus.value = updated.status
    await loadStatusHistory(current.id)
  } catch (e) {
    if (e instanceof ApiError && e.status === 409) {
      replaceFocusedFinding('')
      await load()
      if (!err.value) err.value = '告警已被其他用户更新，请重新打开后确认最新状态'
    } else {
      statusUpdateError.value = toMessage(e)
    }
  } finally {
    updatingStatus.value = false
  }
}

async function saveAssignment(): Promise<void> {
  const currentFinding = active.value
  const currentAssignment = assignment.value
  if (
    !currentFinding ||
    !currentAssignment ||
    !canTriage.value ||
    selectedAssigneeID.value === (currentAssignment.assignee_user_id ?? '')
  )
    return
  updatingAssignment.value = true
  assignmentError.value = null
  try {
    const updated = await updateFindingAssignment(
      currentFinding.id,
      selectedAssigneeID.value || null,
      currentAssignment.assignment_version,
    )
    if (active.value?.id !== currentFinding.id) return
    assignment.value = updated
    selectedAssigneeID.value = updated.assignee_user_id ?? ''
    applyAssignmentToFinding(updated)
    await loadAssignmentHistory(currentFinding.id)
  } catch (e) {
    if (e instanceof ApiError && e.status === 409) {
      await loadAssignment(currentFinding.id)
      if (!assignmentError.value) assignmentError.value = '负责人已被其他用户修改，请确认最新结果'
    } else if (active.value?.id === currentFinding.id) {
      assignmentError.value = toMessage(e)
    }
  } finally {
    if (active.value?.id === currentFinding.id) updatingAssignment.value = false
  }
}

// 详情面板内点击服务器 ID：跳转到对应服务器详情。
function goServer(id: string): void {
  router.push({ name: 'server-detail', params: { id } })
}

// 将当前展开告警的关联实体蒸馏为去重、归类的 IOC 交接块——复用攻击链的纯提取器
// extractIocs（把实体视为单事件时间线的 entity_after 快照），使单条告警的指标能一键
// 交接到工单。无实体时为 null；空值会被提取器自行跳过。
const iocReport = computed(() =>
  active.value?.entities
    ? extractIocs({ timeline: [{ entity_after: active.value.entities }] })
    : null,
)

// 复制交接块：raw 原样；defanged 失活网络定位符（IP/域名/URL 加括号），便于粘贴到
// 工单/聊天而不产生可点击的活链接。守护式剪贴板与“已复制”瞬态标记由 useCopy 托管，
// copiedKey 决定哪个按钮临时显示“已复制”。
const { copiedKey, copy } = useCopy()
function copyIocs(kind: 'raw' | 'defanged'): void {
  const report = iocReport.value
  if (!report) return
  const text = kind === 'defanged' ? defangedCopyText(report) : report.copyText
  void copy(text, kind)
}

const columns: Column<Finding>[] = [
  { key: 'id', label: '选择', width: '64px', align: 'center' },
  { key: 'severity', label: '严重度', width: '96px' },
  { key: 'title', label: '告警' },
  { key: 'type', label: '类型', width: '170px' },
  { key: 'score', label: '评分', width: '80px', align: 'right', mono: true },
  { key: 'status', label: '状态', width: '110px' },
  { key: 'assignee_username', label: '负责人', width: '130px' },
  { key: 'created_at', label: '时间', width: '130px' },
]
</script>

<template>
  <div class="page">
    <div class="page-head">
      <div>
        <div class="page-title">{{ isDedicatedDetail ? '告警详情' : '威胁告警' }}</div>
        <div class="page-subtitle">
          {{ isDedicatedDetail ? '租户范围内的稳定告警地址' : '主机与 Web 侧检测到的安全告警' }}
        </div>
      </div>
      <button class="btn btn-sm" type="button" :disabled="loading" @click="load">刷新</button>
    </div>

    <div v-if="canTriage && !isDedicatedDetail" class="batch-toolbar">
      <button
        class="btn btn-sm"
        type="button"
        :disabled="loading || batchUpdating || batchAssignmentUpdating"
        @click="toggleLoadedSelection"
      >
        {{ allLoadedSelected ? '清空选择' : '选择已加载' }}
      </button>
      <span class="batch-count">已选 {{ selectedFindings.length }} 条</span>
      <select
        v-model="batchStatus"
        class="select batch-select"
        :disabled="batchUpdating || batchAssignmentUpdating"
      >
        <option v-for="[value, label] in statusOptions" :key="value" :value="value">
          {{ label }}
        </option>
      </select>
      <button
        class="btn btn-primary btn-sm"
        type="button"
        :disabled="!canSubmitBatch"
        @click="saveBatchStatus"
      >
        {{ batchUpdating ? '批量提交中…' : '批量更新状态' }}
      </button>
      <span class="batch-divider" aria-hidden="true"></span>
      <select
        v-model="batchAssigneeID"
        class="select batch-assignee-select"
        :disabled="batchAssignmentUpdating || assigneesLoading"
      >
        <option value="">未分配</option>
        <option v-for="user in assigneeUsers" :key="user.id" :value="user.id">
          {{ user.username }}（{{ user.role }}）
        </option>
      </select>
      <button
        class="btn btn-primary btn-sm batch-assignment-submit"
        type="button"
        :disabled="!canSubmitBatchAssignment"
        @click="saveBatchAssignment"
      >
        {{ batchAssignmentUpdating ? '批量分配中…' : '批量分配负责人' }}
      </button>
    </div>
    <p v-if="batchError && !isDedicatedDetail" class="triage-error batch-error" role="alert">
      {{ batchError }}
    </p>

    <div v-if="!isDedicatedDetail" class="filter-bar">
      <label class="label" for="finding-severity">严重度</label>
      <select
        id="finding-severity"
        v-model="severity"
        class="select filter-select"
        @change="applyFilters"
      >
        <option value="">全部</option>
        <option v-for="s in severityOrder" :key="s" :value="s">{{ severityLabels[s] }}</option>
      </select>

      <label class="label" for="finding-status">状态</label>
      <select
        id="finding-status"
        v-model="status"
        class="select filter-select"
        @change="applyFilters"
      >
        <option value="">全部</option>
        <option v-for="[value, label] in statusOptions" :key="value" :value="value">
          {{ label }}
        </option>
      </select>

      <label class="label" for="finding-assignee">负责人</label>
      <select
        id="finding-assignee"
        v-model="assigneeFilter"
        class="select filter-select finding-assignee-filter"
        @change="applyFilters"
      >
        <option value="">全部</option>
        <option value="me">我的告警</option>
        <option value="unassigned">未分配</option>
        <option v-for="user in assigneeUsers" :key="user.id" :value="user.id">
          {{ user.username }}（{{ user.role }}）
        </option>
      </select>

      <label class="label" for="finding-server">服务器</label>
      <input
        id="finding-server"
        v-model="serverId"
        class="input filter-input"
        placeholder="服务器 ID（回车过滤）"
        @keyup.enter="applyFilters"
      />
    </div>
    <p v-if="focusNotice" class="triage-error focus-notice" role="status">
      {{ focusNotice }}
    </p>
    <p v-if="err && isDedicatedDetail" class="triage-error detail-route-error" role="alert">
      {{ err }}
    </p>

    <!-- 详情面板：仅在选中某行时渲染 -->
    <section v-if="active" class="card detail-card">
      <div class="card-header">
        <div class="detail-head">
          <SeverityBadge :severity="active.severity" />
          <span class="detail-title truncate" :title="active.title">{{ active.title }}</span>
          <StatusBadge :status="active.status" kind="finding" />
        </div>
        <button
          class="btn btn-sm btn-ghost"
          type="button"
          :aria-label="detailReturnTo === 'dashboard' ? '返回概览' : '关闭详情'"
          @click="closeActiveFinding"
        >
          {{ detailReturnTo === 'dashboard' ? '返回概览' : '关闭' }}
        </button>
      </div>
      <div class="card-pad">
        <dl class="detail-grid">
          <div class="detail-item">
            <dt class="detail-label">类型</dt>
            <dd class="detail-value">{{ active.type }}</dd>
          </div>
          <div class="detail-item">
            <dt class="detail-label">评分</dt>
            <dd class="detail-value mono">{{ formatNumber(active.score) }}</dd>
          </div>
          <div class="detail-item">
            <dt class="detail-label">置信度</dt>
            <dd class="detail-value mono">{{ formatNumber(active.confidence) }}</dd>
          </div>
          <div class="detail-item">
            <dt class="detail-label">服务器</dt>
            <dd class="detail-value">
              <button type="button" class="link-btn mono" @click="goServer(active.server_id)">
                {{ active.server_id }}
              </button>
            </dd>
          </div>
          <div class="detail-item">
            <dt class="detail-label">发现时间</dt>
            <dd class="detail-value">{{ formatDateTime(active.created_at) }}</dd>
          </div>
          <div class="detail-item">
            <dt class="detail-label">负责人</dt>
            <dd class="detail-value">
              <span v-if="assignmentLoading" class="muted">加载中…</span>
              <span v-else-if="assignment?.assignee_user_id">
                {{ assignment.assignee_username || shortId(assignment.assignee_user_id) }}
                <span v-if="!assignment.assignee_active" class="assignee-inactive"
                  >（账户已停用）</span
                >
              </span>
              <span v-else class="muted">未分配</span>
            </dd>
          </div>
        </dl>

        <div v-if="canTriage" class="triage-panel">
          <div>
            <div class="detail-label">处置状态</div>
            <div class="triage-help">状态更新会校验版本，并与审计记录在同一事务提交。</div>
          </div>
          <select v-model="triageStatus" class="select triage-select" :disabled="updatingStatus">
            <option v-for="[value, label] in statusOptions" :key="value" :value="value">
              {{ label }}
            </option>
          </select>
          <button
            class="btn btn-primary btn-sm"
            type="button"
            :disabled="updatingStatus || triageStatus === active.status"
            @click="saveStatus"
          >
            {{ updatingStatus ? '保存中…' : '更新状态' }}
          </button>
        </div>
        <p v-if="statusUpdateError" class="triage-error" role="alert">{{ statusUpdateError }}</p>

        <div v-if="canTriage" class="triage-panel assignment-panel">
          <div>
            <div class="detail-label">分配负责人</div>
            <div class="triage-help">只能选择本组织当前有效账户；清空选择可解除分配。</div>
          </div>
          <select
            v-model="selectedAssigneeID"
            class="select triage-select assignee-select"
            :disabled="assignmentLoading || assigneesLoading || updatingAssignment"
          >
            <option value="">未分配</option>
            <option v-for="user in assigneeUsers" :key="user.id" :value="user.id">
              {{ user.username }}（{{ user.role }}）
            </option>
          </select>
          <button
            class="btn btn-primary btn-sm assignment-save"
            type="button"
            :disabled="
              !assignment ||
              assignmentLoading ||
              assigneesLoading ||
              updatingAssignment ||
              selectedAssigneeID === (assignment.assignee_user_id || '')
            "
            @click="saveAssignment"
          >
            {{ updatingAssignment ? '保存中…' : '保存负责人' }}
          </button>
        </div>
        <p v-if="assignmentError" class="triage-error" role="alert">{{ assignmentError }}</p>

        <div class="detail-block history-block assignment-history-block">
          <div class="history-head">
            <div>
              <div class="detail-label">负责人历史</div>
              <div class="triage-help">显示名为当前值，稳定用户 ID 与版本链才是审计身份。</div>
            </div>
            <button
              class="btn btn-sm btn-ghost"
              type="button"
              :disabled="assignmentHistoryLoading"
              @click="loadAssignmentHistory(active.id)"
            >
              刷新
            </button>
          </div>
          <div v-if="assignmentHistoryLoading" class="history-empty muted">正在加载负责人历史…</div>
          <p v-else-if="assignmentHistoryError" class="triage-error" role="alert">
            {{ assignmentHistoryError }}
          </p>
          <div v-else-if="!assignmentHistoryItems.length" class="history-empty muted">
            暂无负责人变更记录
          </div>
          <ol v-else class="history-list">
            <li v-for="item in assignmentHistoryItems" :key="item.audit_id" class="history-item">
              <div class="history-change">
                <span :title="item.from_assignee_user_id">{{
                  assignmentHistoryLabel(item.from_assignee_user_id, item.from_assignee_username)
                }}</span>
                <span aria-hidden="true">→</span>
                <span :title="item.to_assignee_user_id">{{
                  assignmentHistoryLabel(item.to_assignee_user_id, item.to_assignee_username)
                }}</span>
              </div>
              <div class="history-meta">
                <span :title="item.actor_user_id">{{
                  item.actor_username || shortId(item.actor_user_id)
                }}</span>
                <span class="mono"
                  >v{{ item.from_assignment_version }}→v{{ item.to_assignment_version }}</span
                >
                <time :datetime="item.created_at" :title="formatDateTime(item.created_at)">
                  {{ formatRelative(item.created_at) }}
                </time>
              </div>
            </li>
          </ol>
          <div v-if="assignmentHistoryNextBeforeID" class="history-more">
            <button
              class="btn btn-sm"
              type="button"
              :disabled="assignmentHistoryLoadingMore"
              @click="loadAssignmentHistory(active.id, true)"
            >
              {{ assignmentHistoryLoadingMore ? '加载中…' : '加载更早记录' }}
            </button>
          </div>
        </div>

        <div class="detail-block history-block">
          <div class="history-head">
            <div>
              <div class="detail-label">处置历史</div>
              <div class="triage-help">
                按提交顺序展示；用户名为当前显示名，用户 ID 才是审计身份。
              </div>
            </div>
            <button
              class="btn btn-sm btn-ghost"
              type="button"
              :disabled="historyLoading"
              @click="loadStatusHistory(active.id)"
            >
              刷新
            </button>
          </div>
          <div v-if="historyLoading" class="history-empty muted">正在加载处置历史…</div>
          <p v-else-if="historyError" class="triage-error" role="alert">{{ historyError }}</p>
          <div v-else-if="!historyItems.length" class="history-empty muted">暂无状态变更记录</div>
          <ol v-else class="history-list">
            <li v-for="item in historyItems" :key="item.audit_id" class="history-item">
              <div class="history-change">
                <StatusBadge :status="item.from_status" kind="finding" />
                <span aria-hidden="true">→</span>
                <StatusBadge :status="item.to_status" kind="finding" />
              </div>
              <div class="history-meta">
                <span :title="item.actor_user_id">{{
                  item.actor_username || shortId(item.actor_user_id)
                }}</span>
                <span class="mono">v{{ item.from_version }}→v{{ item.to_version }}</span>
                <time :datetime="item.created_at" :title="formatDateTime(item.created_at)">
                  {{ formatRelative(item.created_at) }}
                </time>
              </div>
            </li>
          </ol>
          <div v-if="historyNextBeforeID" class="history-more">
            <button
              class="btn btn-sm"
              type="button"
              :disabled="historyLoadingMore"
              @click="loadStatusHistory(active.id, true)"
            >
              {{ historyLoadingMore ? '加载中…' : '加载更早记录' }}
            </button>
          </div>
        </div>

        <div class="detail-block comments-block">
          <div class="history-head">
            <div>
              <div class="detail-label">协作评论</div>
              <div class="triage-help">评论只追加、不可编辑或删除；用户名为当前显示名。</div>
            </div>
            <button
              class="btn btn-sm btn-ghost"
              type="button"
              :disabled="commentsLoading"
              @click="loadComments(active.id)"
            >
              刷新
            </button>
          </div>
          <form v-if="canTriage" class="comment-form" @submit.prevent="submitComment">
            <textarea
              v-model="commentDraft"
              class="input comment-input"
              rows="3"
              maxlength="4096"
              placeholder="补充研判结论、交接信息或处置说明…"
              :disabled="commentSubmitting"
              @input="onCommentInput"
            />
            <div class="comment-actions">
              <span :class="{ 'comment-over': commentBodyBytes > MAX_COMMENT_BYTES }">
                {{ commentBodyBytes }}/{{ MAX_COMMENT_BYTES }} 字节
              </span>
              <button class="btn btn-primary btn-sm" type="submit" :disabled="!canSubmitComment">
                {{ commentSubmitting ? '提交中…' : '追加评论' }}
              </button>
            </div>
          </form>
          <p v-if="commentError" class="triage-error" role="alert">{{ commentError }}</p>
          <div v-if="commentsLoading" class="history-empty muted">正在加载评论…</div>
          <div v-else-if="!comments.length" class="history-empty muted">暂无评论</div>
          <ol v-else class="comment-list">
            <li v-for="comment in comments" :key="comment.comment_id" class="comment-item">
              <div class="comment-meta">
                <span :title="comment.actor_user_id">{{ comment.actor_username }}</span>
                <time :datetime="comment.created_at" :title="formatDateTime(comment.created_at)">
                  {{ formatRelative(comment.created_at) }}
                </time>
              </div>
              <p class="comment-body">{{ comment.body }}</p>
            </li>
          </ol>
          <div v-if="commentsNextBeforeID" class="history-more">
            <button
              class="btn btn-sm"
              type="button"
              :disabled="commentsLoadingMore"
              @click="loadComments(active.id, true)"
            >
              {{ commentsLoadingMore ? '加载中…' : '加载更早评论' }}
            </button>
          </div>
        </div>

        <div v-if="active.description" class="detail-block">
          <div class="detail-label">描述</div>
          <p class="detail-text">{{ active.description }}</p>
        </div>

        <div v-if="active.ai_summary" class="detail-block">
          <div class="detail-label">AI 研判</div>
          <p class="detail-text">{{ active.ai_summary }}</p>
        </div>

        <div v-if="active.entities && Object.keys(active.entities).length" class="detail-block">
          <div class="entity-head">
            <div class="detail-label">关联实体</div>
            <div v-if="iocReport && iocReport.total" class="entity-actions">
              <button
                class="btn btn-sm"
                type="button"
                title="复制归类后的指标交接块（IP/文件/持久化…）"
                @click="copyIocs('raw')"
              >
                {{ copiedKey === 'raw' ? '已复制' : '复制指标' }}
              </button>
              <button
                class="btn btn-sm"
                type="button"
                title="复制去毒化指标：IP/域名/URL 会被括号失活，便于粘贴到工单或聊天而不误点"
                @click="copyIocs('defanged')"
              >
                {{ copiedKey === 'defanged' ? '已复制' : '复制去毒化' }}
              </button>
            </div>
          </div>
          <div class="entity-list">
            <div v-for="(val, key) in active.entities" :key="key" class="entity-row">
              <span class="entity-key mono">{{ key }}</span>
              <span class="entity-val mono">{{ val }}</span>
            </div>
          </div>
        </div>
      </div>
    </section>

    <section v-if="!isDedicatedDetail" class="card">
      <AsyncState
        :loading="loading && !rows.length"
        :error="err"
        :empty="!loading && !rows.length && !err"
        empty-text="暂无告警"
        @retry="load"
      >
        <DataTable
          :columns="columns"
          :rows="rows"
          :row-key="(f) => f.id"
          clickable
          @row-click="onRowClick"
        >
          <template #cell-id="{ item }">
            <input
              class="finding-select"
              type="checkbox"
              :checked="selectedFindingIDs.has(item.id)"
              :aria-label="`选择告警 ${item.title}`"
              @click.stop
              @change="toggleFindingSelection(item.id, ($event.target as HTMLInputElement).checked)"
            />
          </template>
          <template #cell-severity="{ item }">
            <SeverityBadge :severity="item.severity" />
          </template>

          <template #cell-title="{ item }">
            <div class="cell-title truncate" :title="item.title">{{ item.title }}</div>
            <span class="mono faint cell-server">{{ shortId(item.server_id) }}</span>
          </template>

          <template #cell-status="{ item }">
            <StatusBadge :status="item.status" kind="finding" />
          </template>

          <template #cell-assignee_username="{ item }">
            <span v-if="item.assignee_user_id" :title="item.assignee_user_id">
              {{ item.assignee_username || shortId(item.assignee_user_id) }}
              <span v-if="!item.assignee_active" class="assignee-inactive">*</span>
            </span>
            <span v-else class="faint">未分配</span>
          </template>

          <template #cell-created_at="{ item }">
            <span :title="formatDateTime(item.created_at)">{{
              formatRelative(item.created_at)
            }}</span>
          </template>
        </DataTable>

        <div v-if="nextBefore && nextBeforeId" class="load-more">
          <button class="btn btn-sm" type="button" :disabled="loadingMore" @click="loadMore">
            {{ loadingMore ? '加载中…' : '加载更多' }}
          </button>
        </div>
      </AsyncState>
    </section>
  </div>
</template>

<style scoped>
/* 过滤下拉只取内容所需宽度，与 ChainsView 保持一致。 */
.filter-select {
  width: auto;
  min-width: 140px;
}
.filter-input {
  width: auto;
  min-width: 220px;
}
.batch-toolbar {
  display: flex;
  align-items: center;
  gap: var(--sp-3);
  margin-bottom: var(--sp-3);
  flex-wrap: wrap;
}
.batch-divider {
  width: 1px;
  align-self: stretch;
  background: var(--c-border);
}
.batch-assignee-select {
  min-width: 180px;
}
.batch-count {
  color: var(--c-text-muted);
  font-size: var(--fs-sm);
}
.batch-select {
  width: auto;
  min-width: 140px;
}
.batch-error {
  margin: calc(-1 * var(--sp-1)) 0 var(--sp-3);
}
.finding-select {
  width: 16px;
  height: 16px;
  accent-color: var(--c-accent);
}

/* ---- 详情面板 ---- */
.detail-card {
  margin-bottom: var(--sp-5);
}
.detail-head {
  display: flex;
  align-items: center;
  gap: var(--sp-3);
  min-width: 0;
}
.detail-title {
  font-size: var(--fs-lg);
  font-weight: 600;
  max-width: 640px;
}
.detail-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
  gap: var(--sp-4);
  margin: 0;
}
.detail-item {
  min-width: 0;
}
.detail-label {
  font-size: var(--fs-sm);
  color: var(--c-text-muted);
  font-weight: 500;
  margin-bottom: var(--sp-1);
}
.detail-value {
  margin: 0;
  font-size: var(--fs-md);
  word-break: break-word;
}
.detail-block {
  margin-top: var(--sp-5);
}
.triage-panel {
  display: flex;
  align-items: end;
  gap: var(--sp-3);
  margin-top: var(--sp-5);
  padding: var(--sp-3);
  border: 1px solid var(--c-border);
  border-radius: var(--r-md);
  background: var(--c-surface-2);
  flex-wrap: wrap;
}
.triage-panel > :first-child {
  flex: 1 1 260px;
}
.triage-help {
  color: var(--c-text-muted);
  font-size: var(--fs-xs);
}
.triage-select {
  width: auto;
  min-width: 150px;
}
.assignment-panel {
  margin-top: var(--sp-3);
}
.assignee-select {
  min-width: 240px;
}
.assignee-inactive {
  color: var(--c-warning);
  font-size: var(--fs-xs);
}
.triage-error {
  margin: var(--sp-2) 0 0;
  color: var(--c-danger);
  font-size: var(--fs-sm);
}
.history-block {
  padding: var(--sp-3);
  border: 1px solid var(--c-border);
  border-radius: var(--r-md);
}
.comments-block {
  padding: var(--sp-3);
  border: 1px solid var(--c-border);
  border-radius: var(--r-md);
}
.comment-form {
  margin-top: var(--sp-3);
}
.comment-input {
  width: 100%;
  min-height: 84px;
  resize: vertical;
  line-height: var(--lh-normal);
}
.comment-actions,
.comment-meta {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: var(--sp-3);
}
.comment-actions {
  margin-top: var(--sp-2);
  color: var(--c-text-muted);
  font-size: var(--fs-xs);
}
.comment-over {
  color: var(--c-danger);
}
.comment-list {
  list-style: none;
  margin: var(--sp-3) 0 0;
  padding: 0;
  display: flex;
  flex-direction: column;
  gap: var(--sp-3);
}
.comment-item {
  padding-top: var(--sp-3);
  border-top: 1px solid var(--c-border);
}
.comment-meta {
  justify-content: flex-start;
  color: var(--c-text-muted);
  font-size: var(--fs-xs);
}
.comment-body {
  margin: var(--sp-2) 0 0;
  white-space: pre-wrap;
  overflow-wrap: anywhere;
  line-height: var(--lh-normal);
}
.history-head,
.history-change,
.history-meta {
  display: flex;
  align-items: center;
}
.history-head {
  justify-content: space-between;
  gap: var(--sp-3);
}
.history-head .detail-label {
  margin-bottom: 0;
}
.history-list {
  list-style: none;
  margin: var(--sp-3) 0 0;
  padding: 0;
  display: flex;
  flex-direction: column;
  gap: var(--sp-2);
}
.history-item {
  display: flex;
  justify-content: space-between;
  gap: var(--sp-3);
  padding: var(--sp-2) 0;
  border-top: 1px solid var(--c-border);
  flex-wrap: wrap;
}
.history-change,
.history-meta {
  gap: var(--sp-2);
}
.history-meta {
  color: var(--c-text-muted);
  font-size: var(--fs-xs);
  flex-wrap: wrap;
}
.history-empty {
  padding: var(--sp-3) 0 0;
  font-size: var(--fs-sm);
}
.history-more {
  display: flex;
  justify-content: center;
  padding-top: var(--sp-3);
}
.detail-text {
  margin: 0;
  font-size: var(--fs-md);
  line-height: var(--lh-normal);
  color: var(--c-text);
  white-space: pre-wrap;
}

/* 服务器 ID 以链接样式呈现的按钮（跳转到服务器详情）。 */
.link-btn {
  background: transparent;
  border: none;
  padding: 0;
  color: var(--c-accent);
  cursor: pointer;
  font: inherit;
  font-family: var(--font-mono);
  font-size: var(--fs-sm);
}
.link-btn:hover {
  color: var(--c-accent-strong);
  text-decoration: underline;
}

/* 关联实体标题行：标签在左，复制/去毒化按钮在右，窄屏时换行。 */
.entity-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: var(--sp-3);
  margin-bottom: var(--sp-1);
  flex-wrap: wrap;
}
/* 标题行自持底距，内部标签不再叠加自身底距（否则与按钮垂直错位约 4px）。 */
.entity-head .detail-label {
  margin-bottom: 0;
}
.entity-actions {
  display: flex;
  gap: var(--sp-2);
  flex-wrap: wrap;
}

/* 实体键值对列表。 */
.entity-list {
  display: flex;
  flex-direction: column;
  gap: var(--sp-1);
  border: 1px solid var(--c-border);
  border-radius: var(--r-md);
  overflow: hidden;
}
.entity-row {
  display: flex;
  gap: var(--sp-3);
  padding: var(--sp-2) var(--sp-3);
  background: var(--c-surface-2);
}
.entity-key {
  color: var(--c-text-muted);
  flex: 0 0 200px;
  word-break: break-all;
}
.entity-val {
  color: var(--c-text);
  flex: 1;
  min-width: 0;
  word-break: break-all;
}

/* ---- 表格单元格 ---- */
.cell-title {
  display: block;
  max-width: 420px;
  font-weight: 500;
}
.cell-server {
  font-size: var(--fs-xs);
}

/* “加载更多”按钮区。 */
.load-more {
  display: flex;
  justify-content: center;
  padding: var(--sp-4);
  border-top: 1px solid var(--c-border);
}
</style>
