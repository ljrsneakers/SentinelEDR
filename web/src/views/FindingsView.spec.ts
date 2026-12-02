import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { reactive } from 'vue'
import { flushPromises, mount } from '@vue/test-utils'
import FindingsView from './FindingsView.vue'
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
import type { Finding, KeysetList } from '@/api'

// Partial-mock the API barrel: override the one read this view issues, keep the
// rest real (labels/types are imported from other modules, not @/api).
vi.mock('@/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/api')>()
  return {
    ...actual,
    listFindings: vi.fn(),
    getFinding: vi.fn(),
    listFindingStatusHistory: vi.fn(),
    listFindingAssignmentHistory: vi.fn(),
    getFindingAssignment: vi.fn(),
    listFindingAssignees: vi.fn(),
    listFindingComments: vi.fn(),
    createFindingComment: vi.fn(),
    updateFindingAssignment: vi.fn(),
    batchUpdateFindingAssignment: vi.fn(),
    batchUpdateFindingStatus: vi.fn(),
    updateFindingStatus: vi.fn(),
  }
})
let authRole = 'analyst'
vi.mock('@/stores/auth', () => ({ useAuthStore: () => ({ role: authRole }) }))
const routerDoubles = vi.hoisted(() => ({
  push: vi.fn(),
  replace: vi.fn(),
  route: {
    path: '/findings',
    params: {} as Record<string, string>,
    query: {} as Record<string, string | string[]>,
  },
}))
// The view reads and replaces the route query for recoverable filter links and
// pushes on server-id clicks; provide deterministic doubles for both paths.
vi.mock('vue-router', async (importOriginal) => {
  const actual = await importOriginal<typeof import('vue-router')>()
  return {
    ...actual,
    useRoute: () => routerDoubles.route,
    useRouter: () => ({ push: routerDoubles.push, replace: routerDoubles.replace }),
  }
})

const listFindingsMock = vi.mocked(listFindings)
const getFindingMock = vi.mocked(getFinding)
const listFindingStatusHistoryMock = vi.mocked(listFindingStatusHistory)
const listFindingAssignmentHistoryMock = vi.mocked(listFindingAssignmentHistory)
const getFindingAssignmentMock = vi.mocked(getFindingAssignment)
const listFindingAssigneesMock = vi.mocked(listFindingAssignees)
const listFindingCommentsMock = vi.mocked(listFindingComments)
const createFindingCommentMock = vi.mocked(createFindingComment)
const updateFindingAssignmentMock = vi.mocked(updateFindingAssignment)
const batchUpdateFindingAssignmentMock = vi.mocked(batchUpdateFindingAssignment)
const updateFindingStatusMock = vi.mocked(updateFindingStatus)
const batchUpdateFindingStatusMock = vi.mocked(batchUpdateFindingStatus)

// A high-severity finding whose entities span three IOC categories (ip / file /
// process) so the extracted handoff block is non-trivial and defanging is visible.
function finding(over: Partial<Finding> = {}): Finding {
  return {
    id: 'finding-1',
    server_id: 'srv-1',
    type: 'webshell',
    title: 'Web 目录出现可疑 PHP 文件',
    description: '在站点根目录发现一次性写入的 PHP 文件',
    score: 82,
    confidence: 0.9,
    severity: 'high',
    status: 'open',
    entities: { ip: '45.9.148.99', file: '/www/shell.php', pid: '1001' },
    ai_summary: '疑似 Web 上传导致的落地木马',
    version: 1,
    assignee_active: false,
    assignment_version: 1,
    created_at: '2026-08-07T08:00:00Z',
    ...over,
  }
}

function page(items: Finding[], nextBefore?: string, nextBeforeId?: string): KeysetList<Finding> {
  return {
    items,
    count: items.length,
    limit: 25,
    ...(nextBefore ? { next_before: nextBefore } : {}),
    ...(nextBeforeId ? { next_before_id: nextBeforeId } : {}),
  }
}

function stubClipboard(): { writeText: ReturnType<typeof vi.fn> } {
  const clip = { writeText: vi.fn().mockResolvedValue(undefined) }
  Object.defineProperty(navigator, 'clipboard', { value: clip, configurable: true })
  return clip
}

// Open the first finding's detail panel (row click toggles it open).
async function openFirstRow(w: ReturnType<typeof mount>): Promise<void> {
  await flushPromises() // resolve onMounted load
  await w.find('tbody tr').trigger('click')
}

describe('FindingsView — 告警指标交接', () => {
  beforeEach(() => {
    authRole = 'analyst'
    listFindingsMock.mockReset()
    getFindingMock.mockReset()
    listFindingStatusHistoryMock.mockReset()
    listFindingAssignmentHistoryMock.mockReset()
    getFindingAssignmentMock.mockReset()
    listFindingAssigneesMock.mockReset()
    listFindingCommentsMock.mockReset()
    createFindingCommentMock.mockReset()
    updateFindingAssignmentMock.mockReset()
    batchUpdateFindingAssignmentMock.mockReset()
    updateFindingStatusMock.mockReset()
    batchUpdateFindingStatusMock.mockReset()
    routerDoubles.push.mockReset()
    routerDoubles.replace.mockReset().mockResolvedValue(undefined)
    routerDoubles.route = reactive({ path: '/findings', params: {}, query: {} })
    listFindingsMock.mockResolvedValue(page([finding()]))
    getFindingMock.mockResolvedValue(finding())
    listFindingStatusHistoryMock.mockResolvedValue({ items: [], count: 0, limit: 10 })
    listFindingAssignmentHistoryMock.mockResolvedValue({ items: [], count: 0, limit: 10 })
    getFindingAssignmentMock.mockResolvedValue({
      finding_id: 'finding-1',
      assignee_active: false,
      assignment_version: 1,
    })
    listFindingAssigneesMock.mockResolvedValue({
      items: [
        {
          id: '40000000-0000-4000-8000-000000000002',
          username: 'alice',
          role: 'analyst',
        },
      ],
      count: 1,
    })
    listFindingCommentsMock.mockResolvedValue({ items: [], count: 0, limit: 20 })
    createFindingCommentMock.mockResolvedValue({
      comment_id: '1',
      request_id: '60000000-0000-4000-8000-000000000001',
      finding_id: 'finding-1',
      actor_user_id: '40000000-0000-4000-8000-000000000001',
      actor_username: 'alice',
      body: '正在核查',
      created_at: '2026-08-21T08:00:00Z',
    })
    updateFindingAssignmentMock.mockResolvedValue({
      finding_id: 'finding-1',
      assignee_user_id: '40000000-0000-4000-8000-000000000002',
      assignee_username: 'alice',
      assignee_active: true,
      assignment_version: 2,
    })
    updateFindingStatusMock.mockResolvedValue({
      id: 'finding-1',
      status: 'investigating',
      version: 2,
    })
    batchUpdateFindingStatusMock.mockResolvedValue({
      items: [{ id: 'finding-1', status: 'resolved', version: 2 }],
      count: 1,
    })
    batchUpdateFindingAssignmentMock.mockResolvedValue({
      items: [
        {
          finding_id: 'finding-1',
          assignee_user_id: '40000000-0000-4000-8000-000000000002',
          assignee_username: 'alice',
          assignee_active: true,
          assignment_version: 2,
        },
      ],
      count: 1,
    })
  })
  afterEach(() => {
    vi.restoreAllMocks()
  })

  it('展开告警后，关联实体块出现「复制指标 / 复制去毒化」两枚按钮', async () => {
    const w = mount(FindingsView)
    await openFirstRow(w)
    const btns = w.findAll('.entity-actions button')
    expect(btns.map((b) => b.text())).toEqual(['复制指标', '复制去毒化'])
  })

  it('复制去毒化：网络定位符失活、文件路径原样，且仅被点按钮翻转为「已复制」', async () => {
    const clip = stubClipboard()
    const w = mount(FindingsView)
    await openFirstRow(w)
    const btns = w.findAll('.entity-actions button')
    await btns[1].trigger('click')
    await flushPromises()
    expect(clip.writeText).toHaveBeenCalledTimes(1)
    const written = clip.writeText.mock.calls[0][0] as string
    expect(written).toContain('45[.]9[.]148[.]99') // IP 已失活
    expect(written).not.toContain('45.9.148.99') // 无活 IP 残留
    expect(written).toContain('/www/shell.php') // 文件路径未被触碰
    expect(btns[1].text()).toBe('已复制')
    expect(btns[0].text()).toBe('复制指标') // 未点的按钮标签不受影响
  })

  it('复制指标（raw）：交接块含归类标签与活值', async () => {
    const clip = stubClipboard()
    const w = mount(FindingsView)
    await openFirstRow(w)
    const btns = w.findAll('.entity-actions button')
    await btns[0].trigger('click')
    await flushPromises()
    expect(clip.writeText).toHaveBeenCalledTimes(1)
    const written = clip.writeText.mock.calls[0][0] as string
    expect(written).toContain('【IP 地址】')
    expect(written).toContain('45.9.148.99')
    expect(written).toContain('【文件】')
    expect(written).toContain('/www/shell.php')
    expect(btns[0].text()).toBe('已复制')
  })

  it('切换告警时清除上一条的「已复制」瞬态标记，避免残留到新告警按钮', async () => {
    stubClipboard()
    const a = finding({ id: 'finding-a', title: '告警A' })
    const b = finding({ id: 'finding-b', title: '告警B', entities: { ip: '10.0.0.5' } })
    listFindingsMock.mockResolvedValue(page([a, b]))
    const w = mount(FindingsView)
    await flushPromises()
    const rows = w.findAll('tbody tr')
    // 打开 A 并复制指标 → A 的按钮临时显示「已复制」。
    await rows[0].trigger('click')
    await w.findAll('.entity-actions button')[0].trigger('click')
    await flushPromises()
    expect(w.findAll('.entity-actions button')[0].text()).toBe('已复制')
    // 立即切到 B：copiedKey 被 onRowClick 清空，B 的按钮回到默认标签。
    await rows[1].trigger('click')
    expect(w.findAll('.entity-actions button').map((x) => x.text())).toEqual([
      '复制指标',
      '复制去毒化',
    ])
  })

  it('告警无关联实体时，不渲染复制按钮', async () => {
    listFindingsMock.mockResolvedValue(page([finding({ entities: undefined })]))
    const w = mount(FindingsView)
    await openFirstRow(w)
    expect(w.find('.entity-actions').exists()).toBe(false)
  })

  it('加载更多时成对回传时间与 UUID 游标，缺失 UUID 时不退回旧分页', async () => {
    const cursorTime = '2026-08-07T08:00:00Z'
    const cursorID = 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa'
    listFindingsMock
      .mockResolvedValueOnce(page([finding({ id: cursorID })], cursorTime, cursorID))
      .mockResolvedValueOnce(page([finding({ id: 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb' })]))
    const w = mount(FindingsView)
    await flushPromises()
    await w.get('.load-more button').trigger('click')
    await flushPromises()
    expect(listFindingsMock).toHaveBeenNthCalledWith(2, {
      limit: 25,
      before: cursorTime,
      before_id: cursorID,
    })
    expect(w.findAll('tbody tr')).toHaveLength(2)

    listFindingsMock.mockReset()
    listFindingsMock.mockResolvedValueOnce(page([finding()], cursorTime))
    const legacy = mount(FindingsView)
    await flushPromises()
    expect(legacy.find('.load-more').exists()).toBe(false)
  })

  it('负责人筛选支持我的告警、未分配与规范用户身份', async () => {
    const w = mount(FindingsView)
    await flushPromises()

    await w.get('#finding-assignee').setValue('me')
    await flushPromises()
    expect(routerDoubles.replace).toHaveBeenLastCalledWith({
      path: '/findings',
      query: { assignee: 'me' },
    })
    expect(listFindingsMock).toHaveBeenLastCalledWith({ limit: 25, assignee: 'me' })

    await w.get('#finding-assignee').setValue('unassigned')
    await flushPromises()
    expect(listFindingsMock).toHaveBeenLastCalledWith({ limit: 25, assignee: 'unassigned' })

    await w.get('#finding-assignee').setValue('40000000-0000-4000-8000-000000000002')
    await flushPromises()
    expect(listFindingsMock).toHaveBeenLastCalledWith({
      limit: 25,
      assignee: '40000000-0000-4000-8000-000000000002',
    })
  })

  it('从规范深链恢复筛选，重复单值参数则不请求列表', async () => {
    routerDoubles.route.query = { assignee: 'me', status: 'investigating' }
    mount(FindingsView)
    await flushPromises()
    expect(listFindingsMock).toHaveBeenCalledWith({
      limit: 25,
      assignee: 'me',
      status: ['investigating'],
    })

    listFindingsMock.mockClear()
    routerDoubles.route.query = { assignee: 'unassigned' }
    await flushPromises()
    expect(listFindingsMock).toHaveBeenCalledWith({ limit: 25, assignee: 'unassigned' })

    listFindingsMock.mockClear()
    routerDoubles.route.query = { assignee: ['me', 'unassigned'] }
    const bad = mount(FindingsView)
    await flushPromises()
    expect(listFindingsMock).not.toHaveBeenCalled()
    expect(bad.text()).toContain('筛选链接参数无效')
  })

  it('从大写Finding深链恢复当前首屏详情，并随浏览器历史关闭和重新打开', async () => {
    const focusID = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'
    listFindingsMock.mockResolvedValue(page([finding({ id: focusID, status: 'investigating' })]))
    routerDoubles.route.query = {
      status: 'investigating',
      finding: focusID.toUpperCase(),
    }
    const w = mount(FindingsView)
    await flushPromises()

    expect(listFindingsMock).toHaveBeenCalledWith({ limit: 25, status: ['investigating'] })
    expect(w.find('.detail-card').exists()).toBe(true)
    expect(listFindingStatusHistoryMock).toHaveBeenCalledWith(focusID, { limit: 10 })
    expect(listFindingAssignmentHistoryMock).toHaveBeenCalledWith(focusID, { limit: 10 })
    const listCalls = listFindingsMock.mock.calls.length

    routerDoubles.route.query = { status: 'investigating' }
    await flushPromises()
    expect(w.find('.detail-card').exists()).toBe(false)
    expect(listFindingsMock).toHaveBeenCalledTimes(listCalls)

    routerDoubles.route.query = { status: 'investigating', finding: focusID }
    await flushPromises()
    expect(w.find('.detail-card').exists()).toBe(true)
    expect(listFindingsMock).toHaveBeenCalledTimes(listCalls)
  })

  it('Finding深链目标不在当前首屏时保留列表并显示固定提示', async () => {
    const rowID = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'
    const missingID = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb'
    listFindingsMock.mockResolvedValue(page([finding({ id: rowID })]))
    getFindingMock.mockRejectedValue(new ApiError(404, 'not found', null))
    routerDoubles.route.query = { status: 'open', finding: missingID }
    const w = mount(FindingsView)
    await flushPromises()

    expect(w.findAll('tbody tr')).toHaveLength(1)
    expect(w.find('.detail-card').exists()).toBe(false)
    expect(getFindingMock).toHaveBeenCalledWith(missingID)
    expect(w.find('.focus-notice').text()).toContain('不存在或无权访问')
    expect(w.find('.state-error').exists()).toBe(false)
  })

  it('重复或畸形Finding焦点在列表请求前失败关闭', async () => {
    const focusID = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'
    routerDoubles.route.query = { finding: [focusID, focusID] }
    const repeated = mount(FindingsView)
    await flushPromises()
    expect(listFindingsMock).not.toHaveBeenCalled()
    expect(repeated.text()).toContain('筛选链接参数无效')

    repeated.unmount()
    routerDoubles.route = reactive({
      path: '/findings',
      params: {},
      query: { finding: 'not-a-uuid' },
    })
    const malformed = mount(FindingsView)
    await flushPromises()
    expect(listFindingsMock).not.toHaveBeenCalled()
    expect(malformed.text()).toContain('筛选链接参数无效')
  })

  it('列表行展开与关闭会同步写入和移除Finding焦点', async () => {
    const focusID = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'
    listFindingsMock.mockResolvedValue(page([finding({ id: focusID })]))
    const w = mount(FindingsView)
    await flushPromises()

    await w.get('tbody tr').trigger('click')
    expect(routerDoubles.replace).toHaveBeenLastCalledWith({
      name: 'finding-detail',
      params: { id: focusID },
      query: {},
    })
    await w.get('[aria-label="关闭详情"]').trigger('click')
    expect(routerDoubles.replace).toHaveBeenLastCalledWith({ path: '/findings', query: {} })
  })

  it('独立详情地址直接精确读取且不依赖列表窗口', async () => {
    const focusID = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'
    routerDoubles.route = reactive({
      path: `/findings/${focusID}`,
      params: { id: focusID.toUpperCase() },
      query: {},
    })
    getFindingMock.mockResolvedValue(finding({ id: focusID }))
    const w = mount(FindingsView)
    await flushPromises()

    expect(listFindingsMock).not.toHaveBeenCalled()
    expect(getFindingMock).toHaveBeenCalledWith(focusID)
    expect(w.find('.detail-card').exists()).toBe(true)
    expect(w.find('.filter-bar').exists()).toBe(false)
    expect(w.find('table').exists()).toBe(false)
    expect(w.text()).toContain('告警详情')

    await w.get('[aria-label="关闭详情"]').trigger('click')
    expect(routerDoubles.replace).toHaveBeenLastCalledWith({ path: '/findings', query: {} })
  })

  it('Dashboard来源只接受闭集标记，关闭详情返回命名概览路由', async () => {
    const focusID = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'
    routerDoubles.route = reactive({
      path: `/findings/${focusID}`,
      params: { id: focusID },
      query: { return_to: 'dashboard' },
    })
    getFindingMock.mockResolvedValue(finding({ id: focusID }))
    const w = mount(FindingsView)
    await flushPromises()

    expect(getFindingMock).toHaveBeenCalledWith(focusID)
    expect(w.get('[aria-label="返回概览"]').text()).toBe('返回概览')
    await w.get('[aria-label="返回概览"]').trigger('click')
    expect(routerDoubles.replace).toHaveBeenLastCalledWith({ name: 'dashboard' })
  })

  it('重复、未知或URL形式的return_to在数据请求前失败关闭', async () => {
    const focusID = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'
    const badValues: Array<string | string[]> = [
      ['dashboard', 'dashboard'],
      'findings',
      'https://attacker.invalid/',
      '/dashboard',
    ]

    for (const returnTo of badValues) {
      routerDoubles.route = reactive({
        path: `/findings/${focusID}`,
        params: { id: focusID },
        query: { return_to: returnTo },
      })
      const w = mount(FindingsView)
      await flushPromises()
      expect(getFindingMock).not.toHaveBeenCalled()
      expect(listFindingsMock).not.toHaveBeenCalled()
      expect(w.text()).toContain('筛选链接参数无效')
      w.unmount()
      getFindingMock.mockClear()
      listFindingsMock.mockClear()
    }
  })

  it('独立详情快速切换时丢弃旧精确读取，并返回列表后重新加载首屏', async () => {
    const firstID = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'
    const secondID = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb'
    const resolvers = new Map<string, (value: Finding) => void>()
    getFindingMock.mockImplementation((id) => new Promise((resolve) => resolvers.set(id, resolve)))
    routerDoubles.route = reactive({
      path: `/findings/${firstID}`,
      params: { id: firstID },
      query: {},
    })
    const w = mount(FindingsView)
    await flushPromises()

    routerDoubles.route.params.id = secondID
    await flushPromises()
    resolvers.get(secondID)?.(finding({ id: secondID, title: '第二条告警' }))
    await flushPromises()
    resolvers.get(firstID)?.(finding({ id: firstID, title: '过期告警' }))
    await flushPromises()

    expect(w.find('.detail-title').text()).toBe('第二条告警')
    expect(w.text()).not.toContain('过期告警')

    routerDoubles.route.params = {}
    routerDoubles.route.path = '/findings'
    await flushPromises()
    expect(listFindingsMock).toHaveBeenCalledTimes(1)
    expect(w.find('table').exists()).toBe(true)
  })

  it('analyst 以当前 version 更新状态，并原地采用服务端新版本', async () => {
    const w = mount(FindingsView)
    await openFirstRow(w)
    await w.get('.triage-select').setValue('investigating')
    await w.get('.triage-panel button').trigger('click')
    await flushPromises()
    expect(updateFindingStatusMock).toHaveBeenCalledWith('finding-1', 'investigating', 1)
    expect(w.get('.triage-panel button').attributes('disabled')).toBeDefined()
    expect(w.text()).toContain('研判中')
  })

  it('viewer 保持只读，不渲染状态写入口', async () => {
    authRole = 'viewer'
    const w = mount(FindingsView)
    await openFirstRow(w)
    expect(w.find('.triage-panel').exists()).toBe(false)
    expect(updateFindingStatusMock).not.toHaveBeenCalled()
    expect(listFindingStatusHistoryMock).toHaveBeenCalledWith('finding-1', { limit: 10 })
    expect(listFindingAssignmentHistoryMock).toHaveBeenCalledWith('finding-1', { limit: 10 })
    expect(w.text()).toContain('处置历史')
    expect(getFindingAssignmentMock).toHaveBeenCalledWith('finding-1')
    expect(listFindingAssigneesMock).not.toHaveBeenCalled()
    expect(listFindingCommentsMock).toHaveBeenCalledWith('finding-1', { limit: 20 })
    expect(w.find('.comment-form').exists()).toBe(false)
    expect(w.find('.batch-toolbar').exists()).toBe(false)
  })

  it('analyst 勾选告警后按各自version原子批量更新并采用返回版本', async () => {
    const w = mount(FindingsView)
    await flushPromises()
    await w.get('.finding-select').setValue(true)
    await w.get('.batch-select').setValue('resolved')
    await w.get('.batch-toolbar .btn-primary').trigger('click')
    await flushPromises()
    expect(batchUpdateFindingStatusMock).toHaveBeenCalledWith('resolved', [
      { id: 'finding-1', expected_version: 1 },
    ])
    expect(w.text()).toContain('已选 0 条')
    expect(w.text()).toContain('已处置')
  })

  it('analyst 按独立 assignment version 原子批量分配负责人', async () => {
    const w = mount(FindingsView)
    await flushPromises()
    await w.get('.finding-select').setValue(true)
    await w.get('.batch-assignee-select').setValue('40000000-0000-4000-8000-000000000002')
    await w.get('.batch-assignment-submit').trigger('click')
    await flushPromises()
    expect(batchUpdateFindingAssignmentMock).toHaveBeenCalledWith(
      '40000000-0000-4000-8000-000000000002',
      [{ id: 'finding-1', expected_assignment_version: 1 }],
    )
    expect(w.text()).toContain('已选 0 条')
    expect(w.text()).toContain('alice')
  })

  it('analyst 追加评论并重新读取权威时间线', async () => {
    listFindingCommentsMock
      .mockResolvedValueOnce({ items: [], count: 0, limit: 20 })
      .mockResolvedValueOnce({
        items: [
          {
            comment_id: '1',
            request_id: '60000000-0000-4000-8000-000000000001',
            finding_id: 'finding-1',
            actor_user_id: '40000000-0000-4000-8000-000000000001',
            actor_username: 'alice',
            body: '正在核查',
            created_at: '2026-08-21T08:00:00Z',
          },
        ],
        count: 1,
        limit: 20,
      })
    const w = mount(FindingsView)
    await openFirstRow(w)
    await flushPromises()
    await w.get('.comment-input').setValue('  正在核查  ')
    await w.get('.comment-form button[type="submit"]').trigger('submit')
    await flushPromises()
    expect(createFindingCommentMock).toHaveBeenCalledTimes(1)
    const [findingID, requestID, body] = createFindingCommentMock.mock.calls[0]
    expect(findingID).toBe('finding-1')
    expect(requestID).toMatch(/^[0-9a-f-]{36}$/)
    expect(body).toBe('正在核查')
    expect(listFindingCommentsMock).toHaveBeenCalledTimes(2)
    expect(w.text()).toContain('alice')
    expect(w.text()).toContain('正在核查')
  })

  it('analyst 从同组织候选目录分配负责人，并采用独立 assignment version', async () => {
    const w = mount(FindingsView)
    await openFirstRow(w)
    await flushPromises()
    const assigneeID = '40000000-0000-4000-8000-000000000002'
    await w.get('.assignee-select').setValue(assigneeID)
    await w.get('.assignment-save').trigger('click')
    await flushPromises()
    expect(updateFindingAssignmentMock).toHaveBeenCalledWith('finding-1', assigneeID, 1)
    expect(w.text()).toContain('alice')
  })

  it('负责人并发冲突只刷新当前负责人，不丢失告警列表', async () => {
    updateFindingAssignmentMock.mockRejectedValueOnce(new ApiError(409, 'conflict', null))
    getFindingAssignmentMock
      .mockResolvedValueOnce({
        finding_id: 'finding-1',
        assignee_active: false,
        assignment_version: 1,
      })
      .mockResolvedValueOnce({
        finding_id: 'finding-1',
        assignee_user_id: '40000000-0000-4000-8000-000000000002',
        assignee_username: 'alice',
        assignee_active: true,
        assignment_version: 2,
      })
    const w = mount(FindingsView)
    await openFirstRow(w)
    await w.get('.assignee-select').setValue('40000000-0000-4000-8000-000000000002')
    await w.get('.assignment-save').trigger('click')
    await flushPromises()
    expect(listFindingsMock).toHaveBeenCalledTimes(1)
    expect(w.text()).toContain('负责人已被其他用户修改')
    expect(w.findAll('tbody tr')).toHaveLength(1)
  })

  it('处置历史展示操作者与状态变化，并可用字符串游标加载更早记录', async () => {
    listFindingStatusHistoryMock
      .mockResolvedValueOnce({
        items: [
          {
            audit_id: '9007199254740993',
            actor_user_id: 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa',
            actor_username: 'alice',
            from_status: 'open',
            to_status: 'investigating',
            from_version: 1,
            to_version: 2,
            created_at: '2026-08-21T01:02:03Z',
          },
        ],
        count: 1,
        limit: 10,
        next_before_id: '9007199254740993',
      })
      .mockResolvedValueOnce({ items: [], count: 0, limit: 10 })
    const w = mount(FindingsView)
    await openFirstRow(w)
    await flushPromises()
    expect(w.text()).toContain('alice')
    expect(w.text()).toContain('v1→v2')
    await w.get('.history-more button').trigger('click')
    await flushPromises()
    expect(listFindingStatusHistoryMock).toHaveBeenNthCalledWith(2, 'finding-1', {
      limit: 10,
      before_id: '9007199254740993',
    })
  })

  it('负责人历史展示转交双方并可用字符串游标加载更早记录', async () => {
    listFindingAssignmentHistoryMock
      .mockResolvedValueOnce({
        items: [
          {
            audit_id: '9007199254740994',
            actor_user_id: 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa',
            actor_username: 'operator',
            from_assignee_user_id: '40000000-0000-4000-8000-000000000001',
            from_assignee_username: 'alice',
            from_assignee_active: true,
            to_assignee_user_id: '40000000-0000-4000-8000-000000000002',
            to_assignee_username: 'bob',
            to_assignee_active: true,
            from_assignment_version: 1,
            to_assignment_version: 2,
            created_at: '2026-08-21T02:03:04Z',
          },
        ],
        count: 1,
        limit: 10,
        next_before_id: '9007199254740994',
      })
      .mockResolvedValueOnce({ items: [], count: 0, limit: 10 })
    const w = mount(FindingsView)
    await openFirstRow(w)
    await flushPromises()
    expect(w.text()).toContain('alice')
    expect(w.text()).toContain('bob')
    expect(w.text()).toContain('operator')
    await w.get('.assignment-history-block .history-more button').trigger('click')
    await flushPromises()
    expect(listFindingAssignmentHistoryMock).toHaveBeenNthCalledWith(2, 'finding-1', {
      limit: 10,
      before_id: '9007199254740994',
    })
  })

  it('版本冲突重新读取列表并要求用户确认最新状态', async () => {
    updateFindingStatusMock.mockRejectedValueOnce(new ApiError(409, 'conflict', null))
    listFindingsMock
      .mockResolvedValueOnce(page([finding()]))
      .mockResolvedValueOnce(page([finding({ status: 'contained', version: 2 })]))
    const w = mount(FindingsView)
    await openFirstRow(w)
    await w.get('.triage-select').setValue('resolved')
    await w.get('.triage-panel button').trigger('click')
    await flushPromises()
    expect(listFindingsMock).toHaveBeenCalledTimes(2)
    expect(w.text()).toContain('告警已被其他用户更新')
    expect(w.find('.triage-panel').exists()).toBe(false)
  })
})
