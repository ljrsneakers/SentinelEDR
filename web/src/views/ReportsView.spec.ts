import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import ReportsView from './ReportsView.vue'
import { createReport, listReports, ApiError } from '@/api'
import type { KeysetList, ReportMeta, StoredReport } from '@/api'

// Partial-mock the API barrel: stub the one read (listReports) and the one write
// (createReport) this view issues; keep the rest real (ApiError must stay the
// genuine class so the failure path flows through the real toMessage). The list
// shell (DataTable/Pagination/AsyncState) is presentational + mount-safe and is
// exercised for real.
vi.mock('@/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/api')>()
  return { ...actual, createReport: vi.fn(), listReports: vi.fn() }
})

const { pushMock, authState } = vi.hoisted(() => ({
  pushMock: vi.fn(),
  authState: { role: 'analyst' },
}))
vi.mock('vue-router', async (importOriginal) => {
  const actual = await importOriginal<typeof import('vue-router')>()
  return { ...actual, useRouter: () => ({ push: pushMock }) }
})
vi.mock('@/stores/auth', () => ({ useAuthStore: () => authState }))

const createReportMock = vi.mocked(createReport)
const listReportsMock = vi.mocked(listReports)
const reportRequestID = '66666666-6666-4666-8666-666666666666'

// ---- fixtures ----

function meta(over: Partial<ReportMeta> = {}): ReportMeta {
  return {
    id: 'rp-1',
    kind: 'summary',
    format: 'markdown',
    period_from: '2026-08-01T00:00:00Z',
    period_to: '2026-08-07T00:00:00Z',
    created_at: '2026-08-07T02:00:00Z',
    ...over,
  }
}

function stored(over: Partial<StoredReport> = {}): StoredReport {
  return { ...meta(), content: '# 报告', ...over }
}

function page<T>(items: T[], nextBefore?: string, nextBeforeId?: string): KeysetList<T> {
  return {
    items,
    count: items.length,
    limit: 25,
    ...(nextBefore ? { next_before: nextBefore } : {}),
    ...(nextBeforeId ? { next_before_id: nextBeforeId } : {}),
  }
}

function mountReports() {
  return mount(ReportsView)
}

async function mountSettled() {
  const w = mountReports()
  await flushPromises()
  return w
}

// Reveal the collapsible 生成报告 form (its toggle is the button in the gen-card
// header; the submit + refresh buttons live elsewhere).
async function openForm(w: ReturnType<typeof mountReports>): Promise<void> {
  await w.find('.gen-card .card-header .btn').trigger('click')
}

const submitBtn = (w: ReturnType<typeof mountReports>) => w.find('.form-actions .btn-primary')

describe('ReportsView', () => {
  beforeEach(() => {
    vi.spyOn(globalThis.crypto, 'randomUUID').mockReturnValue(reportRequestID)
    authState.role = 'analyst'
    listReportsMock.mockReset().mockResolvedValue(page([meta()]))
    createReportMock.mockReset().mockResolvedValue(stored({ id: 'rp-new' }))
    pushMock.mockReset()
  })

  it('viewer 仍可读取列表但看不到手工生成写面', async () => {
    authState.role = 'viewer'
    const w = await mountSettled()

    expect(w.find('.gen-card').exists()).toBe(false)
    expect(w.findAll('tbody tr')).toHaveLength(1)
    expect(listReportsMock).toHaveBeenCalledTimes(1)
    expect(createReportMock).not.toHaveBeenCalled()
  })

  afterEach(() => {
    vi.useRealTimers()
    vi.restoreAllMocks()
  })

  it('挂载即拉取报告列表,空过滤器以 undefined 下传', async () => {
    const w = await mountSettled()

    expect(listReportsMock).toHaveBeenCalledTimes(1)
    // Blank filter fields must be omitted (undefined), never sent as empty strings.
    expect(listReportsMock).toHaveBeenCalledWith({
      kind: undefined,
      server_id: undefined,
      limit: 25,
    })
    // The single fixture row renders.
    expect(w.findAll('tbody tr')).toHaveLength(1)
  })

  it('生成报告表单默认折叠,点击展开后字段出现', async () => {
    const w = await mountSettled()

    // Collapsed: none of the form fields are in the DOM.
    expect(w.find('#rp-from').exists()).toBe(false)
    expect(w.find('.gen-card .card-header .btn').text()).toBe('展开')

    await openForm(w)
    expect(w.find('#rp-from').exists()).toBe(true)
    expect(w.find('#rp-format').exists()).toBe(true)
    expect(w.find('.gen-card .card-header .btn').text()).toBe('收起')
  })

  it('提交:填满字段时按本地时区把 datetime-local 转 ISO,server_id 规范为小写 UUID', async () => {
    const w = await mountSettled()
    await openForm(w)

    await w.find('#rp-from').setValue('2026-08-01T00:00')
    await w.find('#rp-to').setValue('2026-08-07T12:30')
    await w.find('#rp-format').setValue('markdown')
    await w.find('#rp-lang').setValue('en')
    await w.find('#rp-kind').setValue('security_summary')
    await w.find('#rp-server').setValue('  AAAAAAAA-BBBB-4CCC-8DDD-EEEEEEEEEEEE  ')

    await submitBtn(w).trigger('click')
    await flushPromises()

    // The datetime-local strings are local-time; the view converts via
    // new Date(x).toISOString(). Compute the expected value the SAME way so the
    // assertion is timezone-agnostic (locks the conversion, not the CI's TZ).
    expect(createReportMock).toHaveBeenCalledTimes(1)
    expect(createReportMock).toHaveBeenCalledWith({
      request_id: reportRequestID,
      format: 'markdown',
      lang: 'en',
      from: new Date('2026-08-01T00:00').toISOString(),
      to: new Date('2026-08-07T12:30').toISOString(),
      kind: 'security_summary',
      server_id: 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee',
    })
  })

  it('提交:空/纯空白的可选字段被剔除,种类固定为 center 唯一支持的 security_summary', async () => {
    const w = await mountSettled()
    await openForm(w)

    // server_id whitespace and blank from/to must be dropped; kind can only be the
    // single kind Center accepts.
    await w.find('#rp-server').setValue('  ')

    await submitBtn(w).trigger('click')
    await flushPromises()

    // toEqual (not objectContaining) also asserts NO from/to/server_id keys.
    expect(createReportMock).toHaveBeenCalledWith({
      request_id: reportRequestID,
      format: 'html',
      lang: 'zh',
      kind: 'security_summary',
    })
    const kindOptions = w.findAll('#rp-kind option').map((o) => o.attributes('value'))
    expect(kindOptions).toEqual(['security_summary'])
  })

  it('M4.508a⑫ 非规范 server_id 在本地拦截,零生成请求', async () => {
    const w = await mountSettled()
    await openForm(w)
    await w.find('#rp-server').setValue('srv-9')
    await submitBtn(w).trigger('click')
    await flushPromises()

    expect(createReportMock).not.toHaveBeenCalled()
    expect(w.find('.form-err').text()).toContain('服务器 ID 必须是标准 UUID')
  })

  it('M4.508a⑫ 生成配额 429 按 Retry-After 给出等待时间', async () => {
    createReportMock.mockRejectedValue(
      new ApiError(429, 'report generation temporarily unavailable', null, 60),
    )
    const w = await mountSettled()
    await openForm(w)
    await submitBtn(w).trigger('click')
    await flushPromises()

    expect(w.find('.form-err').text()).toContain('约 60 秒后重试')
    expect(w.find('.form-err').text()).not.toContain('temporarily unavailable')
  })

  it('提交成功:创建后跳转到新报告详情页', async () => {
    createReportMock.mockResolvedValue(stored({ id: 'rp-created' }))
    const w = await mountSettled()
    await openForm(w)
    await submitBtn(w).trigger('click')
    await flushPromises()

    expect(createReportMock).toHaveBeenCalledWith(
      expect.objectContaining({ kind: 'security_summary', request_id: reportRequestID }),
    )
    expect(pushMock).toHaveBeenCalledWith({
      name: 'report-detail',
      params: { id: 'rp-created' },
    })
  })

  it('提交失败:展示服务端错误文案且不跳转', async () => {
    createReportMock.mockRejectedValue(new ApiError(400, '时间范围不合法', null))
    const w = await mountSettled()
    await openForm(w)
    await submitBtn(w).trigger('click')
    await flushPromises()

    expect(w.find('.form-err').text()).toBe('时间范围不合法')
    expect(pushMock).not.toHaveBeenCalled()
  })

  it('响应丢失后同参数重试复用 request_id,修改参数才生成新 id', async () => {
    const nextRequestID = '77777777-7777-4777-8777-777777777777'
    const randomUUID = vi.mocked(globalThis.crypto.randomUUID)
    randomUUID.mockReturnValueOnce(reportRequestID).mockReturnValueOnce(nextRequestID)
    createReportMock
      .mockRejectedValueOnce(new ApiError(500, '网络中断', null))
      .mockResolvedValue(stored())
    const w = await mountSettled()
    await openForm(w)

    await submitBtn(w).trigger('click')
    await flushPromises()
    await submitBtn(w).trigger('click')
    await flushPromises()
    expect(createReportMock.mock.calls[0]?.[0].request_id).toBe(reportRequestID)
    expect(createReportMock.mock.calls[1]?.[0].request_id).toBe(reportRequestID)

    createReportMock.mockClear().mockRejectedValue(new ApiError(500, '仍失败', null))
    await w.find('#rp-format').setValue('markdown')
    await submitBtn(w).trigger('click')
    await flushPromises()
    expect(createReportMock.mock.calls[0]?.[0].request_id).toBe(nextRequestID)
  })

  it('提交中:按钮显示「生成中…」并禁用,结束后复位', async () => {
    // Hold the create promise open to observe the in-flight state.
    let resolveCreate!: (r: StoredReport) => void
    createReportMock.mockReturnValue(
      new Promise<StoredReport>((res) => {
        resolveCreate = res
      }),
    )
    const w = await mountSettled()
    await openForm(w)
    await submitBtn(w).trigger('click')
    await w.vm.$nextTick()

    // Mid-flight: relabeled + disabled.
    expect(submitBtn(w).text()).toBe('生成中…')
    expect(submitBtn(w).attributes('disabled')).toBeDefined()

    resolveCreate(stored({ id: 'rp-new' }))
    await flushPromises()

    // Settled (finally resets submitting even after navigation).
    expect(submitBtn(w).text()).toBe('生成报告')
    expect(submitBtn(w).attributes('disabled')).toBeUndefined()
  })

  it('应用过滤:种类只能选 security_summary,server_id 小写化后清空双游标重新拉取', async () => {
    const w = await mountSettled()

    await w.findAll('.filter-bar .flt')[0].setValue('security_summary')
    await w.findAll('.filter-bar .flt')[1].setValue(' AAAAAAAA-BBBB-4CCC-8DDD-EEEEEEEEEEEE ')
    await w.find('.filter-bar .btn').trigger('click')
    await flushPromises()

    expect(listReportsMock).toHaveBeenCalledTimes(2)
    expect(listReportsMock).toHaveBeenLastCalledWith({
      kind: 'security_summary',
      server_id: 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee',
      limit: 25,
    })
  })

  it('M4.508a⑫ 列表过滤的非规范 server_id 在本地拦截,不向 center 发送', async () => {
    const w = await mountSettled()
    await w.findAll('.filter-bar .flt')[1].setValue('srv-9')
    await w.find('.filter-bar .btn').trigger('click')
    await flushPromises()

    expect(listReportsMock).toHaveBeenCalledTimes(1)
    expect(w.text()).toContain('服务器 ID 必须是标准 UUID')
  })

  it('点击列表行跳转到报告详情', async () => {
    listReportsMock.mockResolvedValue(page([meta({ id: 'rp-42' })]))
    const w = await mountSettled()
    await w.find('tbody tr').trigger('click')

    expect(pushMock).toHaveBeenCalledWith({
      name: 'report-detail',
      params: { id: 'rp-42' },
    })
  })

  it('列表加载失败:展示服务端错误文案,不渲染表格', async () => {
    listReportsMock.mockRejectedValue(new ApiError(500, '后端暂时不可用', null))
    const w = await mountSettled()

    expect(w.find('.state-error').exists()).toBe(true)
    expect(w.find('.state-msg').text()).toBe('后端暂时不可用')
    expect(w.find('tbody tr').exists()).toBe(false)
  })

  it('加载更多成对回传游标并在旧API只返回半游标时失败关闭', async () => {
    const cursorTime = '2026-08-07T02:00:00Z'
    const cursorID = '22222222-2222-2222-2222-222222222222'
    listReportsMock
      .mockResolvedValueOnce(page([meta({ id: cursorID })], cursorTime, cursorID))
      .mockResolvedValueOnce(page([meta({ id: '11111111-1111-1111-1111-111111111111' })]))
    const w = await mountSettled()
    await w.get('.load-more button').trigger('click')
    await flushPromises()

    expect(listReportsMock).toHaveBeenNthCalledWith(2, {
      kind: undefined,
      server_id: undefined,
      limit: 25,
      before: cursorTime,
      before_id: cursorID,
    })
    expect(w.findAll('tbody tr')).toHaveLength(2)

    listReportsMock.mockReset().mockResolvedValueOnce(page([meta()], cursorTime))
    const legacy = await mountSettled()
    expect(legacy.find('.load-more').exists()).toBe(false)
  })

  it('M4.508a⑫ 加载更多沿用产生游标时冻结的过滤条件,不混入未应用的输入', async () => {
    const cursorTime = '2026-08-07T02:00:00Z'
    const cursorID = '22222222-2222-2222-2222-222222222222'
    listReportsMock
      .mockResolvedValueOnce(page([meta({ id: cursorID })], cursorTime, cursorID))
      .mockResolvedValueOnce(page([]))
    const w = await mountSettled()
    await w.findAll('.filter-bar .flt')[1].setValue('aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee')
    await w.get('.load-more button').trigger('click')
    await flushPromises()

    expect(listReportsMock).toHaveBeenNthCalledWith(2, {
      kind: undefined,
      server_id: undefined,
      limit: 25,
      before: cursorTime,
      before_id: cursorID,
    })
  })
})
