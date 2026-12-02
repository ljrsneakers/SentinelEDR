import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { flushPromises, mount, RouterLinkStub } from '@vue/test-utils'
import ReportDetailView from './ReportDetailView.vue'
import { getReport, getReportPDF, ApiError } from '@/api'
import type { StoredReport } from '@/api'

// Partial-mock the API barrel: stub the single read this view issues; keep the
// rest real (ApiError must stay the genuine class so the error path flows through
// the real toMessage in useAsync). AsyncState is presentational + mount-safe and
// is exercised for real.
vi.mock('@/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/api')>()
  return { ...actual, getReport: vi.fn(), getReportPDF: vi.fn() }
})
vi.mock('vue-router', async (importOriginal) => {
  const actual = await importOriginal<typeof import('vue-router')>()
  return { ...actual, useRoute: () => ({ params: { id: 'rep-1' } }) }
})

const getReportMock = vi.mocked(getReport)
const getReportPDFMock = vi.mocked(getReportPDF)

function report(over: Partial<StoredReport> = {}): StoredReport {
  return {
    id: 'rep-1',
    kind: 'weekly',
    format: 'markdown',
    period_from: '2026-08-01T00:00:00Z',
    period_to: '2026-08-07T00:00:00Z',
    created_at: '2026-08-07T02:00:00Z',
    content: '# 周报\n一切正常',
    ...over,
  }
}

function mountView() {
  return mount(ReportDetailView, { global: { stubs: { RouterLink: RouterLinkStub } } })
}

async function mountSettled() {
  const w = mountView()
  await flushPromises()
  return w
}

describe('ReportDetailView', () => {
  beforeEach(() => {
    getReportMock.mockReset().mockResolvedValue(report())
    getReportPDFMock
      .mockReset()
      .mockResolvedValue(new Blob(['%PDF-1.7\n%%EOF\n'], { type: 'application/pdf' }))
  })

  afterEach(() => {
    vi.useRealTimers()
    vi.restoreAllMocks()
    // stubGlobal (URL) is not undone by restoreAllMocks — clear it so the
    // plain-object stub cannot leak into later tests in this file.
    vi.unstubAllGlobals()
  })

  it('按路由 id 拉取单份报告并渲染元信息', async () => {
    const w = await mountSettled()

    expect(getReportMock).toHaveBeenCalledWith('rep-1')
    expect(w.text()).toContain('类型：weekly')
    // Format pill shows the raw format token.
    expect(w.find('.pill.fmt').text()).toBe('markdown')
  })

  it('Markdown 报告以 <pre> 文本渲染,不落 iframe', async () => {
    const w = await mountSettled()

    expect(w.find('pre.report-md').text()).toContain('一切正常')
    expect(w.find('iframe.report-frame').exists()).toBe(false)
    expect(w.find('.report-card .faint').text()).toContain('Markdown 源文')
  })

  it('安全不变量:Markdown 正文中的 HTML 作为纯文本而非活动元素', async () => {
    // A malicious payload in the report body must render as literal text via the
    // mustache interpolation (textContent), never be parsed into a live element.
    getReportMock.mockResolvedValue(
      report({ content: '<script>alert(1)</script><img src=x onerror=alert(2)>' }),
    )
    const w = await mountSettled()

    const pre = w.find('pre.report-md')
    // The angle brackets survive as text…
    expect(pre.text()).toContain('<script>alert(1)</script>')
    // …and no actual <script>/<img> element was injected into the component.
    expect(w.findAll('script')).toHaveLength(0)
    expect(w.findAll('img')).toHaveLength(0)
  })

  it('安全不变量:HTML 报告只经 sandbox="" 的 iframe 渲染,绝不注入父文档', async () => {
    getReportMock.mockResolvedValue(
      report({ format: 'html', content: '<h1>Hi</h1><script>evil()</script>' }),
    )
    const w = await mountSettled()

    const frame = w.find('iframe.report-frame')
    expect(frame.exists()).toBe(true)
    // Empty sandbox = maximally restrictive (no scripts, no forms, no same-origin).
    expect(frame.attributes('sandbox')).toBe('')
    // Content is handed over via srcdoc, isolated inside the frame…
    expect(frame.attributes('srcdoc')).toContain('<script>evil()</script>')
    // …and never reaches the parent DOM as a live script, nor the <pre> branch.
    expect(w.find('pre.report-md').exists()).toBe(false)
    expect(w.findAll('script')).toHaveLength(0)
    expect(w.find('.report-card .faint').text()).toContain('HTML 预览')
  })

  it('下载:按格式生成正确 MIME 与扩展名(Markdown)', async () => {
    let blobType = ''
    let downloadName = ''
    const createURL = vi.fn((b: Blob) => {
      blobType = b.type
      return 'blob:mock'
    })
    vi.stubGlobal('URL', { ...URL, createObjectURL: createURL, revokeObjectURL: vi.fn() })
    const clickSpy = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (
      this: HTMLAnchorElement,
    ) {
      downloadName = this.download
    })

    const w = await mountSettled()
    await w.findAll('.head-actions .btn')[0].trigger('click')

    expect(clickSpy).toHaveBeenCalledTimes(1)
    expect(blobType).toBe('text/markdown')
    expect(downloadName.endsWith('.md')).toBe(true)
    expect(downloadName.startsWith('report-')).toBe(true)
  })

  it('下载:HTML 报告用 text/html 与 .html 扩展名', async () => {
    getReportMock.mockResolvedValue(report({ format: 'html', content: '<p>x</p>' }))
    let blobType = ''
    let downloadName = ''
    vi.stubGlobal('URL', {
      ...URL,
      createObjectURL: vi.fn((b: Blob) => {
        blobType = b.type
        return 'blob:mock'
      }),
      revokeObjectURL: vi.fn(),
    })
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (
      this: HTMLAnchorElement,
    ) {
      downloadName = this.download
    })

    const w = await mountSettled()
    await w.findAll('.head-actions .btn')[0].trigger('click')

    expect(blobType).toBe('text/html')
    expect(downloadName.endsWith('.html')).toBe(true)
  })

  it('HTML PDF 导出经 Bearer API Blob 下载且双击不并发', async () => {
    getReportMock.mockResolvedValue(report({ format: 'html', content: '<p>x</p>' }))
    let resolvePDF: ((blob: Blob) => void) | undefined
    getReportPDFMock.mockImplementationOnce(
      () => new Promise<Blob>((resolve) => (resolvePDF = resolve)),
    )
    const revoke = vi.fn()
    vi.stubGlobal('URL', {
      ...URL,
      createObjectURL: vi.fn(() => 'blob:pdf'),
      revokeObjectURL: revoke,
    })
    let downloadName = ''
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (
      this: HTMLAnchorElement,
    ) {
      downloadName = this.download
    })
    const w = await mountSettled()
    const pdfButton = w.findAll('.head-actions .btn')[1]
    await pdfButton.trigger('click')
    await pdfButton.trigger('click')
    expect(getReportPDFMock).toHaveBeenCalledTimes(1)
    expect(pdfButton.attributes('disabled')).toBeDefined()
    resolvePDF?.(new Blob(['%PDF-1.7\n%%EOF\n'], { type: 'application/pdf' }))
    await flushPromises()
    expect(downloadName).toBe('sentineledr-report-rep-1.pdf')
    expect(revoke).toHaveBeenCalledWith('blob:pdf')
  })

  it.each([
    [new ApiError(409, 'PDF export requires an HTML report', null), '只有 HTML 报告可以导出 PDF'],
    [new ApiError(503, 'PDF renderer unavailable', null), 'PDF 渲染服务未启用或暂不可用'],
    [new ApiError(0, 'Failed to fetch', null), '无法连接到服务端'],
  ])('M4.508a⑫ PDF 导出区分失败原因:%s', async (failure, text) => {
    getReportMock.mockResolvedValue(report({ format: 'html', content: '<p>x</p>' }))
    getReportPDFMock.mockReset().mockRejectedValue(failure)
    const w = await mountSettled()
    await w.findAll('.head-actions .btn')[1].trigger('click')
    await flushPromises()

    expect(w.get('.pdf-error').text()).toContain(text)
    expect(w.get('.pdf-error').text()).not.toContain(failure.message)
    expect(w.findAll('.head-actions .btn')[1].attributes('disabled')).toBeUndefined()
  })

  it('M4.508a⑫ PDF 渲染器 429 繁忙时尊重 Retry-After 暂停重试', async () => {
    getReportMock.mockResolvedValue(report({ format: 'html', content: '<p>x</p>' }))
    getReportPDFMock.mockReset().mockRejectedValue(new ApiError(429, 'PDF renderer busy', null, 3))
    const w = await mountSettled()
    vi.useFakeTimers()
    const pdfButton = () => w.findAll('.head-actions .btn')[1]
    await pdfButton().trigger('click')
    await flushPromises()

    expect(w.get('.pdf-error').text()).toContain('PDF 渲染器繁忙，请 3 秒后重试')
    expect(pdfButton().attributes('disabled')).toBeDefined()
    await pdfButton().trigger('click')
    expect(getReportPDFMock).toHaveBeenCalledTimes(1)

    vi.advanceTimersByTime(3000)
    await w.vm.$nextTick()
    expect(pdfButton().attributes('disabled')).toBeUndefined()
  })

  it('Markdown 不显示 PDF 导出按钮', async () => {
    const w = await mountSettled()
    expect(w.findAll('.head-actions .btn').map((b) => b.text())).toEqual(['下载源文', '复制'])
  })

  it('复制:写入剪贴板成功后短暂显示「已复制」再复位', async () => {
    const writeText = vi.fn().mockResolvedValue(undefined)
    Object.defineProperty(navigator, 'clipboard', { value: { writeText }, configurable: true })

    const w = await mountSettled()
    const copyBtn = () => w.findAll('.head-actions .btn')[1]
    expect(copyBtn().text()).toBe('复制')

    // Fake timers only after the initial async settle, per the harness pattern.
    vi.useFakeTimers()
    await copyBtn().trigger('click')
    await flushPromises()
    expect(writeText).toHaveBeenCalledWith('# 周报\n一切正常')
    expect(copyBtn().text()).toBe('已复制')

    // The "copied" flag reverts after the 1600ms window.
    vi.advanceTimersByTime(1600)
    await w.vm.$nextTick()
    expect(copyBtn().text()).toBe('复制')
  })

  it('复制:剪贴板不可用时静默放弃,不抛错也不改按钮', async () => {
    // Insecure context → navigator.clipboard is undefined; the optional chain
    // must swallow it without a throw.
    Object.defineProperty(navigator, 'clipboard', { value: undefined, configurable: true })

    const w = await mountSettled()
    const copyBtn = () => w.findAll('.head-actions .btn')[1]
    await copyBtn().trigger('click')
    await flushPromises()

    expect(copyBtn().text()).toBe('复制')
  })

  it('复制:写入被拒绝时静默忽略,按钮保持「复制」', async () => {
    const writeText = vi.fn().mockRejectedValue(new Error('denied'))
    Object.defineProperty(navigator, 'clipboard', { value: { writeText }, configurable: true })

    const w = await mountSettled()
    const copyBtn = () => w.findAll('.head-actions .btn')[1]
    await copyBtn().trigger('click')
    await flushPromises()

    expect(copyBtn().text()).toBe('复制')
  })

  it('404:展示服务端错误文案,不渲染正文卡与操作区', async () => {
    getReportMock.mockRejectedValue(new ApiError(404, '报告不存在', null))
    const w = await mountSettled()

    expect(w.find('.state-error').exists()).toBe(true)
    expect(w.find('.state-msg').text()).toBe('报告不存在')
    expect(w.find('.report-card').exists()).toBe(false)
    // Head actions (下载/复制) hang off `report`, so they stay hidden on error.
    expect(w.find('.head-actions').exists()).toBe(false)
  })
})
