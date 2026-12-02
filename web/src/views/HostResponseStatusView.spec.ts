import { beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import { createMemoryHistory, createRouter } from 'vue-router'
import HostResponseStatusView from './HostResponseStatusView.vue'
import { approveHostResponse, getHostResponse, prepareHostRestore } from '@/api'

vi.mock('@/api', async (original) => {
  const actual = await original<typeof import('@/api')>()
  return {
    ...actual,
    approveHostResponse: vi.fn(),
    getHostResponse: vi.fn(),
    prepareHostRestore: vi.fn(),
  }
})

const requestID = '95000000-0000-4000-8000-000000000001'
const prepared = {
  request_id: requestID,
  event_id: 95,
  server_id: '95000000-0000-4000-8000-000000000002',
  agent_id: '95000000-0000-4000-8000-000000000003',
  hostname: 'edge-01.example.internal',
  action: 'terminate_process' as const,
  escalate: false,
  status: 'prepared' as const,
  created_at: '2026-08-28T10:01:00Z',
  approval_expires_at: '2999-08-28T10:06:00Z',
}

async function mountView() {
  const router = createRouter({
    history: createMemoryHistory(),
    routes: [
      { path: '/events', component: { template: '<div />' } },
      { path: '/events/:id', component: { template: '<div />' } },
      { path: '/host-responses/:id', component: HostResponseStatusView },
    ],
  })
  await router.push('/host-responses/' + requestID)
  await router.isReady()
  return mount(HostResponseStatusView, { global: { plugins: [router] } })
}

describe('HostResponseStatusView', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    vi.mocked(getHostResponse).mockResolvedValue(prepared)
    vi.mocked(approveHostResponse).mockResolvedValue({
      ...prepared,
      status: 'approved',
      approved_at: '2026-08-28T10:02:00Z',
    })
  })

  it('requires the exact case-sensitive hostname before approval', async () => {
    const wrapper = await mountView()
    await flushPromises()
    expect(wrapper.text()).toContain('输入完整主机名批准执行')
    const button = wrapper.get('.approve-button')
    expect(button.attributes('disabled')).toBeDefined()
    await wrapper.get('#hostname-confirm').setValue('EDGE-01.EXAMPLE.INTERNAL')
    expect(button.attributes('disabled')).toBeDefined()
    await wrapper.get('#hostname-confirm').setValue(prepared.hostname)
    expect(button.attributes('disabled')).toBeUndefined()
    await wrapper.get('.approval-form').trigger('submit')
    await flushPromises()
    expect(approveHostResponse).toHaveBeenCalledWith(requestID, {
      confirm_hostname: prepared.hostname,
    })
  })

  it('states that execution_unknown may have executed and is never auto-resent', async () => {
    vi.mocked(getHostResponse).mockResolvedValue({
      ...prepared,
      status: 'execution_unknown',
      approved_at: '2026-08-28T10:02:00Z',
      delivered_at: '2026-08-28T10:03:00Z',
      executing_at: '2026-08-28T10:04:00Z',
      completed_at: '2026-08-28T10:05:00Z',
    })
    const wrapper = await mountView()
    await flushPromises()
    expect(wrapper.text()).toContain('动作可能已经发生')
    expect(wrapper.text()).toContain('绝不会自动重发')
    expect(wrapper.find('.approval-stage').exists()).toBe(false)
  })

  // ---- M4.516a (test debt for M4.514a D-44⑦): source event back link ----

  function backLink(wrapper: Awaited<ReturnType<typeof mountView>>): {
    text: string
    pathname: string
    params: URLSearchParams
    href: string
  } {
    const link = wrapper.get('a.back-link')
    const href = link.attributes('href') ?? ''
    const url = new URL(href, 'http://console.test')
    return { text: link.text(), pathname: url.pathname, params: url.searchParams, href }
  }

  it.each(['2026-10-13T12:34:56.123456Z', '2026-10-13T12:34:56Z', '2026-10-13T12:34:56.1Z'])(
    'M4.516a a valid event_created_at %s links to the exact event identity',
    async (eventCreatedAt) => {
      vi.mocked(getHostResponse).mockResolvedValue({
        ...prepared,
        event_created_at: eventCreatedAt,
      })
      const wrapper = await mountView()
      await flushPromises()

      const link = backLink(wrapper)
      expect(link.text).toBe('← 返回原始事件')
      expect(link.pathname).toBe('/events/95')
      expect(link.params.getAll('at')).toEqual([eventCreatedAt])
      expect(link.params.has('server_id')).toBe(false)
    },
  )

  const malformedEventTimes: Array<[string, unknown]> = [
    ['missing', undefined],
    ['empty', ''],
    ['bad format', 'not-a-time'],
    ['space separator', '2026-10-13 12:34:56Z'],
    ['leading whitespace', ' 2026-10-13T12:34:56Z'],
    ['trailing newline', '2026-10-13T12:34:56Z\n'],
    ['query smuggling', '2026-10-13T12:34:56.123456Z&at=x'],
    ['no zone designator (not UTC)', '2026-10-13T12:34:56.123456'],
    ['lowercase zone designator', '2026-10-13T12:34:56.123456z'],
    ['offset without colon', '2026-10-13T12:34:56+0800'],
    ['too long: 7 fractional digits', '2026-10-13T12:34:56.1234567Z'],
    ['too long: nanoseconds', '2026-10-13T12:34:56.123456789Z'],
    ['too long: 4 KiB', '2026-10-13T12:34:56Z'.padEnd(4096, '0')],
    ['impossible month/day', '2026-13-45T12:34:56Z'],
    ['impossible hour', '2026-10-13T25:00:00Z'],
    ['non-string array', ['2026-10-13T12:34:56Z']],
    ['non-string number', 1791894896123],
  ]

  it.each(malformedEventTimes)(
    'M4.516a event_created_at %s falls back to the server-filtered event list',
    async (_label, eventCreatedAt) => {
      vi.mocked(getHostResponse).mockResolvedValue({
        ...prepared,
        event_created_at: eventCreatedAt as string | undefined,
      })
      const wrapper = await mountView()
      await flushPromises()

      const link = backLink(wrapper)
      expect(link.text).toBe('← 返回该主机事件')
      expect(link.pathname).toBe('/events')
      expect([...link.params.keys()]).toEqual(['server_id'])
      expect(link.params.get('server_id')).toBe(prepared.server_id)
      expect(link.href).not.toContain('/events/95')
      expect(link.params.has('at')).toBe(false)
    },
  )

  it.each([0, -95, 1.5, Number.MAX_SAFE_INTEGER + 2])(
    'M4.516a an unusable event_id %s never builds an event link even with a valid time',
    async (eventID) => {
      vi.mocked(getHostResponse).mockResolvedValue({
        ...prepared,
        event_id: eventID,
        event_created_at: '2026-10-13T12:34:56.123456Z',
      })
      const wrapper = await mountView()
      await flushPromises()

      const link = backLink(wrapper)
      expect(link.text).toBe('← 返回该主机事件')
      expect(link.pathname).toBe('/events')
      expect(link.params.get('server_id')).toBe(prepared.server_id)
      expect(link.params.has('at')).toBe(false)
    },
  )

  it('M4.516a an invalid server_id without a usable event time falls back to the plain list', async () => {
    vi.mocked(getHostResponse).mockResolvedValue({
      ...prepared,
      server_id: 'not-a-uuid',
      event_created_at: 'not-a-time',
    })
    const wrapper = await mountView()
    await flushPromises()

    const link = backLink(wrapper)
    expect(link.text).toBe('← 返回该主机事件')
    expect(link.pathname).toBe('/events')
    expect([...link.params.keys()]).toEqual([])
  })

  it('prepares restore only from a succeeded quarantine ledger without target identity', async () => {
    const restoreID = '95000000-0000-4000-8000-000000000009'
    vi.spyOn(crypto, 'randomUUID').mockReturnValue(restoreID)
    vi.mocked(getHostResponse).mockResolvedValue({
      ...prepared,
      action: 'quarantine_file',
      status: 'succeeded',
      approved_at: '2026-08-28T10:02:00Z',
      delivered_at: '2026-08-28T10:03:00Z',
      executing_at: '2026-08-28T10:04:00Z',
      completed_at: '2026-08-28T10:05:00Z',
    })
    vi.mocked(prepareHostRestore).mockResolvedValue({
      ...prepared,
      request_id: restoreID,
      action: 'restore_file',
      source_request_id: requestID,
    })
    const wrapper = await mountView()
    await flushPromises()
    expect(wrapper.text()).toContain('从隔离账本准备文件恢复')
    expect(wrapper.text()).toContain('原路径、文件摘要与本机隔离元数据不会返回浏览器')
    await wrapper.get('.restore-button').trigger('click')
    await flushPromises()
    expect(prepareHostRestore).toHaveBeenCalledWith(requestID, {
      request_id: restoreID,
      approval_ttl_seconds: 300,
    })
  })
})
