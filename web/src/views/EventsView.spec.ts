import { beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount, RouterLinkStub } from '@vue/test-utils'
import EventsView from './EventsView.vue'
import { listEvents } from '@/api'
import type { EventAsset, KeysetList } from '@/api'

vi.mock('@/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/api')>()
  return { ...actual, listEvents: vi.fn() }
})

const { pushMock, replaceMock } = vi.hoisted(() => ({
  pushMock: vi.fn(),
  replaceMock: vi.fn(() => Promise.resolve()),
}))
vi.mock('vue-router', async (importOriginal) => {
  const actual = await importOriginal<typeof import('vue-router')>()
  return {
    ...actual,
    useRoute: () => ({ query: { server_id: '20000000-0000-4000-8000-000000000001' } }),
    useRouter: () => ({ push: pushMock, replace: replaceMock }),
  }
})

const listEventsMock = vi.mocked(listEvents)

function event(id: string, createdAt: string): EventAsset {
  return {
    id,
    server_id: '20000000-0000-4000-8000-000000000001',
    hostname: 'edge-web-01',
    site_id: '30000000-0000-4000-8000-000000000001',
    site_domain: 'shop.example.com',
    type: 'process',
    severity: 'high',
    score: 88,
    title: '可疑进程谱系',
    created_at: createdAt,
  }
}

function page(items: EventAsset[], before?: string, beforeID?: string): KeysetList<EventAsset> {
  return {
    items,
    count: items.length,
    limit: 30,
    ...(before ? { next_before: before } : {}),
    ...(beforeID ? { next_before_id: beforeID } : {}),
  }
}

describe('EventsView', () => {
  beforeEach(() => {
    listEventsMock.mockReset()
    pushMock.mockReset()
    replaceMock.mockClear()
  })

  it('preserves Server scope across the bigint composite cursor', async () => {
    listEventsMock
      .mockResolvedValueOnce(
        page([event('43', '2026-08-22T09:00:00Z')], '2026-08-22T09:00:00Z', '43'),
      )
      .mockResolvedValueOnce(page([event('42', '2026-08-22T08:00:00Z')]))
    const wrapper = mount(EventsView, { global: { stubs: { RouterLink: RouterLinkStub } } })
    await flushPromises()
    expect(listEventsMock).toHaveBeenNthCalledWith(1, {
      server_id: '20000000-0000-4000-8000-000000000001',
      site_id: undefined,
      type: undefined,
      from: undefined,
      until: undefined,
      limit: 30,
    })
    expect(wrapper.text()).toContain('资产范围已锁定')
    await wrapper.get('.load-more button').trigger('click')
    await flushPromises()
    expect(listEventsMock).toHaveBeenNthCalledWith(
      2,
      expect.objectContaining({
        server_id: '20000000-0000-4000-8000-000000000001',
        before: '2026-08-22T09:00:00Z',
        before_id: '43',
      }),
    )
    expect(wrapper.findAll('tbody tr')).toHaveLength(2)
  })

  it('M4.508a⑪ blocks paging with a cursor that belongs to different, unapplied filters', async () => {
    listEventsMock
      .mockResolvedValueOnce(
        page([event('43', '2026-08-22T09:00:00Z')], '2026-08-22T09:00:00Z', '43'),
      )
      .mockResolvedValueOnce(page([event('7', '2026-08-21T09:00:00Z')]))
    const wrapper = mount(EventsView, { global: { stubs: { RouterLink: RouterLinkStub } } })
    await flushPromises()

    await wrapper.get('.filter-rail select').setValue('ssh')
    const more = wrapper.get('.load-more button')
    expect(more.attributes('disabled')).toBeDefined()
    expect(wrapper.text()).toContain('过滤条件已修改')
    await more.trigger('click')
    await flushPromises()
    expect(listEventsMock).toHaveBeenCalledTimes(1)

    // Applying starts a fresh, cursor-less query with the new filter.
    await wrapper.get('.filter-rail .btn').trigger('click')
    await flushPromises()
    expect(listEventsMock).toHaveBeenCalledTimes(2)
    const second = listEventsMock.mock.calls[1][0]
    expect(second).toMatchObject({ type: 'ssh' })
    expect(second).not.toHaveProperty('before')
    expect(second).not.toHaveProperty('before_id')
    expect(wrapper.findAll('tbody tr')).toHaveLength(1)
  })

  it('M4.508a⑪ load more reuses the exact filters that produced the cursor', async () => {
    listEventsMock
      .mockResolvedValueOnce(page([]))
      .mockResolvedValueOnce(
        page([event('43', '2026-08-22T09:00:00Z')], '2026-08-22T09:00:00Z', '43'),
      )
      .mockResolvedValueOnce(page([event('42', '2026-08-22T08:00:00Z')]))
    const wrapper = mount(EventsView, { global: { stubs: { RouterLink: RouterLinkStub } } })
    await flushPromises()
    await wrapper.get('.filter-rail select').setValue('process')
    await wrapper.get('.filter-rail .btn').trigger('click')
    await flushPromises()

    await wrapper.get('.load-more button').trigger('click')
    await flushPromises()
    expect(listEventsMock).toHaveBeenLastCalledWith(
      expect.objectContaining({ type: 'process', before: '2026-08-22T09:00:00Z', before_id: '43' }),
    )
  })

  it('M4.508a⑪ rejects a window whose start is not before its end without calling Center', async () => {
    listEventsMock.mockResolvedValue(page([]))
    const wrapper = mount(EventsView, { global: { stubs: { RouterLink: RouterLinkStub } } })
    await flushPromises()
    const [from, until] = wrapper.findAll('.filter-rail input[type="datetime-local"]')
    await from.setValue('2026-08-22T10:00')
    await until.setValue('2026-08-22T09:00')
    await wrapper.get('.filter-rail .btn').trigger('click')
    await flushPromises()

    expect(listEventsMock).toHaveBeenCalledTimes(1)
    expect(wrapper.text()).toContain('起始时间必须早于截止时间')
  })

  it('navigates with the full partition identity instead of bigint alone', async () => {
    const item = event('42', '2026-08-22T09:00:00.123Z')
    listEventsMock.mockResolvedValue(page([item]))
    const wrapper = mount(EventsView, { global: { stubs: { RouterLink: RouterLinkStub } } })
    await flushPromises()
    await wrapper.get('tbody tr').trigger('click')
    expect(pushMock).toHaveBeenCalledWith({
      name: 'event-detail',
      params: { id: '42' },
      query: { at: '2026-08-22T09:00:00.123Z' },
    })
  })
})
