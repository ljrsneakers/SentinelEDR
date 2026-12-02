import { beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import ServersView from './ServersView.vue'
import { listServers } from '@/api'
import type { KeysetList, Server } from '@/api'

vi.mock('@/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/api')>()
  return { ...actual, listServers: vi.fn() }
})
vi.mock('vue-router', async (importOriginal) => {
  const actual = await importOriginal<typeof import('vue-router')>()
  return { ...actual, useRouter: () => ({ push: vi.fn() }) }
})

const listServersMock = vi.mocked(listServers)

function server(id: string, createdAt: string): Server {
  return {
    id,
    hostname: `host-${id}`,
    risk_score: 0,
    status: 'online',
    agent_count: 1,
    created_at: createdAt,
  }
}

function page(items: Server[], nextBefore?: string, nextBeforeId?: string): KeysetList<Server> {
  return {
    items,
    count: items.length,
    limit: 25,
    ...(nextBefore ? { next_before: nextBefore } : {}),
    ...(nextBeforeId ? { next_before_id: nextBeforeId } : {}),
  }
}

describe('ServersView keyset pagination', () => {
  beforeEach(() => listServersMock.mockReset())

  it('uses both cursor fields for load-more and appends rows', async () => {
    listServersMock
      .mockResolvedValueOnce(
        page([server('s2', '2026-08-18T08:00:00Z')], '2026-08-18T08:00:00Z', 's2'),
      )
      .mockResolvedValueOnce(page([server('s1', '2026-08-18T07:00:00Z')]))
    const wrapper = mount(ServersView)
    await flushPromises()

    await wrapper.find('.load-more button').trigger('click')
    await flushPromises()

    expect(listServersMock).toHaveBeenNthCalledWith(1, { status: undefined, limit: 25 })
    expect(listServersMock).toHaveBeenNthCalledWith(2, {
      status: undefined,
      limit: 25,
      before: '2026-08-18T08:00:00Z',
      before_id: 's2',
    })
    expect(wrapper.findAll('tbody tr')).toHaveLength(2)
  })

  it('resets accumulated rows and cursor when status changes', async () => {
    listServersMock
      .mockResolvedValueOnce(
        page([server('s2', '2026-08-18T08:00:00Z')], '2026-08-18T08:00:00Z', 's2'),
      )
      .mockResolvedValueOnce(page([server('s1', '2026-08-18T07:00:00Z')]))
    const wrapper = mount(ServersView)
    await flushPromises()

    await wrapper.find('#server-status').setValue('offline')
    await flushPromises()

    expect(listServersMock).toHaveBeenLastCalledWith({ status: ['offline'], limit: 25 })
    expect(wrapper.findAll('tbody tr')).toHaveLength(1)
  })
})
