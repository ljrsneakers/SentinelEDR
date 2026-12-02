import { beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import AgentsView from './AgentsView.vue'
import { listAgents, revokeAgent, ApiError } from '@/api'
import type { Agent, KeysetList } from '@/api'
import { useAuthStore } from '@/stores/auth'

vi.mock('@/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/api')>()
  return { ...actual, listAgents: vi.fn(), revokeAgent: vi.fn() }
})
const pushMock = vi.fn()
vi.mock('vue-router', async (importOriginal) => {
  const actual = await importOriginal<typeof import('vue-router')>()
  return { ...actual, useRouter: () => ({ push: pushMock }) }
})

const listAgentsMock = vi.mocked(listAgents)
const revokeAgentMock = vi.mocked(revokeAgent)

function agent(id: string, createdAt: string): Agent {
  return {
    id,
    server_id: '11111111-1111-4111-8111-111111111111',
    hostname: `host-${id}`,
    status: 'online',
    lifecycle_version: 1,
    created_at: createdAt,
  }
}

function page(items: Agent[], nextBefore?: string, nextBeforeId?: string): KeysetList<Agent> {
  return {
    items,
    count: items.length,
    limit: 25,
    ...(nextBefore ? { next_before: nextBefore } : {}),
    ...(nextBeforeId ? { next_before_id: nextBeforeId } : {}),
  }
}

describe('AgentsView keyset pagination', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    useAuthStore().role = 'owner'
    listAgentsMock.mockReset()
    revokeAgentMock.mockReset()
    pushMock.mockReset()
  })

  it('uses the paired cursor and resets it when the filter changes', async () => {
    listAgentsMock
      .mockResolvedValueOnce(
        page([agent('a2', '2026-08-18T08:00:00Z')], '2026-08-18T08:00:00Z', 'a2'),
      )
      .mockResolvedValueOnce(page([agent('a1', '2026-08-18T07:00:00Z')]))
      .mockResolvedValueOnce(page([agent('a0', '2026-08-18T06:00:00Z')]))
    const wrapper = mount(AgentsView)
    await flushPromises()

    await wrapper.find('.load-more button').trigger('click')
    await flushPromises()
    expect(listAgentsMock).toHaveBeenNthCalledWith(2, {
      status: undefined,
      limit: 25,
      before: '2026-08-18T08:00:00Z',
      before_id: 'a2',
    })
    expect(wrapper.findAll('tbody tr')).toHaveLength(2)

    await wrapper.find('select').setValue('offline')
    await flushPromises()
    expect(listAgentsMock).toHaveBeenLastCalledWith({ status: ['offline'], limit: 25 })
    expect(wrapper.findAll('tbody tr')).toHaveLength(1)
  })

  it('opens the dedicated Agent dossier from a normal row click', async () => {
    listAgentsMock.mockResolvedValue(page([agent('a1', '2026-08-18T07:00:00Z')]))
    const wrapper = mount(AgentsView)
    await flushPromises()
    await wrapper.get('tbody tr').trigger('click')
    expect(pushMock).toHaveBeenCalledWith({ name: 'agent-detail', params: { id: 'a1' } })
  })

  it('shows the irreversible action only to owners and requires the exact Agent UUID', async () => {
    listAgentsMock.mockResolvedValue(page([agent('a1', '2026-08-18T07:00:00Z')]))
    revokeAgentMock.mockResolvedValue({
      id: 'a1',
      server_id: '11111111-1111-4111-8111-111111111111',
      status: 'revoked',
      lifecycle_version: 2,
      revoked_at: '2026-08-22T09:00:00Z',
    })
    const wrapper = mount(AgentsView)
    await flushPromises()

    await wrapper.get('.revoke-button').trigger('click')
    expect(revokeAgentMock).not.toHaveBeenCalled()
    expect(pushMock).not.toHaveBeenCalled()
    await wrapper.get('.revoke-panel').trigger('submit')
    expect(wrapper.text()).toContain('请输入完整 Agent UUID')
    expect(revokeAgentMock).not.toHaveBeenCalled()

    await wrapper.get('.revoke-field input').setValue('a1')
    await wrapper.get('.revoke-panel').trigger('submit')
    await flushPromises()
    expect(revokeAgentMock).toHaveBeenCalledWith('a1', 1)
    expect(wrapper.text()).toContain('已永久吊销')
    expect(wrapper.find('.revoke-panel').exists()).toBe(false)
  })

  it('does not render permanent revocation controls for admins', async () => {
    useAuthStore().role = 'admin'
    listAgentsMock.mockResolvedValue(page([agent('a1', '2026-08-18T07:00:00Z')]))
    const wrapper = mount(AgentsView)
    await flushPromises()
    expect(wrapper.find('.revoke-button').exists()).toBe(false)
    expect(wrapper.text()).not.toContain('永久吊销')
  })

  it('refreshes authoritative state when completion is unknown', async () => {
    const target = agent('a1', '2026-08-18T07:00:00Z')
    listAgentsMock.mockResolvedValueOnce(page([target])).mockResolvedValueOnce(
      page([
        {
          ...target,
          status: 'revoked',
          lifecycle_version: 2,
          revoked_at: '2026-08-22T09:00:00Z',
        },
      ]),
    )
    revokeAgentMock.mockRejectedValue(new ApiError(0, 'network', null))
    const wrapper = mount(AgentsView)
    await flushPromises()
    await wrapper.get('.revoke-button').trigger('click')
    await wrapper.get('.revoke-field input').setValue('a1')
    await wrapper.get('.revoke-panel').trigger('submit')
    await flushPromises()
    expect(listAgentsMock).toHaveBeenCalledTimes(2)
    expect(wrapper.text()).toContain('权威状态确认为永久吊销')
  })
})
