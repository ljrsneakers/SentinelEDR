import { beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import AgentDetailView from './AgentDetailView.vue'
import { getAgent, listCommands, revokeAgent } from '@/api'
import type { Agent, CommandView, KeysetList } from '@/api'
import { useAuthStore } from '@/stores/auth'

vi.mock('@/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/api')>()
  return {
    ...actual,
    getAgent: vi.fn(),
    listCommands: vi.fn(),
    revokeAgent: vi.fn(),
  }
})

vi.mock('vue-router', async (importOriginal) => {
  const actual = await importOriginal<typeof import('vue-router')>()
  return {
    ...actual,
    useRoute: () => ({ params: { id: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa' } }),
  }
})

const getAgentMock = vi.mocked(getAgent)
const listCommandsMock = vi.mocked(listCommands)
const revokeAgentMock = vi.mocked(revokeAgent)

function sampleAgent(): Agent {
  return {
    id: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
    server_id: '11111111-1111-4111-8111-111111111111',
    hostname: 'edge-prod-01',
    version: 'v1.9.0',
    status: 'online',
    lifecycle_version: 3,
    last_heartbeat: '2026-08-22T09:00:00Z',
    enrolled_at: '2026-08-20T09:00:00Z',
    created_at: '2026-08-20T08:59:00Z',
  }
}

function commandPage(items: CommandView[]): KeysetList<CommandView> {
  return { items, count: items.length, limit: 25 }
}

function mountView() {
  return mount(AgentDetailView, {
    global: {
      stubs: {
        RouterLink: { template: '<a><slot /></a>' },
      },
    },
  })
}

describe('AgentDetailView', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    useAuthStore().role = 'owner'
    getAgentMock.mockReset()
    listCommandsMock.mockReset()
    revokeAgentMock.mockReset()
    getAgentMock.mockResolvedValue(sampleAgent())
    listCommandsMock.mockResolvedValue(
      commandPage([
        {
          id: '22222222-2222-4222-8222-222222222222',
          agent_id: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
          action: 'block_ip',
          ip: '45.9.148.99',
          status: 'pending',
          ttl_sec: 3600,
          reason: 'manual response',
          created_at: '2026-08-22T09:05:00Z',
        },
      ]),
    )
  })

  it('loads the exact Agent identity and an independently scoped command window', async () => {
    const wrapper = mountView()
    await flushPromises()

    expect(getAgentMock).toHaveBeenCalledWith('aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa')
    expect(listCommandsMock).toHaveBeenCalledWith({
      agent_id: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
      limit: 25,
    })
    expect(wrapper.text()).toContain('edge-prod-01')
    expect(wrapper.text()).toContain('v3')
    expect(wrapper.text()).toContain('45.9.148.99')
    expect(wrapper.text()).toContain('待完成命令')
  })

  it('keeps the identity dossier visible when command history fails', async () => {
    listCommandsMock.mockRejectedValue(new Error('command reader failed'))
    const wrapper = mountView()
    await flushPromises()

    expect(wrapper.text()).toContain('edge-prod-01')
    expect(wrapper.text()).toContain('command reader failed')
    expect(wrapper.find('.identity-card').exists()).toBe(true)
  })

  it('requires the exact UUID before reusing the lifecycle CAS', async () => {
    revokeAgentMock.mockResolvedValue({
      id: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
      server_id: '11111111-1111-4111-8111-111111111111',
      status: 'revoked',
      lifecycle_version: 4,
      revoked_at: '2026-08-22T10:00:00Z',
    })
    const wrapper = mountView()
    await flushPromises()

    await wrapper.get('.danger-action').trigger('click')
    await wrapper.get('.confirm-panel').trigger('submit')
    expect(revokeAgentMock).not.toHaveBeenCalled()
    expect(wrapper.text()).toContain('请输入完整 Agent UUID')

    await wrapper.get('.confirm-panel input').setValue('aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa')
    await wrapper.get('.confirm-panel').trigger('submit')
    await flushPromises()
    expect(revokeAgentMock).toHaveBeenCalledWith('aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', 3)
    expect(wrapper.text()).toContain('TOMBSTONE ACTIVE')
  })

  it('keeps lifecycle mutation controls absent for non-owners', async () => {
    useAuthStore().role = 'admin'
    const wrapper = mountView()
    await flushPromises()
    expect(wrapper.find('.danger-action').exists()).toBe(false)
    expect(wrapper.find('.confirm-panel').exists()).toBe(false)
  })
})
