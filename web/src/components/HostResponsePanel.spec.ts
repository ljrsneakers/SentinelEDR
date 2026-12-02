import { beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { createMemoryHistory, createRouter } from 'vue-router'
import HostResponsePanel from './HostResponsePanel.vue'
import { useAuthStore } from '@/stores/auth'
import { getHostResponseCandidate, prepareHostResponse } from '@/api'

vi.mock('@/api', async (original) => {
  const actual = await original<typeof import('@/api')>()
  return { ...actual, getHostResponseCandidate: vi.fn(), prepareHostResponse: vi.fn() }
})

const candidate = {
  event_id: 95,
  server_id: '95000000-0000-4000-8000-000000000002',
  agent_id: '95000000-0000-4000-8000-000000000003',
  hostname: 'edge-01.example.internal',
  observed_at: '2026-08-28T10:00:00Z',
  target_kind: 'process' as const,
  action: 'terminate_process' as const,
}

describe('HostResponsePanel', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    vi.mocked(getHostResponseCandidate).mockResolvedValue(candidate)
    vi.mocked(prepareHostResponse).mockResolvedValue({
      request_id: '95000000-0000-4000-8000-000000000001',
      event_id: 95,
      server_id: candidate.server_id,
      agent_id: candidate.agent_id,
      hostname: candidate.hostname,
      action: candidate.action,
      escalate: false,
      status: 'prepared',
      created_at: '2026-08-28T10:01:00Z',
      approval_expires_at: '2026-08-28T10:06:00Z',
    })
  })

  it('prepares identities only and leaves execution for the second page', async () => {
    const pinia = createPinia()
    setActivePinia(pinia)
    useAuthStore().role = 'admin'
    const router = createRouter({
      history: createMemoryHistory(),
      routes: [
        { path: '/', component: { template: '<div />' } },
        {
          path: '/host-responses/:id',
          name: 'host-response-status',
          component: { template: '<div />' },
        },
      ],
    })
    await router.push('/')
    await router.isReady()
    vi.spyOn(globalThis.crypto, 'randomUUID').mockReturnValue(
      '95000000-0000-4000-8000-000000000001',
    )
    const wrapper = mount(HostResponsePanel, {
      props: { eventId: '95' },
      global: { plugins: [pinia, router] },
    })
    await flushPromises()
    expect(wrapper.text()).toContain(candidate.hostname)
    expect(wrapper.text()).toContain('不会向 Agent 下发动作')
    expect(wrapper.text()).not.toContain('/tmp/')
    expect(wrapper.text()).not.toContain('PID')
    await wrapper.get('.prepare-button').trigger('click')
    await flushPromises()
    expect(prepareHostResponse).toHaveBeenCalledWith({
      request_id: '95000000-0000-4000-8000-000000000001',
      event_id: 95,
      action: 'terminate_process',
      escalate: false,
      approval_ttl_seconds: 300,
    })
    expect(router.currentRoute.value.name).toBe('host-response-status')
  })

  it('stays absent for analyst sessions and does not query eligibility', async () => {
    const pinia = createPinia()
    setActivePinia(pinia)
    useAuthStore().role = 'analyst'
    const wrapper = mount(HostResponsePanel, {
      props: { eventId: '95' },
      global: { plugins: [pinia] },
    })
    await flushPromises()
    expect(wrapper.find('.host-response-panel').exists()).toBe(false)
    expect(getHostResponseCandidate).not.toHaveBeenCalled()
  })
})
