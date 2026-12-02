import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import AgentConfigsView from './AgentConfigsView.vue'
import {
  enqueueAgentConfig,
  listAgentConfigJobs,
  listAgentConfigs,
  listAgents,
  registerAgentConfig,
  type AgentConfigBundle,
} from '@/api'

vi.mock('@/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/api')>()
  return {
    ...actual,
    enqueueAgentConfig: vi.fn(),
    listAgentConfigJobs: vi.fn(),
    listAgentConfigs: vi.fn(),
    listAgents: vi.fn(),
    registerAgentConfig: vi.fn(),
  }
})

const bundle: AgentConfigBundle = {
  config_id: 'prod-r2',
  revision: 2,
  sha256: 'a'.repeat(64),
  size: 2907,
  signature: 'b'.repeat(86),
  created_at: '2026-08-25T08:00:00Z',
}
let wrapper: VueWrapper | undefined

describe('AgentConfigsView', () => {
  beforeEach(() => {
    vi.mocked(listAgentConfigs)
      .mockReset()
      .mockResolvedValue({ items: [bundle], count: 1 })
    vi.mocked(listAgentConfigJobs).mockReset().mockResolvedValue({ items: [], count: 0 })
    vi.mocked(listAgents)
      .mockReset()
      .mockResolvedValue({
        items: [
          {
            id: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
            server_id: 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb',
            hostname: 'edge-prod-01',
            version: '1.9.0',
            status: 'online',
            lifecycle_version: 1,
            created_at: '2026-08-24T08:00:00Z',
          },
        ],
        count: 1,
        limit: 100,
      })
    vi.mocked(registerAgentConfig).mockReset().mockResolvedValue(bundle)
    vi.mocked(enqueueAgentConfig).mockReset().mockResolvedValue({
      id: 'cccccccc-cccc-4ccc-8ccc-cccccccccccc',
      agent_id: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
      config: bundle,
      from_revision: 1,
      status: 'pending',
      claim_epoch: 0,
      created_at: '2026-08-25T08:10:00Z',
    })
  })

  afterEach(() => {
    wrapper?.unmount()
    wrapper = undefined
  })

  it('M4.508a⑧ requests only non-revoked Agents through the composite cursor', async () => {
    wrapper = mount(AgentConfigsView)
    await flushPromises()
    expect(listAgents).toHaveBeenCalledWith({
      status: ['online', 'offline', 'degraded', 'enrolling'],
      limit: 200,
    })
  })

  it('requires explicit single-agent confirmation and enqueues only identities', async () => {
    wrapper = mount(AgentConfigsView)
    await flushPromises()
    const button = wrapper.get('.deploy-action')
    expect(button.attributes('disabled')).toBeDefined()
    await wrapper.get('.deploy-pane select').setValue('aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa')
    await wrapper.get('.confirm-line input').setValue(true)
    await button.trigger('click')
    await flushPromises()
    expect(enqueueAgentConfig).toHaveBeenCalledWith(
      'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
      'prod-r2',
    )
    expect(wrapper.text()).toContain('等待领取')
  })

  it('registers a bounded manifest without YAML body, URL or path', async () => {
    wrapper = mount(AgentConfigsView)
    await flushPromises()
    await wrapper.get('textarea').setValue(JSON.stringify(bundle))
    await wrapper.get('.primary').trigger('click')
    await flushPromises()
    expect(registerAgentConfig).toHaveBeenCalledWith({
      config_id: bundle.config_id,
      revision: bundle.revision,
      sha256: bundle.sha256,
      size: bundle.size,
      signature: bundle.signature,
    })
    expect(wrapper.text()).toContain('已通过 Center 二次验签')
  })
})
