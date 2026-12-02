import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import AgentUpgradesView from './AgentUpgradesView.vue'
import {
  enqueueAgentUpgrade,
  listAgentReleases,
  listAgentUpgrades,
  listAgents,
  registerAgentRelease,
  type AgentRelease,
} from '@/api'

vi.mock('@/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/api')>()
  return {
    ...actual,
    enqueueAgentUpgrade: vi.fn(),
    listAgentReleases: vi.fn(),
    listAgentUpgrades: vi.fn(),
    listAgents: vi.fn(),
    registerAgentRelease: vi.fn(),
  }
})

const release: AgentRelease = {
  release_id: 'v2-linux-amd64',
  target_version: '2.0.0',
  architecture: 'amd64',
  sha256: 'a'.repeat(64),
  size: 4096,
  signature: 'b'.repeat(86),
  created_at: '2026-08-25T08:00:00Z',
}
let wrapper: VueWrapper | undefined

describe('AgentUpgradesView', () => {
  beforeEach(() => {
    vi.mocked(listAgentReleases)
      .mockReset()
      .mockResolvedValue({ items: [release], count: 1 })
    vi.mocked(listAgentUpgrades).mockReset().mockResolvedValue({ items: [], count: 0 })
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
    vi.mocked(registerAgentRelease).mockReset().mockResolvedValue(release)
    vi.mocked(enqueueAgentUpgrade).mockReset().mockResolvedValue({
      id: 'cccccccc-cccc-4ccc-8ccc-cccccccccccc',
      agent_id: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
      release,
      from_version: '1.9.0',
      status: 'pending',
      claim_epoch: 0,
      created_at: '2026-08-25T08:10:00Z',
    })
  })

  afterEach(() => {
    wrapper?.unmount()
    wrapper = undefined
  })

  it('loads the release rail and requires explicit single-host confirmation', async () => {
    wrapper = mount(AgentUpgradesView)
    await flushPromises()
    expect(wrapper.text()).toContain('RELEASE RAIL ARMED')
    expect(wrapper.text()).toContain('edge-prod-01')
    const button = wrapper.get('.danger-action')
    expect(button.attributes('disabled')).toBeDefined()
    await wrapper.get('.launch-bay select').setValue('aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa')
    await wrapper.get('.confirm-line input').setValue(true)
    expect(button.attributes('disabled')).toBeUndefined()
    await button.trigger('click')
    await flushPromises()
    expect(enqueueAgentUpgrade).toHaveBeenCalledWith(
      'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
      'v2-linux-amd64',
    )
    expect(wrapper.text()).toContain('等待领取')
  })

  it('M4.508a⑧ walks every Agent page with a non-revoked status filter', async () => {
    vi.mocked(listAgents)
      .mockReset()
      .mockResolvedValueOnce({
        items: [
          {
            id: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
            server_id: 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb',
            hostname: 'edge-prod-01',
            status: 'online',
            lifecycle_version: 1,
            created_at: '2026-08-24T08:00:00Z',
          },
        ],
        count: 1,
        limit: 200,
        next_before: '2026-08-24T08:00:00Z',
        next_before_id: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
      })
      .mockResolvedValueOnce({
        items: [
          {
            id: 'dddddddd-dddd-4ddd-8ddd-dddddddddddd',
            server_id: 'eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee',
            hostname: 'edge-page-two',
            status: 'offline',
            lifecycle_version: 1,
            created_at: '2026-08-23T08:00:00Z',
          },
          {
            id: 'ffffffff-ffff-4fff-8fff-ffffffffffff',
            server_id: 'eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee',
            hostname: 'edge-revoked',
            status: 'revoked',
            lifecycle_version: 2,
            created_at: '2026-08-22T08:00:00Z',
          },
        ],
        count: 2,
        limit: 200,
      })
    wrapper = mount(AgentUpgradesView)
    await flushPromises()

    expect(listAgents).toHaveBeenNthCalledWith(1, {
      status: ['online', 'offline', 'degraded', 'enrolling'],
      limit: 200,
    })
    expect(listAgents).toHaveBeenNthCalledWith(2, {
      status: ['online', 'offline', 'degraded', 'enrolling'],
      limit: 200,
      before: '2026-08-24T08:00:00Z',
      before_id: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
    })
    const options = wrapper.findAll('.launch-bay select')[0].findAll('option')
    expect(options.map((option) => option.text()).join('\n')).toContain('edge-page-two')
    expect(wrapper.text()).not.toContain('edge-revoked')
    expect(wrapper.find('.agent-window-note').exists()).toBe(false)
  })

  it('M4.508a⑧ states when the bounded Agent window may be incomplete', async () => {
    let n = 0
    vi.mocked(listAgents)
      .mockReset()
      .mockImplementation(async () => {
        n += 1
        const id = `aaaaaaaa-aaaa-4aaa-8aaa-${String(n).padStart(12, '0')}`
        return {
          items: [
            {
              id,
              server_id: 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb',
              hostname: `edge-${n}`,
              status: 'online',
              lifecycle_version: 1,
              created_at: '2026-08-24T08:00:00Z',
            },
          ],
          count: 1,
          limit: 200,
          next_before: `2026-08-24T08:00:${String(n).padStart(2, '0')}Z`,
          next_before_id: id,
        }
      })
    wrapper = mount(AgentUpgradesView)
    await flushPromises()

    expect(listAgents).toHaveBeenCalledTimes(10)
    expect(wrapper.get('.agent-window-note').text()).toContain('2000')
  })

  it('passes a pasted manifest to Center verification without any URL or path field', async () => {
    wrapper = mount(AgentUpgradesView)
    await flushPromises()
    await wrapper.get('textarea').setValue(JSON.stringify(release))
    await wrapper.get('.primary').trigger('click')
    await flushPromises()
    expect(registerAgentRelease).toHaveBeenCalledWith({
      release_id: release.release_id,
      target_version: release.target_version,
      architecture: release.architecture,
      sha256: release.sha256,
      size: release.size,
      signature: release.signature,
    })
    expect(wrapper.text()).toContain('已通过 Center 二次验证并登记')
  })
})
