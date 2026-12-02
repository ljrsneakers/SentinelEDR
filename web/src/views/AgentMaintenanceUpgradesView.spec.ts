import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import AgentMaintenanceUpgradesView from './AgentMaintenanceUpgradesView.vue'
import {
  enqueueMaintenanceUpgrade,
  listAgents,
  listMaintenanceReleases,
  listMaintenanceUpgrades,
  registerMaintenanceRelease,
  type MaintenanceRelease,
} from '@/api'

vi.mock('@/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/api')>()
  return {
    ...actual,
    enqueueMaintenanceUpgrade: vi.fn(),
    listAgents: vi.fn(),
    listMaintenanceReleases: vi.fn(),
    listMaintenanceUpgrades: vi.fn(),
    registerMaintenanceRelease: vi.fn(),
  }
})

const release: MaintenanceRelease = {
  release_id: 'quarantinekeyctl-m4405a',
  target_version: 'm4.405a',
  tool: 'quarantinekeyctl',
  architecture: 'amd64',
  size: 4096,
  created_at: '2026-08-30T08:00:00Z',
}
let wrapper: VueWrapper | undefined

describe('AgentMaintenanceUpgradesView', () => {
  beforeEach(() => {
    vi.mocked(listMaintenanceReleases)
      .mockReset()
      .mockResolvedValue({ items: [release], count: 1 })
    vi.mocked(listMaintenanceUpgrades)
      .mockReset()
      .mockResolvedValue({
        items: [
          {
            id: 'cccccccc-cccc-4ccc-8ccc-cccccccccccc',
            agent_id: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
            release,
            from_version: 'm4.404a',
            status: 'execution_unknown',
            created_at: '2026-08-30T08:10:00Z',
          },
        ],
        count: 1,
      })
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
            created_at: '2026-08-30T08:00:00Z',
          },
        ],
        count: 1,
        limit: 100,
      })
    vi.mocked(registerMaintenanceRelease).mockReset().mockResolvedValue(release)
    vi.mocked(enqueueMaintenanceUpgrade).mockReset().mockResolvedValue({
      id: 'dddddddd-dddd-4ddd-8ddd-dddddddddddd',
      agent_id: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
      release,
      from_version: 'm4.404a',
      status: 'pending',
      created_at: '2026-08-30T08:20:00Z',
    })
  })

  afterEach(() => {
    wrapper?.unmount()
    wrapper = undefined
  })

  it('M4.508a⑧ requests only non-revoked Agents through the composite cursor', async () => {
    wrapper = mount(AgentMaintenanceUpgradesView)
    await flushPromises()
    expect(listAgents).toHaveBeenCalledWith({
      status: ['online', 'offline', 'degraded', 'enrolling'],
      limit: 200,
    })
  })

  it('shows execution_unknown as an explicit manual blocking state', async () => {
    wrapper = mount(AgentMaintenanceUpgradesView)
    await flushPromises()
    expect(wrapper.text()).toContain('执行结果未知')
    expect(wrapper.text()).toContain('必须人工现场核查')
    expect(wrapper.text()).not.toContain('重试')
    expect(wrapper.text()).not.toContain('强制完成')
  })

  it('requires single-Agent confirmation and sends only the two identities', async () => {
    wrapper = mount(AgentMaintenanceUpgradesView)
    await flushPromises()
    const button = wrapper.get('.submit')
    expect(button.attributes('disabled')).toBeDefined()
    await wrapper.get('select').setValue('aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa')
    await wrapper.get('.confirm input').setValue(true)
    expect(button.attributes('disabled')).toBeUndefined()
    await button.trigger('click')
    await flushPromises()
    expect(enqueueMaintenanceUpgrade).toHaveBeenCalledWith(
      'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
      'quarantinekeyctl-m4405a',
    )
  })
})
