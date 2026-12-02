import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import AgentInstallersView from './AgentInstallersView.vue'
import { createAgentInstaller, listAgentInstallers } from '@/api'

vi.mock('@/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/api')>()
  return { ...actual, createAgentInstaller: vi.fn(), listAgentInstallers: vi.fn() }
})

let wrapper: VueWrapper | undefined

describe('AgentInstallersView', () => {
  beforeEach(() => {
    vi.mocked(listAgentInstallers).mockReset().mockResolvedValue({
      items: [],
      count: 0,
      endpoint: 'https://edr.example:8443',
    })
    vi.mocked(createAgentInstaller)
      .mockReset()
      .mockResolvedValue({
        blob: new Blob(['package']),
        id: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
        filename: 'sentineledr-agent-web-01.example-linux-amd64.run',
        sha256: 'a'.repeat(64),
        expires_at: '2026-08-29T00:00:00Z',
      })
    vi.stubGlobal('URL', {
      ...URL,
      createObjectURL: vi.fn(() => 'blob:installer'),
      revokeObjectURL: vi.fn(),
    })
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {})
  })

  afterEach(() => {
    wrapper?.unmount()
    wrapper = undefined
    vi.restoreAllMocks()
    vi.unstubAllGlobals()
  })

  it('freezes the server endpoint and requires credential handling acknowledgement', async () => {
    wrapper = mount(AgentInstallersView, { global: { stubs: { RouterLink: true } } })
    await flushPromises()
    expect(wrapper.text()).toContain('https://edr.example:8443')
    const issue = wrapper.get('.issue-button')
    expect(issue.attributes('disabled')).toBeDefined()
    await wrapper.get('input[placeholder="web-01.example"]').setValue('WEB-01.EXAMPLE')
    await wrapper.get('.acknowledgement input').setValue(true)
    expect(issue.attributes('disabled')).toBeUndefined()
    await wrapper.get('form').trigger('submit')
    await flushPromises()
    expect(createAgentInstaller).toHaveBeenCalledWith({
      hostname: 'web-01.example',
      architecture: 'amd64',
      ttl_hours: 24,
    })
    expect(wrapper.text()).toContain('安装包已签发')
    expect(wrapper.text()).toContain('sudo bash ./sentineledr-agent-web-01.example-linux-amd64.run')
  })

  it('renders database-authoritative progress and stable asset links', async () => {
    vi.mocked(listAgentInstallers).mockResolvedValue({
      endpoint: 'https://edr.example:8443',
      count: 1,
      items: [
        {
          id: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
          server_id: 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb',
          agent_id: 'cccccccc-cccc-4ccc-8ccc-cccccccccccc',
          hostname: 'web-01.example',
          architecture: 'amd64',
          status: 'online',
          issued_at: '2026-08-28T00:00:00Z',
          expires_at: '2026-08-29T00:00:00Z',
          enrolled_at: '2026-08-28T00:02:00Z',
          last_heartbeat: '2026-08-28T00:05:00Z',
        },
      ],
    })
    wrapper = mount(AgentInstallersView, { global: { stubs: { RouterLink: true } } })
    await flushPromises()
    expect(wrapper.text()).toContain('web-01.example')
    expect(wrapper.text()).toContain('已在线')
    expect(wrapper.getComponent({ name: 'RouterLink' }).attributes('to')).toBe(
      '/agents/cccccccc-cccc-4ccc-8ccc-cccccccccccc',
    )
  })
})
