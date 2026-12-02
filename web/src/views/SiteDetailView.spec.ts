import { beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount, RouterLinkStub } from '@vue/test-utils'
import SiteDetailView from './SiteDetailView.vue'
import { getSite } from '@/api'
import type { SiteAsset } from '@/api'

vi.mock('@/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/api')>()
  return { ...actual, getSite: vi.fn() }
})
vi.mock('vue-router', async (importOriginal) => {
  const actual = await importOriginal<typeof import('vue-router')>()
  return {
    ...actual,
    useRoute: () => ({ params: { id: '30000000-0000-4000-8000-000000000001' } }),
  }
})

const getSiteMock = vi.mocked(getSite)

function sampleSite(): SiteAsset {
  return {
    id: '30000000-0000-4000-8000-000000000001',
    server_id: '20000000-0000-4000-8000-000000000001',
    hostname: 'edge-web-01',
    domain: 'shop.example.com',
    doc_root: '/srv/www/shop',
    system_user: 'shop',
    cms: 'wordpress',
    php_version: '8.3',
    created_at: '2026-08-22T08:00:00Z',
  }
}

describe('SiteDetailView', () => {
  beforeEach(() => {
    getSiteMock.mockReset()
    getSiteMock.mockResolvedValue(sampleSite())
  })

  it('reads the exact Site and renders parent lineage without internal labels', async () => {
    const wrapper = mount(SiteDetailView, {
      global: { stubs: { RouterLink: RouterLinkStub } },
    })
    await flushPromises()
    expect(getSiteMock).toHaveBeenCalledWith('30000000-0000-4000-8000-000000000001')
    expect(wrapper.text()).toContain('shop.example.com')
    expect(wrapper.text()).toContain('edge-web-01')
    expect(wrapper.text()).toContain('/srv/www/shop')
    expect(wrapper.text()).toContain('PHP 8.3')
    expect(wrapper.text()).toContain('不包含 Worker 内部 labels')
    const links = wrapper.findAllComponents(RouterLinkStub)
    expect(
      links.some((link) => link.props('to') === '/servers/20000000-0000-4000-8000-000000000001'),
    ).toBe(true)
  })
})
