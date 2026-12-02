import { beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount, RouterLinkStub } from '@vue/test-utils'
import SitesView from './SitesView.vue'
import { listSites } from '@/api'
import type { KeysetList, SiteAsset } from '@/api'

vi.mock('@/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/api')>()
  return { ...actual, listSites: vi.fn() }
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

const listSitesMock = vi.mocked(listSites)

function site(id: string, createdAt: string): SiteAsset {
  return {
    id,
    server_id: '20000000-0000-4000-8000-000000000001',
    hostname: 'edge-web-01',
    domain: `${id}.example.com`,
    doc_root: `/srv/www/${id}`,
    system_user: 'www',
    cms: 'wordpress',
    php_version: '8.3',
    created_at: createdAt,
  }
}

function page(
  items: SiteAsset[],
  nextBefore?: string,
  nextBeforeID?: string,
): KeysetList<SiteAsset> {
  return {
    items,
    count: items.length,
    limit: 25,
    ...(nextBefore ? { next_before: nextBefore } : {}),
    ...(nextBeforeID ? { next_before_id: nextBeforeID } : {}),
  }
}

describe('SitesView', () => {
  beforeEach(() => {
    listSitesMock.mockReset()
    pushMock.mockReset()
    replaceMock.mockClear()
  })

  it('preserves parent Server scope across paired keyset pagination', async () => {
    const firstID = '30000000-0000-4000-8000-000000000002'
    const secondID = '30000000-0000-4000-8000-000000000001'
    listSitesMock
      .mockResolvedValueOnce(
        page([site(firstID, '2026-08-22T08:00:00Z')], '2026-08-22T08:00:00Z', firstID),
      )
      .mockResolvedValueOnce(page([site(secondID, '2026-08-22T07:00:00Z')]))
    const wrapper = mount(SitesView, { global: { stubs: { RouterLink: RouterLinkStub } } })
    await flushPromises()

    expect(listSitesMock).toHaveBeenNthCalledWith(1, {
      server_id: '20000000-0000-4000-8000-000000000001',
      limit: 25,
    })
    expect(wrapper.text()).toContain('父服务器过滤')
    await wrapper.get('.load-more button').trigger('click')
    await flushPromises()
    expect(listSitesMock).toHaveBeenNthCalledWith(2, {
      server_id: '20000000-0000-4000-8000-000000000001',
      limit: 25,
      before: '2026-08-22T08:00:00Z',
      before_id: firstID,
    })
    expect(wrapper.findAll('tbody tr')).toHaveLength(2)
  })

  it('navigates one census row to its stable detail identity', async () => {
    const id = '30000000-0000-4000-8000-000000000001'
    listSitesMock.mockResolvedValue(page([site(id, '2026-08-22T08:00:00Z')]))
    const wrapper = mount(SitesView, { global: { stubs: { RouterLink: RouterLinkStub } } })
    await flushPromises()
    await wrapper.get('tbody tr').trigger('click')
    expect(pushMock).toHaveBeenCalledWith({ name: 'site-detail', params: { id } })
  })
})
