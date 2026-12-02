import { beforeEach, describe, expect, it, vi } from 'vitest'
import { listAgents } from '@/api'
import type { Agent, KeysetList } from '@/api'
import {
  ACTIVE_AGENT_STATUSES,
  AGENT_CATALOG_MAX_PAGES,
  AGENT_CATALOG_PAGE_SIZE,
  loadActiveAgentCatalog,
} from './agentCatalog'

vi.mock('@/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/api')>()
  return { ...actual, listAgents: vi.fn() }
})

const listAgentsMock = vi.mocked(listAgents)

function agent(id: string, over: Partial<Agent> = {}): Agent {
  return {
    id,
    server_id: 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb',
    hostname: `host-${id}`,
    status: 'online',
    lifecycle_version: 1,
    created_at: '2026-08-24T08:00:00Z',
    ...over,
  }
}

function page(items: Agent[], before?: string, beforeID?: string): KeysetList<Agent> {
  return {
    items,
    count: items.length,
    limit: AGENT_CATALOG_PAGE_SIZE,
    ...(before ? { next_before: before } : {}),
    ...(beforeID ? { next_before_id: beforeID } : {}),
  }
}

describe('loadActiveAgentCatalog (M4.508a⑧)', () => {
  beforeEach(() => {
    listAgentsMock.mockReset()
  })

  it('walks the composite cursor to the end and excludes revoked Agents server-side', async () => {
    listAgentsMock
      .mockResolvedValueOnce(page([agent('a1'), agent('a2')], '2026-08-24T08:00:00Z', 'a2'))
      .mockResolvedValueOnce(page([agent('a3')]))

    const catalog = await loadActiveAgentCatalog()

    expect(catalog.items.map((item) => item.id)).toEqual(['a1', 'a2', 'a3'])
    expect(catalog.truncated).toBe(false)
    expect(listAgentsMock).toHaveBeenNthCalledWith(1, {
      status: ACTIVE_AGENT_STATUSES,
      limit: AGENT_CATALOG_PAGE_SIZE,
    })
    expect(listAgentsMock).toHaveBeenNthCalledWith(2, {
      status: ACTIVE_AGENT_STATUSES,
      limit: AGENT_CATALOG_PAGE_SIZE,
      before: '2026-08-24T08:00:00Z',
      before_id: 'a2',
    })
    expect(ACTIVE_AGENT_STATUSES).not.toContain('revoked')
  })

  it('drops revoked rows and duplicates even if a server returns them', async () => {
    listAgentsMock.mockResolvedValueOnce(
      page([agent('a1'), agent('a-revoked', { status: 'revoked' }), agent('a1')]),
    )
    const catalog = await loadActiveAgentCatalog({ server_id: 'srv-1' })
    expect(catalog.items.map((item) => item.id)).toEqual(['a1'])
    expect(listAgentsMock).toHaveBeenCalledWith(expect.objectContaining({ server_id: 'srv-1' }))
  })

  it('stops at the page budget and reports truncation instead of looping forever', async () => {
    let n = 0
    listAgentsMock.mockImplementation(async () => {
      n += 1
      return page([agent(`a${n}`)], `2026-08-24T08:00:${String(n).padStart(2, '0')}Z`, `a${n}`)
    })
    const catalog = await loadActiveAgentCatalog()
    expect(listAgentsMock).toHaveBeenCalledTimes(AGENT_CATALOG_MAX_PAGES)
    expect(catalog.items).toHaveLength(AGENT_CATALOG_MAX_PAGES)
    expect(catalog.truncated).toBe(true)
  })

  it('treats a non-advancing cursor as truncated', async () => {
    listAgentsMock.mockResolvedValue(page([agent('a1')], '2026-08-24T08:00:00Z', 'a1'))
    const catalog = await loadActiveAgentCatalog()
    expect(listAgentsMock).toHaveBeenCalledTimes(2)
    expect(catalog.truncated).toBe(true)
    expect(catalog.items.map((item) => item.id)).toEqual(['a1'])
  })

  it('treats a half cursor as the end of the walk', async () => {
    listAgentsMock.mockResolvedValueOnce(page([agent('a1')], '2026-08-24T08:00:00Z'))
    const catalog = await loadActiveAgentCatalog()
    expect(listAgentsMock).toHaveBeenCalledTimes(1)
    expect(catalog.truncated).toBe(false)
  })
})
