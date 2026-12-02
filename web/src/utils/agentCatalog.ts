// Bounded, cursor-complete loader for Agents that can still receive control-plane
// work. Center's GET /api/v1/agents clamps every page to 200 rows and paginates by the
// stable (created_at,id) composite cursor, so a single `limit` call silently truncates
// larger fleets. Revoked Agents are excluded server-side via the status filter and
// again client-side as defence in depth; they must never become a command, upgrade,
// config or maintenance target.
import { listAgents } from '@/api'
import type { Agent, AgentStatus } from '@/api'

// Every status except the permanent `revoked` tombstone.
export const ACTIVE_AGENT_STATUSES: AgentStatus[] = ['online', 'offline', 'degraded', 'enrolling']

// Center's MaxAssetLimit; larger values are clamped server-side anyway.
export const AGENT_CATALOG_PAGE_SIZE = 200
// Hard ceiling on requests per load (10 × 200 = 2000 Agents). Reaching it is reported
// as `truncated` so the UI can say so instead of pretending the list is complete.
export const AGENT_CATALOG_MAX_PAGES = 10

export interface AgentCatalog {
  items: Agent[]
  // true when the page budget ran out while Center still advertised a next cursor.
  truncated: boolean
}

export interface AgentCatalogOptions {
  server_id?: string
  maxPages?: number
}

export async function loadActiveAgentCatalog(
  options: AgentCatalogOptions = {},
): Promise<AgentCatalog> {
  const maxPages = Math.max(1, Math.min(options.maxPages ?? AGENT_CATALOG_MAX_PAGES, 50))
  const items: Agent[] = []
  const seen = new Set<string>()
  let before: string | undefined
  let beforeID: string | undefined
  for (let page = 0; page < maxPages; page++) {
    const result = await listAgents({
      status: ACTIVE_AGENT_STATUSES,
      ...(options.server_id ? { server_id: options.server_id } : {}),
      limit: AGENT_CATALOG_PAGE_SIZE,
      ...(before && beforeID ? { before, before_id: beforeID } : {}),
    })
    for (const agent of result.items) {
      if (agent.status === 'revoked' || seen.has(agent.id)) continue
      seen.add(agent.id)
      items.push(agent)
    }
    const nextBefore = result.next_before
    const nextBeforeID = result.next_before_id
    // Center only emits the cursor pair together; a missing half ends the walk.
    if (!nextBefore || !nextBeforeID) return { items, truncated: false }
    // A cursor that does not advance would loop forever; stop and report it.
    if (nextBefore === before && nextBeforeID === beforeID) return { items, truncated: true }
    before = nextBefore
    beforeID = nextBeforeID
  }
  return { items, truncated: true }
}
