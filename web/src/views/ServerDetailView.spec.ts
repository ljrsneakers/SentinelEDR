import { describe, it, expect, vi, beforeEach } from 'vitest'
import { flushPromises, mount, RouterLinkStub } from '@vue/test-utils'
import ServerDetailView from './ServerDetailView.vue'
import StatCard from '@/components/StatCard.vue'
import ResponseActionBar from '@/components/ResponseActionBar.vue'
import BatchResponseBar from '@/components/BatchResponseBar.vue'
import { getServer, listFindings, listChains, listAgents, ApiError } from '@/api'
import type { Server, Agent, Finding, Chain, KeysetList, OffsetList } from '@/api'

// Partial-mock the API barrel: override the four reads this view fans out on
// mount, keep the rest real (ApiError, and the blockIp/unblockIp the nested
// Response/BatchResponseBar bind to must stay callable).
vi.mock('@/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/api')>()
  return {
    ...actual,
    getServer: vi.fn(),
    listFindings: vi.fn(),
    listChains: vi.fn(),
    listAgents: vi.fn(),
  }
})
// useRoute supplies the server id; useRouter.push is spied so goChain navigation
// is assertable. vi.hoisted keeps pushMock available inside the hoisted factory.
const { pushMock } = vi.hoisted(() => ({ pushMock: vi.fn() }))
vi.mock('vue-router', async (importOriginal) => {
  const actual = await importOriginal<typeof import('vue-router')>()
  return {
    ...actual,
    useRoute: () => ({ params: { id: 'srv-1' } }),
    useRouter: () => ({ push: pushMock }),
  }
})
// Role is settable per test via a module-level mutable captured by the factory
// (same pattern as ChainDetailView.spec).
let role = 'analyst'
vi.mock('@/stores/auth', () => ({ useAuthStore: () => ({ role }) }))

const getServerMock = vi.mocked(getServer)
const listFindingsMock = vi.mocked(listFindings)
const listChainsMock = vi.mocked(listChains)
const listAgentsMock = vi.mocked(listAgents)

// ---- fixtures ----

function server(over: Partial<Server> = {}): Server {
  return {
    id: 'srv-1',
    hostname: 'web01',
    primary_ip: '10.0.0.1',
    os: 'ubuntu',
    os_version: '22.04',
    panel: 'baota',
    risk_score: 75,
    status: 'online',
    agent_count: 2,
    last_seen_at: '2026-08-07T09:00:00Z',
    created_at: '2026-08-01T00:00:00Z',
    ...over,
  }
}

function agent(over: Partial<Agent> = {}): Agent {
  return {
    id: 'a-online',
    server_id: 'srv-1',
    hostname: 'edge-01',
    version: '1.4.2',
    status: 'online',
    lifecycle_version: 1,
    last_heartbeat: '2026-08-07T09:00:00Z',
    enrolled_at: '2026-08-01T00:00:00Z',
    created_at: '2026-08-01T00:00:00Z',
    ...over,
  }
}

function finding(over: Partial<Finding> = {}): Finding {
  return {
    id: 'f1',
    server_id: 'srv-1',
    type: 'bruteforce',
    title: '暴力破解尝试',
    score: 60,
    confidence: 80,
    severity: 'high',
    status: 'open',
    version: 1,
    assignee_active: false,
    assignment_version: 1,
    created_at: '2026-08-07T08:00:00Z',
    ...over,
  }
}

function chain(over: Partial<Chain> = {}): Chain {
  return {
    id: 'c1',
    server_id: 'srv-1',
    src_ip: '45.9.148.99',
    title: '横向移动',
    stage: 'lateral-movement',
    total_score: 82,
    severity: 'high',
    status: 'open',
    event_count: 2,
    started_at: '2026-08-07T08:00:00Z',
    last_at: '2026-08-07T09:00:00Z',
    created_at: '2026-08-07T07:59:00Z',
    ...over,
  }
}

// Agents: two belong to srv-1 (one online, one offline), one to srv-2. The srv-2
// agent proves the client-side fallback filter drops cross-server rows even when
// the backend hands them back. Offline listed first so online-preference is
// meaningful (list[0] is the offline one).
const aOffline = agent({ id: 'a-offline', hostname: 'edge-02', status: 'offline' })
const aOnline = agent({ id: 'a-online', hostname: 'edge-01', status: 'online' })
const aOther = agent({ id: 'a-other', server_id: 'srv-2', hostname: 'edge-03', status: 'online' })

// Findings: two open + one resolved → openCount 2.
const findingsDefault = [
  finding({ id: 'f1', status: 'open' }),
  finding({ id: 'f2', status: 'open' }),
  finding({ id: 'f3', status: 'resolved' }),
]

// Chains: open + investigating are active; resolved is terminal → activeChainCount
// 2. src_ip 45.9.148.99 recurs (open & resolved) and 45.9.148.100 is distinct →
// deduped attackerIps = 2 (dedup spans ALL chains regardless of status).
const chainsDefault = [
  chain({ id: 'c1', status: 'open', src_ip: '45.9.148.99' }),
  chain({ id: 'c2', status: 'investigating', src_ip: '45.9.148.100' }),
  chain({ id: 'c3', status: 'resolved', src_ip: '45.9.148.99' }),
]

function keyset<T>(items: T[]): KeysetList<T> {
  return { items, count: items.length, limit: 50 }
}

function offset<T>(items: T[]): OffsetList<T> {
  return { items, count: items.length, limit: 50, offset: 0 }
}

function mountView() {
  return mount(ServerDetailView, { global: { stubs: { RouterLink: RouterLinkStub } } })
}

describe('ServerDetailView', () => {
  beforeEach(() => {
    role = 'analyst'
    getServerMock.mockReset()
    listFindingsMock.mockReset()
    listChainsMock.mockReset()
    listAgentsMock.mockReset()
    getServerMock.mockResolvedValue(server())
    listFindingsMock.mockResolvedValue(keyset(findingsDefault))
    listChainsMock.mockResolvedValue(offset(chainsDefault))
    listAgentsMock.mockResolvedValue(offset([aOffline, aOnline, aOther]))
    pushMock.mockReset()
  })

  it('加载：并发拉取四个只读接口，探针查询把 server_id 下推到服务端', async () => {
    const w = mountView()
    await flushPromises()

    // Each read fired exactly once, scoped to this server. The agents query pushes
    // server_id server-side (M2.6t #3) rather than fetching a fleet-wide window.
    expect(getServerMock).toHaveBeenCalledTimes(1)
    expect(getServerMock).toHaveBeenCalledWith('srv-1')
    expect(listFindingsMock).toHaveBeenCalledWith({ server_id: 'srv-1', limit: 50 })
    expect(listChainsMock).toHaveBeenCalledWith({ server_id: 'srv-1', limit: 50 })
    expect(listAgentsMock).toHaveBeenCalledWith({ server_id: 'srv-1', limit: 200 })

    // Asset meta card renders identity fields.
    expect(w.find('.meta-grid').exists()).toBe(true)
    expect(w.text()).toContain('srv-1')
    expect(w.text()).toContain('10.0.0.1')
  })

  it('#3 回归：探针按 server_id 客户端兜底过滤，跨服务器探针不入表也不计数', async () => {
    const w = mountView()
    await flushPromises()

    // srv-1 agents render; the srv-2 agent (edge-03) is filtered out even though
    // the backend returned it — the client fallback keeps the panel consistent
    // with the requested server.
    expect(w.text()).toContain('edge-01')
    expect(w.text()).toContain('edge-02')
    expect(w.text()).not.toContain('edge-03')

    // KPI online/total counts only the two srv-1 agents (1 online of 2).
    const cards = w.findAllComponents(StatCard)
    expect(cards[1].props('label')).toBe('探针在线/总数')
    expect(cards[1].props('value')).toBe('1/2')
  })

  it('KPI 派生：风险分段、待处理告警、活跃攻击链', async () => {
    const w = mountView()
    await flushPromises()

    const cards = w.findAllComponents(StatCard)
    expect(cards).toHaveLength(4)

    // risk_score 75 → critical band + 高风险资产 sublabel.
    expect(cards[0].props('label')).toBe('风险评分')
    expect(cards[0].props('value')).toBe(75)
    expect(cards[0].props('tone')).toBe('critical')
    expect(cards[0].props('sub')).toBe('高风险资产')

    // 2 of 3 findings are open → value 2, emphasized tone.
    expect(cards[2].props('label')).toBe('待处理告警')
    expect(cards[2].props('value')).toBe(2)
    expect(cards[2].props('tone')).toBe('high')

    // open + investigating are active; resolved excluded → 2.
    expect(cards[3].props('label')).toBe('活跃攻击链')
    expect(cards[3].props('value')).toBe(2)
  })

  it('analyst：响应处置卡渲染，去重来源 IP 各一处置条，目标恒为在线探针，多 IP 出批量条', async () => {
    const w = mountView()
    await flushPromises()

    expect(w.text()).toContain('响应处置')

    // One ResponseActionBar per deduped source IP (45.9.148.99 + 45.9.148.100).
    const bars = w.findAllComponents(ResponseActionBar)
    expect(bars).toHaveLength(2)
    expect(bars.map((b) => b.props('ip'))).toEqual(['45.9.148.99', '45.9.148.100'])
    // Every command targets the online agent, never the offline one (list[0]).
    for (const b of bars) {
      expect(b.props('agentId')).toBe('a-online')
    }
    // The dispatch target line names the online agent's hostname.
    expect(w.find('.respond-target').text()).toContain('edge-01')

    // More than one IP → the one-click batch bar appears alongside the rows.
    const batch = w.findComponent(BatchResponseBar)
    expect(batch.exists()).toBe(true)
    expect(batch.props('agentId')).toBe('a-online')
    expect(batch.props('ips')).toEqual(['45.9.148.99', '45.9.148.100'])
  })

  it('viewer：响应处置整卡缺席，无任何处置条', async () => {
    role = 'viewer'
    const w = mountView()
    await flushPromises()

    // The front-end gate hides the card; center RequireRole is the real authority.
    expect(w.text()).not.toContain('响应处置')
    expect(w.findAllComponents(ResponseActionBar)).toHaveLength(0)
    expect(w.findComponent(BatchResponseBar).exists()).toBe(false)
  })

  it('单一来源 IP：不出现批量封禁条，仅一条处置条', async () => {
    listChainsMock.mockResolvedValue(
      offset([chain({ id: 'c1', status: 'open', src_ip: '45.9.148.99' })]),
    )
    const w = mountView()
    await flushPromises()

    const bars = w.findAllComponents(ResponseActionBar)
    expect(bars).toHaveLength(1)
    expect(bars[0].props('ip')).toBe('45.9.148.99')
    // Batch bar only makes sense for >1 candidate.
    expect(w.findComponent(BatchResponseBar).exists()).toBe(false)
  })

  it('无来源 IP：提示暂无可处置来源，无处置条', async () => {
    listChainsMock.mockResolvedValue(
      offset([chain({ id: 'c1', status: 'open', src_ip: undefined })]),
    )
    const w = mountView()
    await flushPromises()

    // Target agent exists but there is nothing to act on.
    expect(w.text()).toContain('暂无攻击链源 IP')
    expect(w.findAllComponents(ResponseActionBar)).toHaveLength(0)
  })

  it('无可下发探针：仅存在跨服务器探针时，处置卡与探针区各自提示为空', async () => {
    // Only a srv-2 agent comes back; after the client filter this server has none.
    listAgentsMock.mockResolvedValue(offset([aOther]))
    const w = mountView()
    await flushPromises()

    // KPI collapses to 0/0; both the respond card and the agent section show their
    // empty copy; no dispatch is possible so there are no action bars.
    const cards = w.findAllComponents(StatCard)
    expect(cards[1].props('value')).toBe('0/0')
    expect(w.text()).toContain('无可下发的探针')
    expect(w.text()).toContain('该窗口内未发现关联探针')
    expect(w.findAllComponents(ResponseActionBar)).toHaveLength(0)
  })

  it('空态：无告警/无攻击链各自空提示，且对应 KPI 归零', async () => {
    listFindingsMock.mockResolvedValue(keyset<Finding>([]))
    listChainsMock.mockResolvedValue(offset<Chain>([]))
    const w = mountView()
    await flushPromises()

    expect(w.text()).toContain('该服务器近期无告警')
    expect(w.text()).toContain('该服务器近期无攻击链')

    const cards = w.findAllComponents(StatCard)
    expect(cards[2].props('value')).toBe(0) // 待处理告警
    expect(cards[3].props('value')).toBe(0) // 活跃攻击链
  })

  it('点击攻击链行：跳转到对应攻击链详情（goChain）', async () => {
    const w = mountView()
    await flushPromises()

    await w.get('[data-chain-section] tr.clickable').trigger('click')

    expect(pushMock).toHaveBeenCalledWith({ name: 'chain-detail', params: { id: 'c1' } })
  })

  it('点击探针行：进入单探针身份档案', async () => {
    const w = mountView()
    await flushPromises()

    await w.get('[data-agent-section] tr.clickable').trigger('click')
    expect(pushMock).toHaveBeenCalledWith({ name: 'agent-detail', params: { id: 'a-offline' } })
  })

  it('getServer 失败：AsyncState 呈现服务端错误文案，不渲染 KPI', async () => {
    // Promise.all rejects on the getServer 404; useAsync surfaces the message and
    // the KPI row (guarded by v-if="server") never mounts.
    getServerMock.mockRejectedValue(new ApiError(404, '服务器不存在', null))
    const w = mountView()
    await flushPromises()

    expect(w.text()).toContain('服务器不存在')
    expect(w.find('.kpis').exists()).toBe(false)
  })

  it('M4.508a⑧ 已吊销探针保留在探针表中，但绝不成为下发目标', async () => {
    const aRevoked = agent({ id: 'a-revoked', hostname: 'edge-old', status: 'revoked' })
    listAgentsMock.mockResolvedValue(offset([aRevoked, aOffline]))
    const w = mountView()
    await flushPromises()

    expect(w.text()).toContain('edge-old')
    const bars = w.findAllComponents(ResponseActionBar)
    expect(bars.length).toBeGreaterThan(0)
    for (const b of bars) expect(b.props('agentId')).toBe('a-offline')
  })

  it('M4.508a⑧ 只有已吊销探针时提示无可下发探针', async () => {
    listAgentsMock.mockResolvedValue(offset([agent({ id: 'a-revoked', status: 'revoked' })]))
    const w = mountView()
    await flushPromises()

    expect(w.text()).toContain('无可下发的探针')
    expect(w.findAllComponents(ResponseActionBar)).toHaveLength(0)
  })
})
