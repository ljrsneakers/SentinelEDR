import { describe, it, expect, vi, beforeEach } from 'vitest'
import { flushPromises, mount, RouterLinkStub } from '@vue/test-utils'
import DashboardView from './DashboardView.vue'
import {
  getFindingWorkload,
  listFindings,
  listServers,
  listAgents,
  listChains,
  ApiError,
} from '@/api'
import type { Agent, Chain, Finding, Server, KeysetList, OffsetList } from '@/api'

// Partial-mock the API barrel: stub the read endpoints the dashboard
// aggregates, keep the rest real (ApiError must stay the genuine class so the
// failure path flows through the real toMessage in useAsync). The child charts
// and badges are presentational (pure geometry from real helpers) and mount-safe,
// so they are left un-stubbed and exercised for real.
vi.mock('@/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/api')>()
  return {
    ...actual,
    listFindings: vi.fn(),
    listServers: vi.fn(),
    listAgents: vi.fn(),
    listChains: vi.fn(),
    getFindingWorkload: vi.fn(),
  }
})

const { pushMock } = vi.hoisted(() => ({ pushMock: vi.fn() }))
vi.mock('vue-router', async (importOriginal) => {
  const actual = await importOriginal<typeof import('vue-router')>()
  return { ...actual, useRouter: () => ({ push: pushMock }) }
})

const listFindingsMock = vi.mocked(listFindings)
const listServersMock = vi.mocked(listServers)
const listAgentsMock = vi.mocked(listAgents)
const listChainsMock = vi.mocked(listChains)
const getFindingWorkloadMock = vi.mocked(getFindingWorkload)

// ---- fixtures (only required fields + the ones the view reads) ----

function finding(over: Partial<Finding> = {}): Finding {
  return {
    id: 'f1',
    server_id: 'srv-1',
    type: 'ssh_bruteforce',
    title: 'SSH 暴力破解',
    score: 80,
    confidence: 90,
    severity: 'high',
    status: 'open',
    version: 1,
    assignee_active: false,
    assignment_version: 1,
    created_at: '2026-08-06T00:00:00Z',
    ...over,
  }
}

function server(over: Partial<Server> = {}): Server {
  return {
    id: 'srv-1',
    hostname: 'web-01',
    primary_ip: '45.9.148.99',
    risk_score: 0,
    status: 'online',
    agent_count: 1,
    created_at: '2026-08-01T00:00:00Z',
    ...over,
  }
}

function agent(over: Partial<Agent> = {}): Agent {
  return {
    id: 'a1',
    server_id: 'srv-1',
    status: 'online',
    lifecycle_version: 1,
    created_at: '2026-08-01T00:00:00Z',
    ...over,
  }
}

function chain(over: Partial<Chain> = {}): Chain {
  return {
    id: 'c1',
    server_id: 'srv-1',
    total_score: 60,
    severity: 'high',
    status: 'open',
    event_count: 3,
    created_at: '2026-08-05T00:00:00Z',
    ...over,
  }
}

function keyset<T>(items: T[]): KeysetList<T> {
  return { items, count: items.length, limit: 100 }
}
function offset<T>(items: T[]): OffsetList<T> {
  return { items, count: items.length, limit: 200, offset: 0 }
}

// Default dataset shared by most tests. Deliberately mixes severities AND
// statuses so the "待处理 KPI" (open-only) and the severity histogram
// (all-statuses) diverge — that divergence is the point of test #3.
const findingsDefault: Finding[] = [
  finding({ id: 'f-crit-1', severity: 'critical', status: 'open', title: '提权尝试' }),
  finding({ id: 'f-crit-2', severity: 'critical', status: 'open', title: '可疑内核模块' }),
  finding({ id: 'f-high-open', severity: 'high', status: 'open', title: 'SSH 暴力破解' }),
  finding({ id: 'f-high-res', severity: 'high', status: 'resolved', title: '已处置高危' }),
  finding({ id: 'f-med', severity: 'medium', status: 'open', title: '异常登录' }),
  finding({ id: 'f-low', severity: 'low', status: 'investigating', title: '端口扫描' }),
  finding({ id: 'f-info', severity: 'info', status: 'open', title: '基线漂移' }),
]
const myFindingsDefault: Finding[] = [
  finding({ id: 'mine-1', severity: 'critical', status: 'open', title: '分配给我的提权告警' }),
  finding({ id: 'mine-2', severity: 'high', status: 'investigating', title: '我正在研判' }),
]
const unassignedFindingsDefault: Finding[] = [
  finding({ id: 'unassigned-1', severity: 'critical', status: 'open', title: '待认领的Webshell' }),
  finding({
    id: 'unassigned-2',
    severity: 'medium',
    status: 'contained',
    title: '待确认的横向移动',
  }),
]

const serversDefault: Server[] = [
  server({ id: 'srv-high', hostname: 'web-01', risk_score: 85, status: 'online' }),
  server({
    id: 'srv-mid',
    hostname: 'db-01',
    risk_score: 50,
    status: 'offline',
    primary_ip: '45.9.148.100',
  }),
  server({ id: 'srv-zero', hostname: 'cache-01', risk_score: 0, status: 'online' }),
]

const agentsDefault: Agent[] = [
  agent({ id: 'a-online', status: 'online' }),
  agent({ id: 'a-offline', status: 'offline' }),
]

const chainsDefault: Chain[] = [
  chain({ id: 'c-open', status: 'open' }),
  chain({ id: 'c-inv', status: 'investigating' }),
  chain({ id: 'c-res', status: 'resolved' }),
  chain({ id: 'c-fp', status: 'false_positive' }),
]

function mountDashboard() {
  return mount(DashboardView, { global: { stubs: { RouterLink: RouterLinkStub } } })
}

async function mountSettled() {
  const w = mountDashboard()
  await flushPromises()
  return w
}

describe('DashboardView', () => {
  beforeEach(() => {
    listFindingsMock.mockReset().mockImplementation((params = {}) => {
      if (params.assignee === 'me') return Promise.resolve(keyset(myFindingsDefault))
      if (params.assignee === 'unassigned') {
        return Promise.resolve(keyset(unassignedFindingsDefault))
      }
      return Promise.resolve(keyset(findingsDefault))
    })
    listServersMock.mockReset().mockResolvedValue(offset(serversDefault))
    listAgentsMock.mockReset().mockResolvedValue(offset(agentsDefault))
    listChainsMock.mockReset().mockResolvedValue(offset(chainsDefault))
    getFindingWorkloadMock.mockReset().mockResolvedValue({ my_active: 17, unassigned_active: 23 })
    pushMock.mockReset()
  })

  it('挂载并发拉取总览、个人队列和未分配队列,各带正确窗口限额', async () => {
    await mountSettled()

    // Findings/chains use the keyset window (100); servers/agents the asset
    // window (200). Each endpoint hit exactly once on mount.
    expect(listFindingsMock).toHaveBeenCalledTimes(3)
    expect(listFindingsMock).toHaveBeenNthCalledWith(1, { limit: 100 })
    expect(listFindingsMock).toHaveBeenNthCalledWith(2, {
      assignee: 'me',
      status: ['open', 'investigating', 'contained'],
      limit: 8,
    })
    expect(listFindingsMock).toHaveBeenNthCalledWith(3, {
      assignee: 'unassigned',
      status: ['open', 'investigating', 'contained'],
      limit: 8,
    })
    expect(listChainsMock).toHaveBeenCalledWith({ limit: 100 })
    expect(listServersMock).toHaveBeenCalledWith({ limit: 200 })
    expect(listAgentsMock).toHaveBeenCalledWith({ limit: 200 })
    expect(getFindingWorkloadMock).toHaveBeenCalledTimes(1)
  })

  it('KPI 派生:严重/高危只计待处理,在线比与活跃攻击链', async () => {
    const w = await mountSettled()

    // Four StatCards in template order: criticalOpen, highOpen, online ratio,
    // activeChains. criticalOpen=2 (both open); highOpen=1 (the resolved high is
    // NOT counted); online servers 2/3; activeChains=2 (open+investigating, the
    // resolved & false_positive chains excluded).
    const values = w.findAll('.stat-value').map((v) => v.text())
    expect(values).toEqual(['2', '1', '2/3', '2'])

    // Agent online ratio rides the online-servers card's sublabel.
    expect(w.text()).toContain('探针在线 1/2')
  })

  it('严重度直方图统计全部状态,与「待处理」KPI 解耦', async () => {
    const w = await mountSettled()

    // severityOrder = critical/high/medium/low/info. The histogram counts ALL
    // statuses, so high=2 here (open + resolved) even though the highOpen KPI is
    // 1 — this is exactly the coupling bug the test guards against.
    const counts = w.findAll('.sev-count').map((c) => c.text())
    expect(counts).toEqual(['2', '2', '1', '1', '1'])

    // Donut centre shows the total recent findings window size (7).
    expect(w.find('.donut-total').text()).toBe('7')
    expect(w.find('.faint').text()).toContain('近 7 条')
  })

  it('高风险服务器:过滤零分、按分降序、命中风险档位', async () => {
    const w = await mountSettled()

    // srv-zero (risk 0) is filtered out; remaining sorted desc.
    const rows = w.findAll('.mini-row-btn')
    expect(rows).toHaveLength(2)
    const scores = w.findAll('.risk-score')
    expect(scores.map((s) => s.text())).toEqual(['85', '50'])
    // Band thresholds: >=70 high, >=40 mid.
    expect(scores[0].attributes('data-band')).toBe('high')
    expect(scores[1].attributes('data-band')).toBe('mid')
    // The zero-risk host must not appear at all.
    expect(w.text()).not.toContain('cache-01')
  })

  it('高风险服务器先排序后截断,只保留分数最高的 6 台', async () => {
    // Seven risky servers in ASCENDING input order — a naive slice-before-sort
    // would keep the wrong six. Correct behavior keeps the top six by score.
    const many = [30, 40, 50, 60, 70, 80, 90].map((r, i) =>
      server({ id: `s-${r}`, hostname: `host-${i}`, risk_score: r }),
    )
    listServersMock.mockResolvedValue(offset(many))
    const w = await mountSettled()

    const scores = w.findAll('.risk-score').map((s) => s.text())
    expect(scores).toEqual(['90', '80', '70', '60', '50', '40'])
    // The lowest (30) is dropped by the top-6 cap.
    expect(scores).not.toContain('30')
  })

  it('最新告警最多展示 8 条', async () => {
    const ten = Array.from({ length: 10 }, (_, i) =>
      finding({ id: `f-${i}`, title: `告警 ${i}`, severity: 'low', status: 'open' }),
    )
    listFindingsMock.mockResolvedValue(keyset(ten))
    const w = await mountSettled()

    // The alert preview list caps at 8; risky-server rows use .mini-row-btn, so
    // the finding rows are the non-button .mini-row entries.
    expect(w.findAll('.recent-findings .mini-row')).toHaveLength(8)
  })

  it('个人队列只展示独立请求的近期结果并提供我的告警深链', async () => {
    const w = await mountSettled()
    expect(w.findAll('.personal-queue .personal-finding-row')).toHaveLength(2)
    expect(w.find('.personal-queue').text()).toContain('分配给我的提权告警')
    expect(w.find('.personal-queue').text()).toContain('最多展示近期 8 条')
    expect(w.find('.personal-queue').text()).toContain('共 17 条')
    expect(w.find('.personal-queue a').attributes('to')).toBeUndefined()
    expect(w.findComponent(RouterLinkStub).exists()).toBe(true)
    const links = w.findAllComponents(RouterLinkStub)
    const personal = links.find((link) => link.text().includes('查看全部'))
    expect(personal?.props('to')).toEqual({ path: '/findings', query: { assignee: 'me' } })
    const personalRows = links.filter((link) => link.classes().includes('personal-finding-row'))
    expect(personalRows[0]?.props('to')).toEqual({
      name: 'finding-detail',
      params: { id: 'mine-1' },
      query: { return_to: 'dashboard' },
    })
    expect(personalRows[1]?.props('to')).toEqual({
      name: 'finding-detail',
      params: { id: 'mine-2' },
      query: { return_to: 'dashboard' },
    })
  })

  it('未分配队列只展示独立请求的近期结果并提供认领入口与稳定详情链接', async () => {
    const w = await mountSettled()
    expect(w.findAll('.unassigned-queue .unassigned-finding-row')).toHaveLength(2)
    expect(w.find('.unassigned-queue').text()).toContain('待认领的Webshell')
    expect(w.find('.unassigned-queue').text()).toContain('最多展示近期 8 条')
    expect(w.find('.unassigned-queue').text()).toContain('共 23 条')

    const links = w.find('.unassigned-queue').findAllComponents(RouterLinkStub)
    const allUnassigned = links[0]
    expect(allUnassigned?.text()).toContain('查看全部')
    expect(allUnassigned?.props('to')).toEqual({
      path: '/findings',
      query: { assignee: 'unassigned' },
    })
    const rows = links.slice(1)
    expect(rows[0]?.classes()).toContain('unassigned-finding-row')
    expect(rows[1]?.classes()).toContain('unassigned-finding-row')
    expect(rows[0]?.props('to')).toEqual({
      name: 'finding-detail',
      params: { id: 'unassigned-1' },
      query: { return_to: 'dashboard' },
    })
    expect(rows[1]?.props('to')).toEqual({
      name: 'finding-detail',
      params: { id: 'unassigned-2' },
      query: { return_to: 'dashboard' },
    })
  })

  it('最新告警行携带状态和具体Finding焦点，而不是不可操作的展示行', async () => {
    const w = await mountSettled()
    const recentRows = w
      .findAllComponents(RouterLinkStub)
      .filter((link) => link.classes().includes('mini-row-link'))
      .filter(
        (link) =>
          !link.classes().includes('personal-finding-row') &&
          !link.classes().includes('unassigned-finding-row'),
      )
    expect(recentRows[0]?.props('to')).toEqual({
      name: 'finding-detail',
      params: { id: 'f-crit-1' },
      query: { return_to: 'dashboard' },
    })
  })

  it('点击高风险服务器行跳转到服务器详情', async () => {
    const w = await mountSettled()
    await w.findAll('.mini-row-btn')[0].trigger('click')

    expect(pushMock).toHaveBeenCalledWith({ name: 'server-detail', params: { id: 'srv-high' } })
  })

  it('空数据:KPI 归零、图表占位、两处空态文案', async () => {
    listFindingsMock.mockResolvedValue(keyset<Finding>([]))
    listServersMock.mockResolvedValue(offset<Server>([]))
    listAgentsMock.mockResolvedValue(offset<Agent>([]))
    listChainsMock.mockResolvedValue(offset<Chain>([]))
    const w = await mountSettled()

    expect(w.findAll('.stat-value').map((v) => v.text())).toEqual(['0', '0', '0/0', '0'])
    expect(w.text()).toContain('探针在线 0/0')
    // Donut renders its empty glyph rather than a fabricated count.
    expect(w.find('.donut-total').text()).toBe('—')
    // Both preview lists fall back to their empty copy; no rows rendered.
    expect(w.text()).toContain('近期无告警')
    expect(w.text()).toContain('暂无风险服务器')
    expect(w.findAll('.mini-row')).toHaveLength(0)
  })

  it('刷新按钮重新拉取全部列表', async () => {
    const w = await mountSettled()
    await w.find('.page-head .btn').trigger('click')
    await flushPromises()

    // Each endpoint hit a second time (mount + manual refresh).
    expect(listFindingsMock).toHaveBeenCalledTimes(6)
    expect(listServersMock).toHaveBeenCalledTimes(2)
    expect(listAgentsMock).toHaveBeenCalledTimes(2)
    expect(listChainsMock).toHaveBeenCalledTimes(2)
    expect(getFindingWorkloadMock).toHaveBeenCalledTimes(2)
  })

  it('任一列表失败:展示服务端错误文案,不渲染 KPI', async () => {
    // Promise.all rejects if any leg fails; the whole overview surfaces the error
    // and the KPI grid (default slot) never mounts.
    listServersMock.mockRejectedValue(new ApiError(500, '后端暂时不可用', null))
    const w = await mountSettled()

    expect(w.find('.state-error').exists()).toBe(true)
    expect(w.find('.state-msg').text()).toBe('后端暂时不可用')
    expect(w.find('.kpis').exists()).toBe(false)
  })

  it('个人队列失败只降级自己的卡片，不拖垮总览', async () => {
    listFindingsMock.mockImplementation((params = {}) =>
      params.assignee === 'me'
        ? Promise.reject(new ApiError(500, '个人队列暂时不可用', null))
        : Promise.resolve(keyset(findingsDefault)),
    )
    const w = await mountSettled()

    expect(w.find('.kpis').exists()).toBe(true)
    expect(w.find('.personal-queue .state-error').exists()).toBe(true)
    expect(w.find('.personal-queue').text()).toContain('个人队列暂时不可用')
    expect(w.find('.recent-findings').text()).toContain('提权尝试')
  })

  it('未分配队列失败只降级自己的卡片，不拖垮总览或个人队列', async () => {
    listFindingsMock.mockImplementation((params = {}) => {
      if (params.assignee === 'unassigned') {
        return Promise.reject(new ApiError(500, '未分配队列暂时不可用', null))
      }
      if (params.assignee === 'me') return Promise.resolve(keyset(myFindingsDefault))
      return Promise.resolve(keyset(findingsDefault))
    })
    const w = await mountSettled()

    expect(w.find('.kpis').exists()).toBe(true)
    expect(w.find('.unassigned-queue .state-error').exists()).toBe(true)
    expect(w.find('.unassigned-queue').text()).toContain('未分配队列暂时不可用')
    expect(w.find('.personal-queue').text()).toContain('分配给我的提权告警')
    expect(w.find('.recent-findings').text()).toContain('提权尝试')
  })

  it('精确总量失败不回退为8条预览长度，两张预览仍可使用', async () => {
    getFindingWorkloadMock.mockRejectedValue(new ApiError(500, '统计暂时不可用', null))
    const w = await mountSettled()

    expect(w.find('.personal-queue').text()).toContain('总数暂不可用')
    expect(w.find('.unassigned-queue').text()).toContain('总数暂不可用')
    expect(w.find('.personal-queue').text()).not.toContain('共 2 条')
    expect(w.find('.personal-queue .personal-finding-row').exists()).toBe(true)
    expect(w.find('.unassigned-queue .unassigned-finding-row').exists()).toBe(true)
  })
})
