import { describe, it, expect, vi, beforeEach } from 'vitest'
import { flushPromises, mount, RouterLinkStub } from '@vue/test-utils'
import ChainDetailView from './ChainDetailView.vue'
import ResponseActionBar from '@/components/ResponseActionBar.vue'
import ChainIocs from '@/components/ChainIocs.vue'
import { getChain, listAgents } from '@/api'
import type { ChainDetail, Agent, OffsetList } from '@/api'

// Partial-mock the API barrel: override the two reads this view issues, keep the
// rest real (ApiError, blockIp/unblockIp that the nested ResponseActionBar needs
// must stay callable).
vi.mock('@/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/api')>()
  return { ...actual, getChain: vi.fn(), listAgents: vi.fn() }
})
// Supply useRoute (chain id) but keep the rest of vue-router real.
vi.mock('vue-router', async (importOriginal) => {
  const actual = await importOriginal<typeof import('vue-router')>()
  return { ...actual, useRoute: () => ({ params: { id: 'chain-1' } }) }
})
// Role is settable per test via a module-level mutable captured by the factory.
let role = 'analyst'
vi.mock('@/stores/auth', () => ({ useAuthStore: () => ({ role }) }))

const getChainMock = vi.mocked(getChain)
const listAgentsMock = vi.mocked(listAgents)

// A chain rooted on srv-1 with src_ip 45.9.148.99 and a two-event timeline: the
// first carries a SECOND source under entity_after.ip, the second has no ip entity.
function chain(over: Partial<ChainDetail> = {}): ChainDetail {
  return {
    id: 'chain-1',
    server_id: 'srv-1',
    src_ip: '45.9.148.99',
    title: '横向移动攻击链',
    stage: 'lateral-movement',
    total_score: 82,
    severity: 'high',
    status: 'open',
    event_count: 2,
    started_at: '2026-08-07T08:00:00Z',
    last_at: '2026-08-07T09:00:00Z',
    created_at: '2026-08-07T07:59:00Z',
    timeline: [
      {
        seq: 1,
        finding_id: 'finding-1',
        occurred_at: '2026-08-07T08:00:00Z',
        tactic: 'initial-access',
        action: '可疑登录尝试',
        description: '来自异常来源的多次失败登录',
        entity_after: { ip: '45.9.148.100' },
      },
      {
        seq: 2,
        occurred_at: '2026-08-07T08:30:00Z',
        tactic: 'execution',
        action: '异常进程创建',
      },
    ],
    ...over,
  }
}

function agent(over: Partial<Agent> = {}): Agent {
  return {
    id: 'agent-online',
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

// Offline listed BEFORE online so the online-preference is meaningful (list[0] is
// the offline one). agent-other belongs to srv-2 to prove the client-side filter.
const agentOffline = agent({ id: 'agent-offline', hostname: 'edge-02', status: 'offline' })
const agentOnline = agent({ id: 'agent-online', hostname: 'edge-01', status: 'online' })
const agentOther = agent({
  id: 'agent-other',
  server_id: 'srv-2',
  hostname: 'edge-03',
  status: 'online',
})

function agentsPage(items: Agent[]): OffsetList<Agent> {
  return { items, count: items.length, limit: 200, offset: 0 }
}

function mountView() {
  return mount(ChainDetailView, {
    global: { stubs: { RouterLink: RouterLinkStub } },
  })
}

describe('ChainDetailView', () => {
  beforeEach(() => {
    role = 'analyst'
    getChainMock.mockReset()
    listAgentsMock.mockReset()
    getChainMock.mockResolvedValue(chain())
    listAgentsMock.mockResolvedValue(agentsPage([agentOffline, agentOnline, agentOther]))
  })

  it('analyst: 加载攻击链与探针，保留时间线，并按候选来源 IP 渲染处置条', async () => {
    const w = mountView()
    await flushPromises()

    expect(getChainMock).toHaveBeenCalledWith('chain-1')
    expect(listAgentsMock).toHaveBeenCalledTimes(1)

    // 保留行为：攻击时间线仍然渲染。
    expect(w.find('.timeline').exists()).toBe(true)
    expect(w.text()).toContain('可疑登录尝试')

    // 响应处置卡对 analyst 可见。
    expect(w.text()).toContain('响应处置')

    // 每个候选 IP 一个 ResponseActionBar：src_ip 45.9.148.99 + 时间线 45.9.148.100，去重 = 2。
    const bars = w.findAllComponents(ResponseActionBar)
    expect(bars).toHaveLength(2)
    expect(bars.map((b) => b.props('ip'))).toEqual(['45.9.148.99', '45.9.148.100'])
    for (const b of bars) {
      expect(b.props('agentId')).toBe('agent-online')
    }
  })

  it('viewer: 响应处置卡缺席，且没有任何 ResponseActionBar', async () => {
    role = 'viewer'
    const w = mountView()
    await flushPromises()

    expect(w.text()).not.toContain('响应处置')
    expect(w.findAllComponents(ResponseActionBar)).toHaveLength(0)
  })

  it('在线优先：同时存在在线/离线探针时，目标探针恒为在线探针', async () => {
    const w = mountView()
    await flushPromises()

    const bars = w.findAllComponents(ResponseActionBar)
    expect(bars.length).toBeGreaterThan(0)
    for (const b of bars) {
      expect(b.props('agentId')).toBe('agent-online')
    }
  })

  it('该服务器无探针：提示无可下发探针，且没有 ResponseActionBar', async () => {
    // 仅返回 srv-2 的探针，客户端按 server_id 过滤后本服务器无探针。
    listAgentsMock.mockResolvedValue(agentsPage([agentOther]))
    const w = mountView()
    await flushPromises()

    expect(w.text()).toContain('无可下发的探针')
    expect(w.findAllComponents(ResponseActionBar)).toHaveLength(0)
  })

  it('src_ip 与时间线 ip 相同：仅渲染一行', async () => {
    getChainMock.mockResolvedValue(
      chain({
        src_ip: '45.9.148.99',
        timeline: [
          {
            seq: 1,
            occurred_at: '2026-08-07T08:00:00Z',
            action: '可疑登录尝试',
            entity_after: { ip: '45.9.148.99' },
          },
        ],
      }),
    )
    const w = mountView()
    await flushPromises()

    const bars = w.findAllComponents(ResponseActionBar)
    expect(bars).toHaveLength(1)
    expect(bars[0].props('ip')).toBe('45.9.148.99')
  })

  it('无 src_ip 且无 ip 实体：提示暂无可处置来源 IP，且没有 ResponseActionBar', async () => {
    getChainMock.mockResolvedValue(
      chain({
        src_ip: undefined,
        timeline: [{ seq: 1, occurred_at: '2026-08-07T08:00:00Z', action: '无源事件' }],
      }),
    )
    const w = mountView()
    await flushPromises()

    expect(w.text()).toContain('该攻击链暂无可处置的来源 IP')
    expect(w.findAllComponents(ResponseActionBar)).toHaveLength(0)
  })

  it('提取到指标时展示 IOC 指标汇总卡片，含去重后的来源 IP', async () => {
    // 默认 fixture：src_ip 45.9.148.99 + 时间线 entity_after.ip 45.9.148.100 → 两个 IP 指标。
    const w = mountView()
    await flushPromises()

    expect(w.text()).toContain('IOC 指标汇总')
    const panel = w.findComponent(ChainIocs)
    expect(panel.exists()).toBe(true)
    expect(panel.find('.ioc-count').text()).toContain('2')
    expect(panel.text()).toContain('45.9.148.99')
    expect(panel.text()).toContain('45.9.148.100')
  })

  it('点击 IOC 步骤徽标：滚动并高亮对应时间线事件（provenance→时间线联动）', async () => {
    // jsdom 无布局，scrollIntoView 需桩接以断言联动确实触发了滚动。
    const scrollSpy = vi.fn()
    Element.prototype.scrollIntoView = scrollSpy

    // 默认 fixture：src_ip 45.9.148.99（仅来源）+ 时间线 seq1.entity_after.ip
    // 45.9.148.100（来自步骤 #1）→ IP 组里唯一可点击的步骤徽标即 #1。
    const w = mountView()
    await flushPromises()

    const step = w.get('.ioc-group[data-cat="ip"] .prov-step')
    expect(step.text()).toBe('#1')
    await step.trigger('click')

    // 对应 seq=1 的时间线行获得一过性高亮，且恰好触发一次滚动。
    const flashed = w.findAll('.tl-item.tl-flash')
    expect(flashed).toHaveLength(1)
    expect(flashed[0].attributes('data-seq')).toBe('1')
    expect(scrollSpy).toHaveBeenCalledTimes(1)
    // 默认环境（jsdom 无 matchMedia）视作未开启减弱动态 → 平滑滚动。
    expect(scrollSpy).toHaveBeenCalledWith({ behavior: 'smooth', block: 'center' })
  })

  it('开启系统「减弱动态」偏好时，联动改为瞬时滚动（behavior:auto）', async () => {
    const scrollSpy = vi.fn()
    Element.prototype.scrollIntoView = scrollSpy
    // 桩接 matchMedia 报告用户已请求减弱动态。
    const matchMediaSpy = vi.fn().mockReturnValue({ matches: true })
    window.matchMedia = matchMediaSpy as unknown as typeof window.matchMedia

    try {
      const w = mountView()
      await flushPromises()
      await w.get('.ioc-group[data-cat="ip"] .prov-step').trigger('click')

      // 减弱动态下滚动仍触发，但为瞬时跳转而非平滑动画。
      expect(scrollSpy).toHaveBeenCalledWith({ behavior: 'auto', block: 'center' })
      expect(matchMediaSpy).toHaveBeenCalledWith('(prefers-reduced-motion: reduce)')
    } finally {
      window.matchMedia = undefined as unknown as typeof window.matchMedia
    }
  })

  it('无任何实体/来源 IP 时，IOC 指标汇总卡片被门禁隐藏', async () => {
    getChainMock.mockResolvedValue(
      chain({
        src_ip: undefined,
        timeline: [{ seq: 1, occurred_at: '2026-08-07T08:00:00Z', action: '无源事件' }],
      }),
    )
    const w = mountView()
    await flushPromises()

    expect(w.text()).not.toContain('IOC 指标汇总')
    expect(w.findComponent(ChainIocs).exists()).toBe(false)
  })

  it('时间线实体 diff：变更的键高亮，本步变化摘要按新增/变更计数', async () => {
    getChainMock.mockResolvedValue(
      chain({
        src_ip: undefined,
        timeline: [
          {
            seq: 1,
            occurred_at: '2026-08-07T08:00:00Z',
            action: '本地提权',
            // user 变更(www→root)、pid 未变、cron 新增。
            entity_before: { user: 'www', pid: '1001' },
            entity_after: { user: 'root', pid: '1001', cron: '/etc/cron.d/x' },
          },
        ],
      }),
    )
    const w = mountView()
    await flushPromises()

    // 变更键在前后两侧各着 .ent-changed 一次。
    expect(w.findAll('.ent-changed')).toHaveLength(2)
    // 新增键(cron)在后侧着 .ent-added。
    expect(w.findAll('.ent-added')).toHaveLength(1)
    // 本步变化摘要出新增/变更徽标（本例无移除）。
    const summary = w.get('.ent-summary')
    expect(summary.find('.chip-added').text()).toContain('新增')
    expect(summary.find('.chip-changed').text()).toContain('变更')
    expect(summary.find('.chip-removed').exists()).toBe(false)
  })

  it('时间线实体 diff：移除的键在前侧删除线淡化，本步变化摘要出移除徽标', async () => {
    getChainMock.mockResolvedValue(
      chain({
        src_ip: undefined,
        timeline: [
          {
            seq: 1,
            occurred_at: '2026-08-07T08:00:00Z',
            action: '清理痕迹',
            // user 未变、tmpfile 被移除（存在于前、消失于后）。
            entity_before: { user: 'root', tmpfile: '/tmp/evil' },
            entity_after: { user: 'root' },
          },
        ],
      }),
    )
    const w = mountView()
    await flushPromises()

    // 移除键仅在前侧着 .ent-removed（删除线淡化），后侧无对应行。
    expect(w.findAll('.ent-removed')).toHaveLength(1)
    // 本步变化摘要出移除徽标（本例无新增/变更）。
    const summary = w.get('.ent-summary')
    expect(summary.find('.chip-removed').text()).toContain('移除')
    expect(summary.find('.chip-added').exists()).toBe(false)
    expect(summary.find('.chip-changed').exists()).toBe(false)
  })

  it('M4.508a⑧ 按攻击链 server_id 与未吊销状态由服务端过滤探针', async () => {
    mountView()
    await flushPromises()

    expect(listAgentsMock).toHaveBeenCalledTimes(1)
    expect(listAgentsMock).toHaveBeenCalledWith({
      status: ['online', 'offline', 'degraded', 'enrolling'],
      server_id: 'srv-1',
      limit: 200,
    })
  })

  it('M4.508a⑧ 已吊销探针即使被返回也绝不作为下发目标', async () => {
    listAgentsMock.mockResolvedValue(
      agentsPage([agent({ id: 'agent-revoked', status: 'revoked' }), agentOffline]),
    )
    const w = mountView()
    await flushPromises()

    const bars = w.findAllComponents(ResponseActionBar)
    expect(bars.length).toBeGreaterThan(0)
    for (const b of bars) expect(b.props('agentId')).toBe('agent-offline')
  })

  it('M4.508a⑧ 本服务器探针位于第二页时仍能被选为目标', async () => {
    listAgentsMock
      .mockResolvedValueOnce({
        items: [],
        count: 0,
        limit: 200,
        next_before: '2026-08-01T00:00:00Z',
        next_before_id: 'cursor-1',
      })
      .mockResolvedValueOnce(agentsPage([agentOnline]))
    const w = mountView()
    await flushPromises()

    expect(listAgentsMock).toHaveBeenCalledTimes(2)
    expect(listAgentsMock).toHaveBeenLastCalledWith(
      expect.objectContaining({ before: '2026-08-01T00:00:00Z', before_id: 'cursor-1' }),
    )
    for (const b of w.findAllComponents(ResponseActionBar)) {
      expect(b.props('agentId')).toBe('agent-online')
    }
  })

  it('M4.508a⑧ 攻击链缺少 server_id 时绝不退回全局探针列表', async () => {
    getChainMock.mockResolvedValue(chain({ server_id: '' }))
    const w = mountView()
    await flushPromises()

    expect(listAgentsMock).not.toHaveBeenCalled()
    expect(w.text()).toContain('无可下发的探针')
  })
})
