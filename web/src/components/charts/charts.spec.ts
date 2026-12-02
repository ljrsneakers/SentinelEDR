import { describe, it, expect } from 'vitest'
import { defineComponent } from 'vue'
import { mount } from '@vue/test-utils'
import ChartDonut from './ChartDonut.vue'
import ChartTrend from './ChartTrend.vue'
import ChainFlow from './ChainFlow.vue'
import ChainDag from './ChainDag.vue'
import type { ChainEvent } from '@/api'

describe('ChartDonut', () => {
  it('renders one arc path per positive segment with its data-sev', () => {
    const w = mount(ChartDonut, {
      props: {
        segments: [
          { key: 'critical', label: '严重', value: 5, sev: 'critical' as const },
          { key: 'high', label: '高危', value: 3, sev: 'high' as const },
          { key: 'low', label: '低危', value: 2, sev: 'low' as const },
          { key: 'info', label: '信息', value: 0, sev: 'info' as const },
        ],
      },
    })
    const arcs = w.findAll('path.donut-arc')
    expect(arcs).toHaveLength(3) // the zero-value 'info' slice is not drawn
    expect(arcs.map((a) => a.attributes('data-sev'))).toEqual(['critical', 'high', 'low'])
    // center shows the total
    expect(w.find('.donut-total').text()).toBe('10')
    // a background track ring is always present
    expect(w.find('circle.donut-track').exists()).toBe(true)
  })

  it('renders a lone non-zero segment as a full circle, not a path', () => {
    const w = mount(ChartDonut, {
      props: {
        segments: [
          { key: 'critical', label: '严重', value: 4, sev: 'critical' as const },
          { key: 'high', label: '高危', value: 0, sev: 'high' as const },
        ],
      },
    })
    expect(w.findAll('circle.donut-arc')).toHaveLength(1)
    expect(w.findAll('path.donut-arc')).toHaveLength(0)
  })

  it('shows a dash and no arcs for an all-zero dataset, and passes through aria-label', () => {
    const w = mount(ChartDonut, {
      props: {
        segments: [{ key: 'info', label: '信息', value: 0, sev: 'info' as const }],
        ariaLabel: '告警严重度分布',
      },
    })
    expect(w.findAll('.donut-arc')).toHaveLength(0)
    expect(w.find('.donut-total').text()).toBe('—')
    expect(w.find('svg.donut').attributes('aria-label')).toBe('告警严重度分布')
  })

  it('prefers an explicit centerValue over the computed total', () => {
    const w = mount(ChartDonut, {
      props: {
        segments: [{ key: 'high', label: '高危', value: 3, sev: 'high' as const }],
        centerValue: 42,
      },
    })
    expect(w.find('.donut-total').text()).toBe('42')
  })
})

describe('ChartTrend', () => {
  it('draws a line, area and end marker for a non-empty series', () => {
    const w = mount(ChartTrend, {
      props: {
        points: [
          { label: '06-01', value: 1 },
          { label: '06-02', value: 4 },
          { label: '06-03', value: 2 },
        ],
      },
    })
    expect(w.find('svg.trend').exists()).toBe(true)
    const line = w.find('polyline.trend-line')
    expect(line.exists()).toBe(true)
    expect(line.attributes('points')?.split(' ')).toHaveLength(3)
    expect(w.find('path.trend-area').exists()).toBe(true)
    expect(w.find('circle.trend-dot').exists()).toBe(true)
    // axis shows first/last labels
    expect(w.text()).toContain('06-01')
    expect(w.text()).toContain('06-03')
  })

  it('renders an empty state (no svg) when there are no points', () => {
    const w = mount(ChartTrend, { props: { points: [] } })
    expect(w.find('svg').exists()).toBe(false)
    expect(w.find('.trend-empty').text()).toBe('无数据')
  })

  it('reports 峰值 0 for an all-zero series (not the floored geometry scale)', () => {
    const w = mount(ChartTrend, {
      props: {
        points: [
          { label: '06-01', value: 0 },
          { label: '06-02', value: 0 },
          { label: '06-03', value: 0 },
        ],
      },
    })
    // svg still draws (flat baseline), but the peak label must read the true max
    expect(w.find('svg.trend').exists()).toBe(true)
    expect(w.find('.trend-peak').text()).toBe('峰值 0')
  })
})

describe('ChainFlow', () => {
  const ev = (seq: number, action: string, tactic?: string): ChainEvent => ({
    seq,
    action,
    occurred_at: new Date(2026, 5, 1, 8, seq).toISOString(),
    ...(tactic ? { tactic } : {}),
  })

  it('renders one node per event, ordered by seq, joined by arrows', () => {
    const w = mount(ChainFlow, {
      props: { events: [ev(3, 'C'), ev(1, 'A'), ev(2, 'B')] },
    })
    const nodes = w.findAll('.flow-node')
    expect(nodes).toHaveLength(3)
    expect(w.findAll('.flow-action').map((n) => n.text())).toEqual(['A', 'B', 'C'])
    expect(w.findAll('.flow-arrow')).toHaveLength(2) // n-1 connectors
  })

  it('labels an untagged step as 未分类', () => {
    const w = mount(ChainFlow, { props: { events: [ev(1, 'A')] } })
    expect(w.find('.flow-tactic-none').text()).toBe('未分类')
    expect(w.findAll('.flow-arrow')).toHaveLength(0)
  })

  it('renders an empty state when there are no events', () => {
    const w = mount(ChainFlow, { props: { events: [] } })
    expect(w.find('.flow-node').exists()).toBe(false)
    expect(w.find('.flow-empty').text()).toBe('暂无攻击链步骤')
  })
})

describe('ChainDag', () => {
  const ev = (
    seq: number,
    action: string,
    before?: Record<string, string>,
    after?: Record<string, string>,
    tactic?: string,
  ): ChainEvent => ({
    seq,
    action,
    occurred_at: new Date(2026, 5, 1, 8, seq).toISOString(),
    ...(tactic ? { tactic } : {}),
    ...(before ? { entity_before: before } : {}),
    ...(after ? { entity_after: after } : {}),
  })

  // A fork-and-join fixture (same shape as the buildDag unit test): 1 forks into
  // 2 & 3; 5 joins cron(from 4) + akey(from 3).
  const branching = (): ChainEvent[] => [
    ev(1, '暴力破解 SSH 成功', {}, { ip: '45.9.148.99', pid: '1001' }, 'initial_access'),
    ev(2, '植入 WebShell', { pid: '1001' }, { file: '/www/shell.php' }, 'persistence'),
    ev(3, '写入 authorized_keys', { pid: '1001' }, { akey: '/root/.ssh/authorized_keys' }),
    ev(4, '设置 cron 持久化', { file: '/www/shell.php' }, { cron: '/etc/cron.d/x' }),
    ev(5, '清理痕迹', { cron: '/etc/cron.d/x', akey: '/root/.ssh/authorized_keys' }, {}),
  ]

  it('renders one node per event and one path per inferred edge', () => {
    const w = mount(ChainDag, { props: { events: branching() } })
    expect(w.findAll('.dag-node')).toHaveLength(5)
    expect(w.findAll('path.dag-edge')).toHaveLength(5)
    // an arrowhead marker is defined for the edges
    expect(w.find('marker').exists()).toBe(true)
  })

  it('marks the fork and join nodes with their degrees', () => {
    const w = mount(ChainDag, { props: { events: branching() } })
    const fork = w.get('.dag-node[data-seq="1"]')
    expect(fork.classes()).toContain('is-fork')
    expect(fork.attributes('data-out')).toBe('2')
    const join = w.get('.dag-node[data-seq="5"]')
    expect(join.classes()).toContain('is-join')
    expect(join.attributes('data-in')).toBe('2')
    // node text comes through via interpolation
    expect(fork.text()).toContain('暴力破解 SSH 成功')
  })

  it('shows a linear note (no graph) when nothing branches', () => {
    const w = mount(ChainDag, {
      props: { events: [ev(1, 'A'), ev(2, 'B'), ev(3, 'C')] },
    })
    expect(w.find('.dag-node').exists()).toBe(false)
    expect(w.find('.dag-linear').text()).toContain('线性推进')
  })

  it('renders an empty state when there are no events', () => {
    const w = mount(ChainDag, { props: { events: [] } })
    expect(w.find('.dag-node').exists()).toBe(false)
    expect(w.find('.dag-empty').text()).toBe('暂无攻击链步骤')
  })

  it('tags each rendered edge with its provenance/flow kind', () => {
    // 1 forks into 2 and 3 (shared pid → provenance); 4 shares no entity, so it
    // hangs off 3 by the seq backbone (a dashed flow edge) — a mixed-kind graph.
    const w = mount(ChainDag, {
      props: {
        events: [
          ev(1, 'A', {}, { pid: '1001' }),
          ev(2, 'B', { pid: '1001' }, { file: '/a' }),
          ev(3, 'C', { pid: '1001' }, { file: '/b' }),
          ev(4, 'D', {}, {}),
        ],
      },
    })
    expect(w.findAll('.dag-node')).toHaveLength(4)
    expect(w.findAll('path.dag-edge[data-kind="provenance"]')).toHaveLength(2)
    expect(w.findAll('path.dag-edge[data-kind="flow"]')).toHaveLength(1)
  })

  it('labels untagged nodes as 未分类', () => {
    // In the fork/join fixture only 1 and 2 carry a tactic; 3/4/5 fall back.
    const w = mount(ChainDag, { props: { events: branching() } })
    const none = w.findAll('.dag-tactic-none')
    expect(none).toHaveLength(3)
    expect(none[0].text()).toBe('未分类')
  })

  it('gives each DAG on a page a unique arrowhead marker id', () => {
    // Two DAGs sharing one marker id would let one steal the other's arrowheads,
    // so useId() must make them distinct within a single app.
    const Wrapper = defineComponent({
      components: { ChainDag },
      data: () => ({ evs: branching() }),
      template: '<div><ChainDag :events="evs" /><ChainDag :events="evs" /></div>',
    })
    const w = mount(Wrapper)
    const ids = w.findAll('marker').map((m) => m.attributes('id'))
    expect(ids).toHaveLength(2)
    expect(new Set(ids).size).toBe(2)
  })
})
