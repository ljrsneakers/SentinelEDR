import { describe, it, expect, vi, afterEach } from 'vitest'
import { mount, flushPromises } from '@vue/test-utils'
import ChainIocs from './ChainIocs.vue'
import type { ChainEvent } from '@/api'

// Build a ChainEvent carrying only the fields the component reads (entity maps);
// seq/action/occurred_at are required by the type but unused here.
let n = 0
const ev = (before?: Record<string, string>, after?: Record<string, string>): ChainEvent => ({
  seq: ++n,
  action: 'x',
  occurred_at: new Date(2026, 5, 1, 8, 0, 0).toISOString(),
  ...(before ? { entity_before: before } : {}),
  ...(after ? { entity_after: after } : {}),
})

// A representative chain: seed IP + web shell + cron persistence + a process.
const events = (): ChainEvent[] => [
  ev({ pid: '1001' }, { ip: '45.9.148.99', file: '/www/shell.php' }),
  ev({ file: '/www/shell.php' }, { cron: '/etc/cron.d/x' }),
]

function stubClipboard(): { writeText: ReturnType<typeof vi.fn> } {
  const clip = { writeText: vi.fn().mockResolvedValue(undefined) }
  Object.defineProperty(navigator, 'clipboard', { value: clip, configurable: true })
  return clip
}

afterEach(() => {
  vi.restoreAllMocks()
})

describe('ChainIocs', () => {
  it('renders one group per category with its count and deduped values', () => {
    const w = mount(ChainIocs, { props: { srcIp: '45.9.148.99', events: events() } })
    const groups = w.findAll('.ioc-group')
    expect(groups.map((g) => g.attributes('data-cat'))).toEqual([
      'ip',
      'file',
      'persistence',
      'process',
    ])
    // src_ip and the identical timeline ip collapse to a single row.
    const ip = w.get('.ioc-group[data-cat="ip"]')
    expect(ip.findAll('.ioc-item')).toHaveLength(1)
    expect(ip.find('.ioc-val').text()).toBe('45.9.148.99')
    // /www/shell.php seen twice → one file row; header shows the deduped total.
    expect(w.get('.ioc-group[data-cat="file"]').findAll('.ioc-item')).toHaveLength(1)
    expect(w.find('.ioc-count').text()).toContain('4')
  })

  it('copies the report text block to the clipboard and flips the button label', async () => {
    const clip = stubClipboard()
    const w = mount(ChainIocs, { props: { srcIp: '45.9.148.99', events: events() } })
    expect(w.find('button').text()).toBe('复制全部')
    await w.find('button').trigger('click')
    await flushPromises()
    expect(clip.writeText).toHaveBeenCalledTimes(1)
    const written = clip.writeText.mock.calls[0][0] as string
    expect(written).toContain('【IP 地址】')
    expect(written).toContain('45.9.148.99')
    expect(written).toContain('【持久化】')
    expect(written).toContain('/etc/cron.d/x')
    expect(w.find('button').text()).toBe('已复制')
    w.unmount() // exercises the onUnmounted timer cleanup
  })

  it('copies a defanged handoff block: network locators neutralized, paths intact', async () => {
    const clip = stubClipboard()
    const w = mount(ChainIocs, { props: { srcIp: '45.9.148.99', events: events() } })
    // The defanged button is the second action; the first stays 复制全部 (raw).
    const buttons = w.findAll('.ioc-actions button')
    expect(buttons.map((b) => b.text())).toEqual(['复制全部', '复制去毒化'])
    const defangBtn = buttons[1]
    await defangBtn.trigger('click')
    await flushPromises()
    expect(clip.writeText).toHaveBeenCalledTimes(1)
    const written = clip.writeText.mock.calls[0][0] as string
    expect(written).toContain('45[.]9[.]148[.]99') // IP neutralized
    expect(written).not.toContain('45.9.148.99') // no live IP survives
    expect(written).toContain('/www/shell.php') // file path untouched
    expect(written).toContain('/etc/cron.d/x') // cron path untouched
    // Only the pressed button flips; the raw button label is unaffected.
    expect(defangBtn.text()).toBe('已复制')
    expect(buttons[0].text()).toBe('复制全部')
  })

  it('renders an empty note when the chain has no indicators', () => {
    const w = mount(ChainIocs, { props: { events: [] } })
    expect(w.find('.ioc-group').exists()).toBe(false)
    expect(w.find('.ioc-empty').text()).toBe('该攻击链暂无可提取的指标')
  })

  it('is a no-op when the clipboard API is unavailable (insecure context)', async () => {
    // navigator.clipboard is undefined outside secure contexts — the optional
    // chain must short-circuit without throwing and leave the label unchanged.
    Object.defineProperty(navigator, 'clipboard', { value: undefined, configurable: true })
    const w = mount(ChainIocs, { props: { srcIp: '45.9.148.99', events: events() } })
    await w.find('button').trigger('click')
    await flushPromises()
    expect(w.find('button').text()).toBe('复制全部')
  })

  it('swallows a clipboard rejection and leaves the button label unchanged', async () => {
    const clip = { writeText: vi.fn().mockRejectedValue(new Error('denied')) }
    Object.defineProperty(navigator, 'clipboard', { value: clip, configurable: true })
    const w = mount(ChainIocs, { props: { srcIp: '45.9.148.99', events: events() } })
    await w.find('button').trigger('click')
    await flushPromises()
    expect(clip.writeText).toHaveBeenCalledTimes(1)
    // Rejection is caught → copied stays false → label never flips.
    expect(w.find('button').text()).toBe('复制全部')
  })

  it('annotates each indicator with 来源 (source-IP seed) and its producing steps', () => {
    // Explicit seqs (the shared ev() helper mutates a shared counter across tests).
    const evs: ChainEvent[] = [
      {
        seq: 1,
        action: 'x',
        occurred_at: '2026-06-01T08:00:00.000Z',
        entity_before: { pid: '1001' },
        entity_after: { ip: '45.9.148.99', file: '/www/shell.php' },
      },
      {
        seq: 2,
        action: 'x',
        occurred_at: '2026-06-01T08:30:00.000Z',
        entity_before: { file: '/www/shell.php' },
        entity_after: { cron: '/etc/cron.d/x' },
      },
    ]
    const w = mount(ChainIocs, { props: { srcIp: '45.9.148.99', events: evs } })

    // Seed IP recurs at step 1 → 来源 chip + a single #1 step.
    const ipItem = w.get('.ioc-group[data-cat="ip"] .ioc-item')
    expect(ipItem.find('.prov-source').text()).toBe('来源')
    expect(ipItem.findAll('.prov-step').map((s) => s.text())).toEqual(['#1'])

    // File seen in steps 1 and 2, not a source → two ascending step chips, no 来源.
    const fileItem = w.get('.ioc-group[data-cat="file"] .ioc-item')
    expect(fileItem.find('.prov-source').exists()).toBe(false)
    expect(fileItem.findAll('.prov-step').map((s) => s.text())).toEqual(['#1', '#2'])
  })

  it('shows a source IP absent from the timeline as 来源-only, with no step chips', () => {
    const evs: ChainEvent[] = [
      {
        seq: 1,
        action: 'x',
        occurred_at: '2026-06-01T08:00:00.000Z',
        entity_after: { file: '/tmp/x' },
      },
    ]
    const w = mount(ChainIocs, { props: { srcIp: '45.9.148.99', events: evs } })
    const ipItem = w.get('.ioc-group[data-cat="ip"] .ioc-item')
    expect(ipItem.find('.prov-source').exists()).toBe(true)
    expect(ipItem.findAll('.prov-step')).toHaveLength(0)
  })

  it('emits jump(seq) when a step chip is clicked, and the 来源 chip is inert', async () => {
    const evs: ChainEvent[] = [
      {
        seq: 1,
        action: 'x',
        occurred_at: '2026-06-01T08:00:00.000Z',
        entity_before: { pid: '1001' },
        entity_after: { ip: '45.9.148.99', file: '/www/shell.php' },
      },
      {
        seq: 2,
        action: 'x',
        occurred_at: '2026-06-01T08:30:00.000Z',
        entity_before: { file: '/www/shell.php' },
        entity_after: { cron: '/etc/cron.d/x' },
      },
    ]
    const w = mount(ChainIocs, { props: { srcIp: '45.9.148.99', events: evs } })

    // The file indicator carries two step chips (#1, #2); clicking the second
    // emits jump(2) — the exact seq, so the parent can locate that event.
    const fileSteps = w.get('.ioc-group[data-cat="file"] .ioc-item').findAll('.prov-step')
    expect(fileSteps.map((s) => s.text())).toEqual(['#1', '#2'])
    // Each step chip carries a screen-reader label conveying the jump intent.
    expect(fileSteps.map((s) => s.attributes('aria-label'))).toEqual([
      '跳转到时间线第 1 步',
      '跳转到时间线第 2 步',
    ])
    await fileSteps[1].trigger('click')
    await fileSteps[0].trigger('click')
    expect(w.emitted('jump')).toEqual([[2], [1]])

    // The 来源 (source) chip is a plain <span>, not a button — clicking it emits
    // nothing (the source IP is a seed, not a navigable timeline step).
    await w.get('.ioc-group[data-cat="ip"] .prov-source').trigger('click')
    expect(w.emitted('jump')).toEqual([[2], [1]])
  })
})
