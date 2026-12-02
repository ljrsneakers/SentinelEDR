import { describe, it, expect, vi, beforeEach } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import ThreatIntelView from './ThreatIntelView.vue'
import { getThreatIntel, ApiError } from '@/api'
import type { ThreatIntel } from '@/api'

// Partial-mock the API barrel: stub the single read this view issues, keep the
// rest real (ApiError must stay the genuine class so the error path flows through
// the real toMessage in useAsync).
vi.mock('@/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/api')>()
  return { ...actual, getThreatIntel: vi.fn() }
})

const getThreatIntelMock = vi.mocked(getThreatIntel)

// A fully-populated verdict for the happy path (routable public IP per the
// project's should-succeed convention).
function intel(over: Partial<ThreatIntel> = {}): ThreatIntel {
  return {
    ip: '45.9.148.99',
    score: 87,
    categories: ['scanner', 'brute-force'],
    sources: { abuseipdb: 87, otx: 40 },
    country: 'NL',
    expires_at: '2026-08-08T00:00:00Z',
    ...over,
  }
}

function mountView() {
  return mount(ThreatIntelView)
}

async function query(w: ReturnType<typeof mountView>, ip: string): Promise<void> {
  await w.find('input.ti-input').setValue(ip)
  await w.find('form').trigger('submit')
  await flushPromises()
}

describe('ThreatIntelView', () => {
  beforeEach(() => {
    getThreatIntelMock.mockReset()
    getThreatIntelMock.mockResolvedValue(intel())
  })

  it('挂载时不自动查询，只展示引导提示', async () => {
    const w = mountView()
    await flushPromises()

    expect(getThreatIntelMock).not.toHaveBeenCalled()
    // Guide copy visible before any search; no result card yet.
    expect(w.text()).toContain('输入一个公网 IP')
    expect(w.find('.ti-score').exists()).toBe(false)
  })

  it('空输入：提示「请输入 IP 地址」且不触达后端', async () => {
    const w = mountView()
    // Submit with an all-whitespace box — must short-circuit before the fetch.
    await w.find('input.ti-input').setValue('   ')
    await w.find('form').trigger('submit')
    await flushPromises()

    expect(getThreatIntelMock).not.toHaveBeenCalled()
    expect(w.text()).toContain('请输入 IP 地址')
  })

  it('查询命中：透传去空白的 IP，渲染评分/分类/来源/国家/有效期', async () => {
    const w = mountView()
    // Surrounding whitespace must be trimmed before the request.
    await query(w, '  45.9.148.99  ')

    expect(getThreatIntelMock).toHaveBeenCalledWith('45.9.148.99')

    // Score band drives the data-band attribute (87 → critical).
    const score = w.find('.ti-score')
    expect(score.exists()).toBe(true)
    expect(score.attributes('data-band')).toBe('critical')
    expect(score.text()).toContain('87')

    // Categories render as pills; sources as rows; country pill + expiry present.
    const cats = w.findAll('.ti-cat').map((c) => c.text())
    expect(cats).toEqual(['scanner', 'brute-force'])
    expect(w.findAll('.ti-source-row')).toHaveLength(2)
    expect(w.find('.ti-country').text()).toBe('NL')
    expect(w.text()).toContain('情报有效期至')
  })

  it('#6 回归：后端把 nil slice/map 序列化为 JSON null 时不崩，分类/来源均显示「无」', async () => {
    // Go's nil categories/sources arrive as JSON null. The declared type says
    // string[] / Record, but at runtime it is null — the template's optional
    // chaining (`categories?.length`) and `sources ?? {}` coalescing must hold.
    getThreatIntelMock.mockResolvedValue(
      intel({
        categories: null as unknown as string[],
        sources: null as unknown as Record<string, number>,
        country: undefined,
        expires_at: undefined,
      }),
    )
    const w = mountView()
    await query(w, '45.9.148.99')

    // Result card still renders (no thrown render error) with the score intact…
    expect(w.find('.ti-score').text()).toContain('87')
    // …and both empty sections fall back to 「无」 rather than crashing on .length.
    expect(w.findAll('.faint').map((n) => n.text())).toEqual(['无', '无'])
    expect(w.findAll('.ti-cat')).toHaveLength(0)
    expect(w.findAll('.ti-source-row')).toHaveLength(0)
  })

  it('M4.508a⑩ 非法 IP:center 回 400 "invalid ip",展示本地化文案且不渲染结果卡', async () => {
    getThreatIntelMock.mockRejectedValue(new ApiError(400, 'invalid ip', null))
    const w = mountView()
    await query(w, 'not-an-ip')

    expect(w.text()).toContain('IP 地址格式无效')
    expect(w.text()).not.toContain('invalid ip')
    expect(w.find('.ti-score').exists()).toBe(false)
  })

  it('M4.508a⑩ 404 "threat intel not found" 呈现为未查询到情报的空态而非错误', async () => {
    // center 只回放已沉淀的未过期信誉；保留/私有地址从不写穿，因此同样落到 404。
    getThreatIntelMock.mockRejectedValue(new ApiError(404, 'threat intel not found', null))
    const w = mountView()
    await query(w, '10.0.0.5')

    expect(w.text()).toContain('未查询到该 IP 的情报')
    expect(w.text()).not.toContain('threat intel not found')
    expect(w.find('.state-error').exists()).toBe(false)
    expect(w.find('.state-empty').exists()).toBe(true)
    expect(w.find('.ti-score').exists()).toBe(false)
  })

  it('查询失败(500):展示服务端错误文案，不渲染结果卡', async () => {
    getThreatIntelMock.mockRejectedValue(new ApiError(500, 'internal error', null))
    const w = mountView()
    await query(w, '45.9.148.99')

    expect(w.text()).toContain('internal error')
    expect(w.find('.ti-score').exists()).toBe(false)
  })
})
