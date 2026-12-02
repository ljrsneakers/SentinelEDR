import { describe, it, expect } from 'vitest'
import { mount } from '@vue/test-utils'
import StatCard from './StatCard.vue'

describe('StatCard', () => {
  it('renders the label and stringifies a numeric value, tone defaulting to default', () => {
    const w = mount(StatCard, { props: { label: '在线探针', value: 42 } })
    expect(w.find('.stat-label').text()).toBe('在线探针')
    expect(w.find('.stat-value').text()).toBe('42')
    expect(w.find('.stat').attributes('data-tone')).toBe('default')
    // No sub line unless provided.
    expect(w.find('.stat-sub').exists()).toBe(false)
    expect(w.find('.stat-value').classes()).not.toContain('is-loading')
  })

  it('shows the — placeholder and is-loading class while loading, whatever the value', () => {
    const w = mount(StatCard, { props: { label: '待处理告警', value: 99, loading: true } })
    expect(w.find('.stat-value').text()).toBe('—')
    expect(w.find('.stat-value').classes()).toContain('is-loading')
  })

  it('reflects the tone onto the card for accent styling', () => {
    const w = mount(StatCard, { props: { label: '严重', value: 3, tone: 'critical' } })
    expect(w.find('.stat').attributes('data-tone')).toBe('critical')
  })

  it('renders the sublabel when provided', () => {
    const w = mount(StatCard, { props: { label: '本周新增', value: '12', sub: '较上周 +3' } })
    expect(w.find('.stat-sub').text()).toBe('较上周 +3')
  })
})
