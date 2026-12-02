import { describe, it, expect } from 'vitest'
import { mount } from '@vue/test-utils'
import SeverityBadge from './SeverityBadge.vue'
import StatusBadge from './StatusBadge.vue'

describe('SeverityBadge', () => {
  it('renders the zh-CN label and data-sev for a known severity', () => {
    const w = mount(SeverityBadge, { props: { severity: 'critical' } })
    expect(w.text()).toBe('严重')
    expect(w.attributes('data-sev')).toBe('critical')
  })

  it('falls back to neutral (info) styling and raw label for an unknown value', () => {
    const w = mount(SeverityBadge, { props: { severity: 'weird' } })
    // Unknown wire value degrades gracefully: raw text, info tone.
    expect(w.text()).toBe('weird')
    expect(w.attributes('data-sev')).toBe('info')
  })
})

describe('StatusBadge', () => {
  it('maps agent online to the good tone', () => {
    const w = mount(StatusBadge, { props: { status: 'online', kind: 'agent' } })
    expect(w.text()).toContain('在线')
    expect(w.attributes('data-tone')).toBe('good')
  })

  it('maps an open finding to the bad tone', () => {
    const w = mount(StatusBadge, { props: { status: 'open', kind: 'finding' } })
    expect(w.text()).toContain('待处理')
    expect(w.attributes('data-tone')).toBe('bad')
  })

  it('maps a degraded status to the warn tone', () => {
    const w = mount(StatusBadge, { props: { status: 'degraded', kind: 'agent' } })
    expect(w.attributes('data-tone')).toBe('warn')
  })
})
