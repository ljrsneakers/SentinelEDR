import { describe, it, expect } from 'vitest'
import { formatDateTime, formatRelative, shortId, formatNumber } from './format'

describe('formatDateTime', () => {
  it('renders a local YYYY-MM-DD HH:mm timestamp', () => {
    // Use a fixed local time to avoid TZ flakiness: construct via Date then
    // format its own ISO back — the function parses ISO and prints local parts.
    const d = new Date(2026, 0, 2, 3, 4) // 2026-01-02 03:04 local
    expect(formatDateTime(d.toISOString())).toBe('2026-01-02 03:04')
  })
  it('returns a dash for empty/invalid input', () => {
    expect(formatDateTime(undefined)).toBe('—')
    expect(formatDateTime(null)).toBe('—')
    expect(formatDateTime('')).toBe('—')
    expect(formatDateTime('not-a-date')).toBe('—')
  })
})

describe('formatRelative', () => {
  it('reports just-now for very recent times', () => {
    expect(formatRelative(new Date().toISOString())).toBe('刚刚')
  })
  it('reports minutes ago', () => {
    const tenMinAgo = new Date(Date.now() - 10 * 60 * 1000).toISOString()
    expect(formatRelative(tenMinAgo)).toBe('10 分钟前')
  })
  it('reports hours ago', () => {
    const threeHrAgo = new Date(Date.now() - 3 * 3600 * 1000).toISOString()
    expect(formatRelative(threeHrAgo)).toBe('3 小时前')
  })
  it('handles future times with a 后 suffix', () => {
    const inTwoHours = new Date(Date.now() + 2 * 3600 * 1000).toISOString()
    expect(formatRelative(inTwoHours)).toBe('2 小时后')
  })
  it('returns a dash for invalid input', () => {
    expect(formatRelative('nope')).toBe('—')
    expect(formatRelative(undefined)).toBe('—')
  })
})

describe('shortId', () => {
  it('truncates long ids to the head segment', () => {
    expect(shortId('abcdefgh12345678')).toBe('abcdefgh')
    expect(shortId('abcdefgh12345678', 4)).toBe('abcd')
  })
  it('returns short ids unchanged', () => {
    expect(shortId('abc')).toBe('abc')
  })
  it('returns a dash for empty input', () => {
    expect(shortId('')).toBe('—')
  })
})

describe('formatNumber', () => {
  it('adds thousands separators', () => {
    expect(formatNumber(1234567)).toBe('1,234,567')
    expect(formatNumber(0)).toBe('0')
  })
  it('returns a dash for non-finite input', () => {
    expect(formatNumber(undefined)).toBe('—')
    expect(formatNumber(null)).toBe('—')
    expect(formatNumber(NaN)).toBe('—')
  })
})
