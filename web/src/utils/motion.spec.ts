import { describe, it, expect, afterEach, vi } from 'vitest'
import { prefersReducedMotion, scrollBehavior } from './motion'

describe('motion', () => {
  const original = window.matchMedia

  afterEach(() => {
    // Restore whatever jsdom provided (typically undefined) so tests stay isolated.
    window.matchMedia = original
  })

  const stubMatchMedia = (matches: boolean) => {
    window.matchMedia = vi.fn().mockReturnValue({ matches }) as unknown as typeof window.matchMedia
  }

  it('reports the reduced-motion preference and maps it to an instant scroll', () => {
    stubMatchMedia(true)
    expect(prefersReducedMotion()).toBe(true)
    expect(scrollBehavior()).toBe('auto')
    // The query asked is the standard reduce token.
    expect(window.matchMedia).toHaveBeenCalledWith('(prefers-reduced-motion: reduce)')
  })

  it('animates when the user has not asked to reduce motion', () => {
    stubMatchMedia(false)
    expect(prefersReducedMotion()).toBe(false)
    expect(scrollBehavior()).toBe('smooth')
  })

  it('assumes motion is fine when matchMedia is unavailable (SSR / jsdom default)', () => {
    // Simulate an environment with no matchMedia implementation.
    window.matchMedia = undefined as unknown as typeof window.matchMedia
    expect(prefersReducedMotion()).toBe(false)
    expect(scrollBehavior()).toBe('smooth')
  })
})
