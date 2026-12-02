import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { defineComponent } from 'vue'
import { mount } from '@vue/test-utils'
import { useCopy, type UseCopy } from './useCopy'

// Mount a throwaway component so onUnmounted has a real lifecycle to hook; the
// composable's return is captured so the test can drive copy() directly.
function harness(resetMs?: number): { api: UseCopy; wrapper: ReturnType<typeof mount> } {
  let api!: UseCopy
  const Comp = defineComponent({
    setup() {
      api = resetMs === undefined ? useCopy() : useCopy(resetMs)
      return () => null
    },
  })
  const wrapper = mount(Comp)
  return { api, wrapper }
}

function stubClipboard(): { writeText: ReturnType<typeof vi.fn> } {
  const clip = { writeText: vi.fn().mockResolvedValue(undefined) }
  Object.defineProperty(navigator, 'clipboard', { value: clip, configurable: true })
  return clip
}

describe('useCopy', () => {
  beforeEach(() => {
    vi.useFakeTimers()
  })
  afterEach(() => {
    vi.useRealTimers()
    vi.restoreAllMocks()
  })

  it('writes the text and marks the given key, then resets after resetMs', async () => {
    const clip = stubClipboard()
    const { api } = harness(1600)
    await expect(api.copy('hello', 'raw')).resolves.toBe(true)
    expect(clip.writeText).toHaveBeenCalledTimes(1)
    expect(clip.writeText).toHaveBeenCalledWith('hello')
    expect(api.copiedKey.value).toBe('raw')
    vi.advanceTimersByTime(1599)
    expect(api.copiedKey.value).toBe('raw') // still armed one tick before deadline
    vi.advanceTimersByTime(1)
    expect(api.copiedKey.value).toBeNull() // reset fired
  })

  it("defaults the key to 'default' when none is passed", async () => {
    stubClipboard()
    const { api } = harness()
    await api.copy('x')
    expect(api.copiedKey.value).toBe('default')
  })

  it('is a no-op on empty text (no clipboard write, flag untouched)', async () => {
    const clip = stubClipboard()
    const { api } = harness()
    await expect(api.copy('', 'raw')).resolves.toBe(false)
    expect(clip.writeText).not.toHaveBeenCalled()
    expect(api.copiedKey.value).toBeNull()
  })

  it('is a no-op when the clipboard API is absent (insecure context)', async () => {
    Object.defineProperty(navigator, 'clipboard', { value: undefined, configurable: true })
    const { api } = harness()
    await expect(api.copy('hello', 'raw')).resolves.toBe(false) // must not throw
    expect(api.copiedKey.value).toBeNull()
  })

  it('swallows a rejected clipboard write and leaves the flag null', async () => {
    const clip = { writeText: vi.fn().mockRejectedValue(new Error('denied')) }
    Object.defineProperty(navigator, 'clipboard', { value: clip, configurable: true })
    const { api } = harness()
    await expect(api.copy('hello', 'raw')).resolves.toBe(false)
    expect(clip.writeText).toHaveBeenCalledTimes(1)
    expect(api.copiedKey.value).toBeNull()
  })

  it('switches the active key when a different target is copied', async () => {
    stubClipboard()
    const { api } = harness()
    await api.copy('a', 'raw')
    expect(api.copiedKey.value).toBe('raw')
    await api.copy('b', 'defanged')
    expect(api.copiedKey.value).toBe('defanged')
  })

  it('re-arms the reset timer on a second copy instead of stacking it', async () => {
    stubClipboard()
    const { api } = harness(1600)
    await api.copy('a', 'raw')
    vi.advanceTimersByTime(1000) // 1000ms into the first timer
    await api.copy('b', 'defanged') // re-arm: first timer must be cleared
    vi.advanceTimersByTime(1000) // absolute 2000ms — first timer's 1600 deadline passed
    expect(api.copiedKey.value).toBe('defanged') // still armed ⇒ first timer was cleared
    vi.advanceTimersByTime(600) // absolute 2600ms — second timer's deadline
    expect(api.copiedKey.value).toBeNull()
  })

  it('clears the pending timer on unmount', async () => {
    stubClipboard()
    const clearSpy = vi.spyOn(globalThis, 'clearTimeout')
    const { api, wrapper } = harness(1600)
    await api.copy('a', 'raw')
    wrapper.unmount()
    expect(clearSpy).toHaveBeenCalled()
    // Advancing past the deadline after unmount must not throw or resurrect state.
    vi.advanceTimersByTime(2000)
    expect(api.copiedKey.value).toBe('raw') // detached ref frozen at last value, no reset ran
  })
})
