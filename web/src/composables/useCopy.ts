// useCopy — a guarded clipboard-copy primitive with a transient "copied" flag.
// A component may host several copy buttons (e.g. raw vs. defanged); each call
// passes a key, and only the button whose key matches the last successful copy
// lights up. Clipboard access is optional-chained because navigator.clipboard is
// undefined outside a secure context, and writeText rejections (denied
// permission) are swallowed — a copy button must never throw into the UI. A
// single reset timer flips the flag back after `resetMs`; it is cleared on every
// re-arm and on unmount so a stale timer can never touch an unmounted component.
// Pure of any app specifics — reusable by any view or component.
import { onUnmounted, ref, type Ref } from 'vue'

export interface UseCopy {
  // The key of the most recently copied target, or null when idle / after reset.
  copiedKey: Ref<string | null>
  // Copy `text` to the clipboard; on success mark `key` as copied for resetMs.
  // Returns true only after the clipboard write succeeds. Empty text, a missing
  // clipboard API, or a rejected write returns false and leaves copiedKey alone.
  copy: (text: string, key?: string) => Promise<boolean>
}

export function useCopy(resetMs = 1600): UseCopy {
  const copiedKey = ref<string | null>(null)
  let timer: ReturnType<typeof setTimeout> | undefined

  async function copy(text: string, key = 'default'): Promise<boolean> {
    if (!text) return false
    const p = navigator.clipboard?.writeText(text)
    if (!p) return false // insecure context — no clipboard API
    try {
      await p
      copiedKey.value = key
      if (timer) clearTimeout(timer)
      timer = setTimeout(() => {
        copiedKey.value = null
      }, resetMs)
      return true
    } catch {
      // Clipboard write denied (permissions / insecure context) — silently ignore.
      return false
    }
  }

  onUnmounted(() => {
    if (timer) clearTimeout(timer)
  })

  return { copiedKey, copy }
}
