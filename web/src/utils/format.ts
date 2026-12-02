// Small formatting helpers shared across views. Pure functions, no deps, so
// they are trivially unit-testable (see format.spec.ts).

// formatDateTime renders an RFC3339 string as a compact local timestamp
// (YYYY-MM-DD HH:mm). Empty/invalid input → '—' so tables never show "Invalid
// Date". `undefined`/`null`/'' all collapse to the dash.
export function formatDateTime(iso?: string | null): string {
  if (!iso) return '—'
  const t = Date.parse(iso)
  if (Number.isNaN(t)) return '—'
  const d = new Date(t)
  const p = (n: number) => String(n).padStart(2, '0')
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(
    d.getMinutes(),
  )}`
}

// formatRelative renders a coarse "time ago" (or "in …" for future) string in
// Chinese, matching the console's zh-CN UI. Falls back to '—' on bad input.
export function formatRelative(iso?: string | null): string {
  if (!iso) return '—'
  const t = Date.parse(iso)
  if (Number.isNaN(t)) return '—'
  const diffMs = Date.now() - t
  const future = diffMs < 0
  const s = Math.abs(diffMs) / 1000
  const suffix = future ? '后' : '前'
  if (s < 45) return future ? '即将' : '刚刚'
  const mins = s / 60
  if (mins < 45) return `${Math.round(mins)} 分钟${suffix}`
  const hours = mins / 60
  if (hours < 22) return `${Math.round(hours)} 小时${suffix}`
  const days = hours / 24
  if (days < 26) return `${Math.round(days)} 天${suffix}`
  const months = days / 30
  if (months < 11) return `${Math.round(months)} 个月${suffix}`
  const years = days / 365
  return `${Math.round(years)} 年${suffix}`
}

// shortId truncates a UUID/long identifier for dense table cells, keeping the
// leading segment. Full value belongs in a title/tooltip at the call site.
export function shortId(id: string, head = 8): string {
  if (!id) return '—'
  return id.length <= head ? id : id.slice(0, head)
}

// formatNumber adds thousands separators (zh-CN grouping is the same as en for
// digits). Non-finite → '—'.
export function formatNumber(n?: number | null): string {
  if (n === undefined || n === null || !Number.isFinite(n)) return '—'
  return n.toLocaleString('en-US')
}
