// Defanging neutralizes network locators so an extracted indicator can be pasted
// into a ticket, email, or chat without becoming a live, clickable link — which
// risks an accidental visit, or being mangled/blocked by a link scanner or AV
// proxy. It is the standard way SOC analysts share IOCs. Network locators under
// the 'ip'/'network' categories are fully defanged (IPv4, IPv6, URLs, domains,
// host:port). The 'other' catch-all is defanged only for the UNAMBIGUOUS locator
// shapes — a URL (has '://'), a dotted-quad IPv4, or an IPv4:port — because a live
// C2 locator can arrive keyed under an unrecognized name (beacon, c2, referer,
// remote_addr, …) and route here; a defanged copy must not leak it. An IPv4:port is
// included because nothing benign has a dotted-quad host and a numeric port. The
// residually-ambiguous shapes (IPv6, bare domains, and domain host:port) are NOT
// defanged under 'other', since a catch-all value may be a timestamp (08:30:00), a
// version (1.2.3), a hash, or a filename, and bracketing those would be noise. File
// paths, PIDs, and account names pass
// through byte-for-byte — defanging them would corrupt the value with no safety
// benefit. Pure and text-only — unit-tested.

// Strict dotted-quad IPv4 (each octet 0-255). Deliberately strict so we only treat
// a value as an IP when it unambiguously is one; anything else routes to the host
// path, where dot-bracketing is still the right neutralization.
const IPV4 = /^\d{1,3}(\.\d{1,3}){3}$/

function isIpv4(v: string): boolean {
  return IPV4.test(v) && v.split('.').every((o) => Number(o) <= 255)
}

// Hide the transport letters of a URL scheme (http → hxxp) so the string is not
// auto-linked. The three common schemes are spelled out; anything else falls back
// to masking every 't', which is enough to break linkification.
function defangScheme(scheme: string): string {
  const lower = scheme.toLowerCase()
  if (lower === 'http') return 'hxxp'
  if (lower === 'https') return 'hxxps'
  if (lower === 'ftp') return 'fxp'
  return scheme.replace(/t/gi, 'x')
}

// Defang one indicator value in the context of its IOC category. Values in the
// 'ip'/'network' categories are fully neutralized; the 'other' catch-all is
// neutralized only for the unambiguous locator shapes (URL, dotted-quad IPv4,
// IPv4:port); every path-bearing category (file/process/persistence/account) is
// returned unchanged. Branch order is deliberate: IPv4 and URLs are matched first (a
// URL is de-linkified by breaking its scheme, which covers any host it carries),
// then an IPv4:port (unambiguous everywhere — a dotted-quad host with a numeric
// port), then — for explicit network categories only — IPv6, detected by carrying
// two or more colons, which cleanly separates it from a host:port pair (exactly one
// colon) and covers plain, zone-id (addr%iface), and RFC-3986 bracketed ([addr] /
// [addr]:port) forms alike, then a bare dotted domain.
export function defangValue(category: string, value: string): string {
  const isNetwork = category === 'ip' || category === 'network'
  const isOther = category === 'other'
  if (!isNetwork && !isOther) return value
  // Unambiguous locators — neutralized in both the network categories and the
  // 'other' catch-all (a URL or bare IPv4 is a locator wherever it is keyed).
  if (isIpv4(value)) return value.replace(/\./g, '[.]')
  if (value.includes('://')) {
    return value
      .replace(/^([a-zA-Z][\w+.-]*):\/\//, (_m, s: string) => `${defangScheme(s)}[://]`)
      .replace(/\./g, '[.]')
  }
  // An IPv4 literal with a :port is still unambiguous (no benign catch-all value has
  // a dotted-quad host and a numeric port), so neutralize it under 'other' too:
  // bracket the host dots, keep the :port as inert structural context. Requires
  // exactly one colon so an IPv6 (multi-colon) never reaches here. This also
  // short-circuits the byte-identical result the network path would compute below.
  const colon = value.indexOf(':')
  if (colon > 0 && colon === value.lastIndexOf(':')) {
    const host = value.slice(0, colon)
    if (isIpv4(host) && /^\d+$/.test(value.slice(colon + 1))) {
      return `${host.replace(/\./g, '[.]')}${value.slice(colon)}`
    }
  }
  // Beyond here the shapes are ambiguous (a lone colon-pair could be a timestamp, a
  // dotted token a version/filename) so they are defanged ONLY under the explicit
  // network categories, never the 'other' bucket.
  if (!isNetwork) return value
  // Two or more colons ⇒ IPv6 in some textual form: bracket every colon (and any
  // IPv4-mapped dotted tail). Surrounding brackets, a %zone, and a :port stay as
  // structural context — bracketing their colons too is harmless and fully inert.
  if (value.indexOf(':') !== value.lastIndexOf(':')) {
    return value.replace(/:/g, '[:]').replace(/\./g, '[.]')
  }
  if (value.includes('.')) return value.replace(/\./g, '[.]')
  return value
}

// The structural slice of an IocReport this module needs — decoupled from iocs.ts
// so the transform can be tested without constructing a full report.
export interface DefangableReport {
  groups: Array<{ category: string; label: string; items: Array<{ value: string }> }>
}

// Rebuild the plain-text handoff block with every value defanged, preserving
// extractIocs's exact grouping, order, and 【label】 format so the raw and defanged
// copies differ only in the values themselves.
export function defangedCopyText(report: DefangableReport): string {
  return report.groups
    .map(
      (g) => `【${g.label}】\n${g.items.map((i) => defangValue(g.category, i.value)).join('\n')}`,
    )
    .join('\n\n')
}
