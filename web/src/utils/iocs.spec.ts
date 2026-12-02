import { describe, it, expect } from 'vitest'
import { extractIocs } from './iocs'

describe('extractIocs', () => {
  const ev = (before?: Record<string, string>, after?: Record<string, string>) => ({
    entity_before: before,
    entity_after: after,
  })

  it('returns an empty report for a chain with no indicators', () => {
    const r = extractIocs({ timeline: [] })
    expect(r.groups).toEqual([])
    expect(r.total).toBe(0)
    expect(r.copyText).toBe('')
    // Missing/blank fields are tolerated the same way.
    expect(extractIocs({ src_ip: '  ', timeline: [ev({}, {})] }).total).toBe(0)
  })

  it('categorizes, dedupes across events, and leads the IP group with the seed src_ip', () => {
    const r = extractIocs({
      src_ip: '45.9.148.99',
      timeline: [
        ev({ pid: '1001' }, { ip: '45.9.148.99', file: '/www/shell.php' }), // ip dupes src_ip
        ev({ file: '/www/shell.php' }, { cron: '/etc/cron.d/x', user: 'root' }), // file dupes
        ev({ akey: '/root/.ssh/authorized_keys' }, { weird: 'xyz' }),
      ],
    })
    // Groups appear in the fixed category order, empty buckets skipped.
    expect(r.groups.map((g) => g.category)).toEqual([
      'ip',
      'file',
      'persistence',
      'process',
      'account',
      'other',
    ])
    const byCat = new Map(r.groups.map((g) => [g.category, g]))
    // src_ip and the identical timeline ip collapse to one row; seed keeps its kind.
    expect(byCat.get('ip')!.items).toEqual([{ value: '45.9.148.99', kind: 'src_ip' }])
    // /www/shell.php seen in two events → one row.
    expect(byCat.get('file')!.items).toEqual([{ value: '/www/shell.php', kind: 'file' }])
    // persistence preserves first-seen order: cron (event 2) before akey (event 3).
    expect(byCat.get('persistence')!.items).toEqual([
      { value: '/etc/cron.d/x', kind: 'cron' },
      { value: '/root/.ssh/authorized_keys', kind: 'akey' },
    ])
    expect(byCat.get('process')!.items).toEqual([{ value: '1001', kind: 'pid' }])
    expect(byCat.get('account')!.items).toEqual([{ value: 'root', kind: 'user' }])
    expect(r.total).toBe(7)
  })

  it('routes unknown entity keys to the 其它 group, preserving the raw key', () => {
    const r = extractIocs({
      timeline: [{ entity_after: { mutex: 'Global\\x', beacon: 'c2.example' } }],
    })
    const other = r.groups.find((g) => g.category === 'other')!
    expect(other.label).toBe('其它')
    expect(other.items).toEqual([
      { value: 'Global\\x', kind: 'mutex' },
      { value: 'c2.example', kind: 'beacon' },
    ])
  })

  it('routes network-layer keys (port/domain/url/host/hostname) to the 网络 group', () => {
    const r = extractIocs({
      timeline: [
        {
          entity_after: {
            port: '4444',
            domain: 'c2.evil',
            url: 'http://c2.evil/x',
            host: 'evilhost',
            hostname: 'evil.internal',
          },
        },
      ],
    })
    const net = r.groups.find((g) => g.category === 'network')!
    expect(net.label).toBe('网络')
    // First-seen order is the entity_after insertion order.
    expect(net.items).toEqual([
      { value: '4444', kind: 'port' },
      { value: 'c2.evil', kind: 'domain' },
      { value: 'http://c2.evil/x', kind: 'url' },
      { value: 'evilhost', kind: 'host' },
      { value: 'evil.internal', kind: 'hostname' },
    ])
    expect(r.total).toBe(5)
  })

  it('routes the center-aligned aliases (remote_addr→IP, gid→账号, module→持久化) out of 其它', () => {
    // These keys are emitted by real collectors (fim gid; sshkeys/pam module) or are
    // center's canonical source-IP alias (remote_addr, aggregate.go ipEntityKeys), so
    // the panel must group them beside their siblings, not dump them in 其它.
    const r = extractIocs({
      timeline: [
        {
          entity_after: {
            remote_addr: '45.9.148.99',
            gid: '0',
            module: '/lib/security/pam_evil.so',
          },
        },
      ],
    })
    const byCat = new Map(r.groups.map((g) => [g.category, g]))
    expect(byCat.get('ip')!.items).toEqual([{ value: '45.9.148.99', kind: 'remote_addr' }])
    expect(byCat.get('account')!.items).toEqual([{ value: '0', kind: 'gid' }])
    expect(byCat.get('persistence')!.items).toEqual([
      { value: '/lib/security/pam_evil.so', kind: 'module' },
    ])
    // Nothing falls through to the catch-all — every key resolved to a real category.
    expect(r.groups.some((g) => g.category === 'other')).toBe(false)
  })

  it('keeps the same value under two categories when the keys differ', () => {
    // Dedupe is per `${category} ${value}`, so an IP that is also referenced as a
    // network host is retained in BOTH groups — the context differs.
    const r = extractIocs({ timeline: [{ entity_after: { ip: '1.2.3.4', host: '1.2.3.4' } }] })
    const byCat = new Map(r.groups.map((g) => [g.category, g]))
    expect(byCat.get('ip')!.items).toEqual([{ value: '1.2.3.4', kind: 'ip' }])
    expect(byCat.get('network')!.items).toEqual([{ value: '1.2.3.4', kind: 'host' }])
    expect(r.total).toBe(2)
  })

  it('builds a copy-ready text block grouped by labeled category', () => {
    const r = extractIocs({
      src_ip: '45.9.148.99',
      timeline: [
        ev({ pid: '1001' }, { file: '/www/shell.php' }),
        ev({}, { cron: '/etc/cron.d/x' }),
      ],
    })
    expect(r.copyText).toBe(
      [
        '【IP 地址】',
        '45.9.148.99',
        '',
        '【文件】',
        '/www/shell.php',
        '',
        '【持久化】',
        '/etc/cron.d/x',
        '',
        '【进程】',
        '1001',
      ].join('\n'),
    )
  })
})
