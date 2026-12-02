import { describe, it, expect } from 'vitest'
import { defangValue, defangedCopyText } from './defang'

describe('defangValue', () => {
  it('brackets the dots of an IPv4 in the ip/network categories', () => {
    expect(defangValue('ip', '45.9.148.99')).toBe('45[.]9[.]148[.]99')
    expect(defangValue('network', '10.0.0.5')).toBe('10[.]0[.]0[.]5')
  })

  it('brackets the colons of an IPv6 address in every textual form', () => {
    // Plain colon-hex form.
    expect(defangValue('ip', '2001:db8::1')).toBe('2001[:]db8[:][:]1')
    expect(defangValue('network', 'fe80::1')).toBe('fe80[:][:]1')
    // Zone-id (scoped) form — the %iface suffix is kept, the colons neutralized.
    expect(defangValue('ip', 'fe80::1%eth0')).toBe('fe80[:][:]1%eth0')
    // RFC-3986 bracketed host / host:port — brackets and :port stay, colons inert.
    expect(defangValue('network', '[2606:4700:4700::1111]:443')).toBe(
      '[2606[:]4700[:]4700[:][:]1111][:]443',
    )
    // IPv4-mapped IPv6 — both the colons and the dotted tail are neutralized.
    expect(defangValue('ip', '::ffff:1.2.3.4')).toBe('[:][:]ffff[:]1[.]2[.]3[.]4')
  })

  it('brackets the dots of a bare domain host', () => {
    expect(defangValue('network', 'evil.example.com')).toBe('evil[.]example[.]com')
  })

  it('defangs a URL scheme and its dots', () => {
    expect(defangValue('network', 'http://evil.test/x')).toBe('hxxp[://]evil[.]test/x')
    expect(defangValue('network', 'https://a.b')).toBe('hxxps[://]a[.]b')
    expect(defangValue('network', 'ftp://host.net/f')).toBe('fxp[://]host[.]net/f')
  })

  it('leaves a bare port or dotless hostname unchanged', () => {
    expect(defangValue('network', '8080')).toBe('8080')
    expect(defangValue('network', 'localhost')).toBe('localhost')
  })

  it('keeps the port but defangs the host dots for a host:port pair', () => {
    expect(defangValue('network', 'evil.com:8080')).toBe('evil[.]com:8080')
    // A dotted IPv4 with a port is not a strict quad (anchored regex) → host path.
    expect(defangValue('network', '45.9.148.99:443')).toBe('45[.]9[.]148[.]99:443')
  })

  it('never touches non-network categories (paths, pids, accounts stay intact)', () => {
    expect(defangValue('file', '/www/shell.php')).toBe('/www/shell.php')
    expect(defangValue('persistence', '/etc/cron.d/x')).toBe('/etc/cron.d/x')
    expect(defangValue('process', '1001')).toBe('1001')
    expect(defangValue('account', 'root')).toBe('root')
    expect(defangValue('other', 'anything.here')).toBe('anything.here')
  })

  it('neutralizes only the unambiguous locator shapes (URL / IPv4 / IPv4:port) under the other bucket', () => {
    // A live C2 locator can arrive keyed under an unrecognized name (beacon, c2,
    // referer, remote_addr, …) which routes to 'other'; the defanged copy must not
    // leak it. URL, bare IPv4, and IPv4:port are unambiguous regardless of key.
    expect(defangValue('other', 'http://c2.example/gate.php')).toBe(
      'hxxp[://]c2[.]example/gate[.]php',
    )
    expect(defangValue('other', '45.9.148.99')).toBe('45[.]9[.]148[.]99')
    expect(defangValue('other', '45.9.148.99:443')).toBe('45[.]9[.]148[.]99:443') // host defanged, :port kept
  })

  it('leaves ambiguous dotted/coloned catch-all values untouched (versions, timestamps, filenames, domain:port)', () => {
    // Under 'other' the ambiguous shapes are NOT bracketed — bracketing a version
    // or timestamp would be noise, and these are not auto-linked.
    expect(defangValue('other', '1.2.3')).toBe('1.2.3') // version, not a dotted quad
    expect(defangValue('other', '08:30:00')).toBe('08:30:00') // timestamp, not IPv6
    expect(defangValue('other', 'config.ini')).toBe('config.ini') // filename, not a domain
    expect(defangValue('other', 'evil.example.com')).toBe('evil.example.com') // bare domain: residual
    expect(defangValue('other', 'evil.com:8080')).toBe('evil.com:8080') // domain:port: residual (host not a quad)
    expect(defangValue('other', 'redis:6379')).toBe('redis:6379') // service:port, not IPv4:port
  })

  it('treats an out-of-range dotted quad as a host under network, but leaves it under file', () => {
    // 999.1.1.1 fails the octet<=255 check → not an IP, but still a dotted host
    // worth neutralizing when it appears as a network locator.
    expect(defangValue('network', '999.1.1.1')).toBe('999[.]1[.]1[.]1')
    expect(defangValue('file', '999.1.1.1')).toBe('999.1.1.1')
  })
})

describe('defangedCopyText', () => {
  it('rebuilds the handoff block with values defanged and the 【label】 format preserved', () => {
    const report = {
      groups: [
        { category: 'ip', label: 'IP 地址', items: [{ value: '45.9.148.99' }] },
        { category: 'file', label: '文件', items: [{ value: '/www/shell.php' }] },
      ],
    }
    expect(defangedCopyText(report)).toBe(
      '【IP 地址】\n45[.]9[.]148[.]99\n\n【文件】\n/www/shell.php',
    )
  })

  it('defangs every value within a multi-item network group', () => {
    const report = {
      groups: [
        {
          category: 'network',
          label: '网络',
          items: [{ value: 'evil.example.com' }, { value: '203.0.113.7' }],
        },
      ],
    }
    expect(defangedCopyText(report)).toBe('【网络】\nevil[.]example[.]com\n203[.]0[.]113[.]7')
  })
})
