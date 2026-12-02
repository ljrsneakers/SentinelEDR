import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { configureClient } from './client'
import {
  batchUpdateFindingAssignment,
  batchUpdateFindingStatus,
  cancelMFASetup,
  createFindingComment,
  blockIp,
  enqueueCommand,
  getThreatIntel,
  getAgent,
  getEvent,
  getSSHEventEvidence,
  getProcessEventEvidence,
  getNetworkEventEvidence,
  getFIMEventEvidence,
  getHoneypotEventEvidence,
  getWebShellEventEvidence,
  getWebLogEventEvidence,
  getPersistenceEventEvidence,
  getSSHResidencyEventEvidence,
  getCMSCoreIntegrityEventEvidence,
  getCMSDBAuditEventEvidence,
  getWordPressIntegrityEventEvidence,
  getEyouCMSIntegrityEventEvidence,
  getSecurityBaselineEventEvidence,
  getSiteIsolationEventEvidence,
  getPrivilegeSurfaceEventEvidence,
  getInventorySnapshotEventEvidence,
  getSite,
  getFinding,
  getFindingWorkload,
  getNotificationUnreadCount,
  getFindingAssignment,
  listAgents,
  listEvents,
  listSites,
  listFindingAssignees,
  listFindingComments,
  listFindingStatusHistory,
  listFindingAssignmentHistory,
  listNotifications,
  listAuditActivities,
  markNotificationRead,
  markNotificationsReadThrough,
  getNotificationPreferences,
  updateNotificationPreferences,
  testAIConnection,
  regenerateMFARecoveryCodes,
  revokeAgent,
  listAgentReleases,
  registerAgentRelease,
  listAgentUpgrades,
  enqueueAgentUpgrade,
  listMaintenanceReleases,
  registerMaintenanceRelease,
  listMaintenanceUpgrades,
  enqueueMaintenanceUpgrade,
  listAgentConfigs,
  registerAgentConfig,
  listAgentConfigJobs,
  enqueueAgentConfig,
  unblockIp,
  updateFindingAssignment,
  updateFindingStatus,
} from './resources'

describe('AI connection-test resource', () => {
  const fetchMock = vi.fn()

  beforeEach(() => {
    vi.stubGlobal('fetch', fetchMock)
    configureClient({ getToken: () => 'jwt-token', onUnauthorized: () => {} })
  })

  afterEach(() => {
    vi.unstubAllGlobals()
    fetchMock.mockReset()
  })

  it('posts only the saved version and accepts an abort signal', async () => {
    fetchMock.mockResolvedValueOnce(jsonResponse(200, { status: 'ok', tested_version: 9 }))
    const controller = new AbortController()

    await expect(testAIConnection(9, controller.signal)).resolves.toEqual({
      status: 'ok',
      tested_version: 9,
    })

    const [url, init] = fetchMock.mock.calls[0] as [string, RequestInit]
    expect(url).toContain('/api/v1/settings/ai/test')
    expect(init.method).toBe('POST')
    expect(init.signal).toBe(controller.signal)
    expect(JSON.parse(init.body as string)).toEqual({ expected_version: 9 })
    expect(init.body).not.toContain('api_key')
    expect(init.body).not.toContain('endpoint')
    expect(init.body).not.toContain('model')
    expect(init.body).not.toContain('prompt')
  })
})

describe('signed Agent upgrade resources', () => {
  const fetchMock = vi.fn()

  beforeEach(() => {
    vi.stubGlobal('fetch', fetchMock)
    configureClient({ getToken: () => null, onUnauthorized: () => {} })
  })

  afterEach(() => {
    vi.unstubAllGlobals()
    fetchMock.mockReset()
  })

  it('lists releases/jobs and submits only fixed manifest and identity fields', async () => {
    const manifest = {
      release_id: 'v2-linux-amd64',
      target_version: '2.0.0',
      architecture: 'amd64' as const,
      sha256: 'a'.repeat(64),
      size: 4096,
      signature: 'b'.repeat(86),
      created_at: '2026-08-25T08:00:00Z',
    }
    fetchMock
      .mockResolvedValueOnce(jsonResponse(200, { items: [], count: 0 }))
      .mockResolvedValueOnce(jsonResponse(200, { items: [], count: 0 }))
      .mockResolvedValueOnce(jsonResponse(201, manifest))
      .mockResolvedValueOnce(jsonResponse(201, { id: 'job-1', status: 'pending' }))

    await listAgentReleases()
    await listAgentUpgrades()
    await registerAgentRelease(manifest)
    await enqueueAgentUpgrade('agent-1', 'v2-linux-amd64')

    expect(fetchMock.mock.calls[0][0]).toContain('/api/v1/agent-releases')
    expect(fetchMock.mock.calls[1][0]).toContain('/api/v1/agent-upgrades')
    expect(JSON.parse((fetchMock.mock.calls[2][1] as RequestInit).body as string)).toEqual({
      release_id: 'v2-linux-amd64',
      target_version: '2.0.0',
      architecture: 'amd64',
      sha256: 'a'.repeat(64),
      size: 4096,
      signature: 'b'.repeat(86),
    })
    expect(JSON.parse((fetchMock.mock.calls[3][1] as RequestInit).body as string)).toEqual({
      agent_id: 'agent-1',
      release_id: 'v2-linux-amd64',
    })
  })
})

describe('fixed maintenance-tool upgrade resources', () => {
  const fetchMock = vi.fn()

  beforeEach(() => {
    vi.stubGlobal('fetch', fetchMock)
    configureClient({ getToken: () => null, onUnauthorized: () => {} })
  })

  afterEach(() => {
    vi.unstubAllGlobals()
    fetchMock.mockReset()
  })

  it('uses an independent rail and submits no path, URL or command authority', async () => {
    const manifest = {
      release_id: 'quarantinekeyctl-m4405a',
      target_version: 'm4.405a',
      tool: 'quarantinekeyctl' as const,
      architecture: 'amd64' as const,
      sha256: 'a'.repeat(64),
      size: 4096,
      signature: 'b'.repeat(86),
    }
    fetchMock
      .mockResolvedValueOnce(jsonResponse(200, { items: [], count: 0 }))
      .mockResolvedValueOnce(jsonResponse(200, { items: [], count: 0 }))
      .mockResolvedValueOnce(
        jsonResponse(201, { ...manifest, sha256: undefined, signature: undefined }),
      )
      .mockResolvedValueOnce(jsonResponse(201, { id: 'job-1', status: 'pending' }))

    await listMaintenanceReleases()
    await listMaintenanceUpgrades()
    await registerMaintenanceRelease(manifest)
    await enqueueMaintenanceUpgrade('agent-1', manifest.release_id)

    expect(fetchMock.mock.calls[0][0]).toContain('/api/v1/agent-maintenance-releases')
    expect(fetchMock.mock.calls[1][0]).toContain('/api/v1/agent-maintenance-upgrades')
    expect(JSON.parse((fetchMock.mock.calls[2][1] as RequestInit).body as string)).toEqual(manifest)
    const enqueueBody = (fetchMock.mock.calls[3][1] as RequestInit).body as string
    expect(JSON.parse(enqueueBody)).toEqual({
      agent_id: 'agent-1',
      release_id: manifest.release_id,
    })
    expect(enqueueBody).not.toMatch(/path|url|command/i)
  })
})

describe('signed Agent configuration resources', () => {
  const fetchMock = vi.fn()

  beforeEach(() => {
    vi.stubGlobal('fetch', fetchMock)
    configureClient({ getToken: () => null, onUnauthorized: () => {} })
  })

  afterEach(() => {
    vi.unstubAllGlobals()
    fetchMock.mockReset()
  })

  it('lists manifests/jobs and submits no YAML or local path fields', async () => {
    const manifest = {
      config_id: 'baseline-r2',
      revision: 2,
      sha256: 'a'.repeat(64),
      size: 2048,
      signature: 'b'.repeat(86),
      created_at: '2026-08-25T10:00:00Z',
    }
    fetchMock
      .mockResolvedValueOnce(jsonResponse(200, { items: [], count: 0 }))
      .mockResolvedValueOnce(jsonResponse(200, { items: [], count: 0 }))
      .mockResolvedValueOnce(jsonResponse(201, manifest))
      .mockResolvedValueOnce(jsonResponse(201, { id: 'job-2', status: 'pending' }))

    await listAgentConfigs()
    await listAgentConfigJobs()
    await registerAgentConfig(manifest)
    await enqueueAgentConfig('agent-1', 'baseline-r2')

    expect(fetchMock.mock.calls[0][0]).toContain('/api/v1/agent-configs')
    expect(fetchMock.mock.calls[1][0]).toContain('/api/v1/agent-config-jobs')
    expect(JSON.parse((fetchMock.mock.calls[2][1] as RequestInit).body as string)).toEqual({
      config_id: 'baseline-r2',
      revision: 2,
      sha256: 'a'.repeat(64),
      size: 2048,
      signature: 'b'.repeat(86),
    })
    expect(JSON.parse((fetchMock.mock.calls[3][1] as RequestInit).body as string)).toEqual({
      agent_id: 'agent-1',
      config_id: 'baseline-r2',
    })
  })
})

// Build a fetch mock returning a JSON body with a given status (mirrors client.spec).
function jsonResponse(status: number, body: unknown): Response {
  return new Response(body === undefined ? '' : JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  })
}

describe('command resources', () => {
  const fetchMock = vi.fn()

  beforeEach(() => {
    vi.stubGlobal('fetch', fetchMock)
    configureClient({ getToken: () => null, onUnauthorized: () => {} })
  })

  afterEach(() => {
    vi.unstubAllGlobals()
    fetchMock.mockReset()
  })

  it('enqueueCommand POSTs the raw body to /api/v1/commands', async () => {
    fetchMock.mockResolvedValueOnce(
      jsonResponse(201, {
        id: 'c1',
        agent_id: 'a1',
        action: 'block_ip',
        ip: '45.9.148.99',
        status: 'queued',
      }),
    )
    const res = await enqueueCommand({ agent_id: 'a1', action: 'block_ip', ip: '45.9.148.99' })
    const [url, init] = fetchMock.mock.calls[0] as [string, RequestInit]
    expect(url).toContain('/api/v1/commands')
    expect(init.method).toBe('POST')
    expect(res.status).toBe('queued')
  })

  it('blockIp forwards reason/ttl_sec and serializes a block_ip body', async () => {
    fetchMock.mockResolvedValueOnce(
      jsonResponse(201, {
        id: 'c2',
        agent_id: 'a1',
        action: 'block_ip',
        ip: '45.9.148.99',
        status: 'queued',
      }),
    )
    await blockIp('a1', '45.9.148.99', { reason: 'manual containment', ttlSec: 3600 })
    const init = fetchMock.mock.calls[0][1] as RequestInit
    expect(JSON.parse(init.body as string)).toEqual({
      agent_id: 'a1',
      action: 'block_ip',
      ip: '45.9.148.99',
      reason: 'manual containment',
      ttl_sec: 3600,
    })
  })

  it('unblockIp omits undefined reason/ttl from the wire body', async () => {
    fetchMock.mockResolvedValueOnce(
      jsonResponse(200, {
        id: '',
        agent_id: 'a1',
        action: 'unblock_ip',
        ip: '45.9.148.99',
        status: 'duplicate',
      }),
    )
    const res = await unblockIp('a1', '45.9.148.99')
    const init = fetchMock.mock.calls[0][1] as RequestInit
    // No reason/ttl_sec keys — JSON.stringify drops undefined, so the center sees them absent.
    expect(JSON.parse(init.body as string)).toEqual({
      agent_id: 'a1',
      action: 'unblock_ip',
      ip: '45.9.148.99',
    })
    expect(res.status).toBe('duplicate')
  })
})

describe('account MFA resources', () => {
  const fetchMock = vi.fn()

  beforeEach(() => {
    vi.stubGlobal('fetch', fetchMock)
    configureClient({ getToken: () => 'access-token', onUnauthorized: () => {} })
  })

  afterEach(() => {
    vi.unstubAllGlobals()
    fetchMock.mockReset()
  })

  it('cancels pending enrollment with an authenticated bodyless DELETE', async () => {
    fetchMock.mockResolvedValueOnce(new Response(null, { status: 204 }))

    await cancelMFASetup()

    expect(fetchMock).toHaveBeenCalledTimes(1)
    const [url, init] = fetchMock.mock.calls[0] as [string, RequestInit]
    expect(url).toContain('/api/v1/account/mfa/totp/setup')
    expect(init.method).toBe('DELETE')
    expect(init.body).toBeUndefined()
    expect(new Headers(init.headers).get('Authorization')).toBe('Bearer access-token')
    expect(new Headers(init.headers).has('Content-Type')).toBe(false)
  })

  it('regenerates recovery codes with the current password and a live TOTP', async () => {
    fetchMock.mockResolvedValueOnce(
      jsonResponse(200, {
        recovery_codes: ['AAAA-BBBB-CCCC-DDDD'],
        auth_version: 4,
      }),
    )

    const result = await regenerateMFARecoveryCodes({
      current_password: 'Current123!',
      code: '123456',
    })

    const [url, init] = fetchMock.mock.calls[0] as [string, RequestInit]
    expect(url).toContain('/api/v1/account/mfa/recovery-codes/regenerate')
    expect(init.method).toBe('POST')
    expect(JSON.parse(init.body as string)).toEqual({
      current_password: 'Current123!',
      code: '123456',
    })
    expect(result.auth_version).toBe(4)
  })
})

describe('asset & threat-intel resources', () => {
  const fetchMock = vi.fn()

  beforeEach(() => {
    vi.stubGlobal('fetch', fetchMock)
    configureClient({ getToken: () => null, onUnauthorized: () => {} })
  })

  afterEach(() => {
    vi.unstubAllGlobals()
    fetchMock.mockReset()
  })

  it('getThreatIntel coerces null categories/sources to empty containers', async () => {
    // A Go nil slice/map marshals to JSON null; the binding must normalize both so
    // a template reading `.categories.length` / `.sources` never throws on null.
    fetchMock.mockResolvedValueOnce(
      jsonResponse(200, { ip: '45.9.148.99', score: 80, categories: null, sources: null }),
    )
    const ti = await getThreatIntel('45.9.148.99')
    expect(ti.categories).toEqual([])
    expect(ti.sources).toEqual({})
    // The ip is path-encoded into the URL.
    expect(fetchMock.mock.calls[0][0]).toContain('/api/v1/threat-intel/45.9.148.99')
  })

  it('getThreatIntel leaves populated categories/sources untouched', async () => {
    fetchMock.mockResolvedValueOnce(
      jsonResponse(200, {
        ip: '45.9.148.99',
        score: 90,
        categories: ['botnet', 'scanner'],
        sources: { abuseipdb: 90 },
      }),
    )
    const ti = await getThreatIntel('45.9.148.99')
    expect(ti.categories).toEqual(['botnet', 'scanner'])
    expect(ti.sources).toEqual({ abuseipdb: 90 })
  })

  it('listAgents threads server_id into the query string', async () => {
    fetchMock.mockResolvedValueOnce(
      jsonResponse(200, { items: [], count: 0, limit: 200, offset: 0 }),
    )
    await listAgents({ server_id: 'srv-1', limit: 200 })
    const url = fetchMock.mock.calls[0][0] as string
    expect(url).toContain('server_id=srv-1')
    expect(url).toContain('limit=200')
  })

  it('listAgents threads the paired keyset cursor into the query string', async () => {
    fetchMock.mockResolvedValueOnce(jsonResponse(200, { items: [], count: 0, limit: 25 }))
    await listAgents({ before: '2026-08-18T08:00:00Z', before_id: 'agent-2', limit: 25 })
    const url = fetchMock.mock.calls[0][0] as string
    expect(url).toContain('before=2026-08-18T08%3A00%3A00Z')
    expect(url).toContain('before_id=agent-2')
    expect(url).not.toContain('offset=')
  })

  it('listAgents omits server_id when not scoped to a server', async () => {
    fetchMock.mockResolvedValueOnce(
      jsonResponse(200, { items: [], count: 0, limit: 50, offset: 0 }),
    )
    await listAgents({})
    const url = fetchMock.mock.calls[0][0] as string
    expect(url).not.toContain('server_id=')
  })

  it('getAgent reads the encoded identity path', async () => {
    fetchMock.mockResolvedValueOnce(
      jsonResponse(200, {
        id: 'agent/id',
        server_id: 'server-1',
        status: 'online',
        lifecycle_version: 1,
        created_at: '2026-08-22T09:00:00Z',
      }),
    )
    await getAgent('agent/id')
    expect(fetchMock.mock.calls[0][0]).toContain('/api/v1/agents/agent%2Fid')
    expect((fetchMock.mock.calls[0][1] as RequestInit).method).toBe('GET')
  })

  it('listSites carries parent lineage and the paired keyset cursor', async () => {
    fetchMock.mockResolvedValueOnce(jsonResponse(200, { items: [], count: 0, limit: 25 }))
    await listSites({
      server_id: 'server-1',
      limit: 25,
      before: '2026-08-22T08:00:00Z',
      before_id: 'site-2',
    })
    const url = fetchMock.mock.calls[0][0] as string
    expect(url).toContain('/api/v1/sites?')
    expect(url).toContain('server_id=server-1')
    expect(url).toContain('before=2026-08-22T08%3A00%3A00Z')
    expect(url).toContain('before_id=site-2')
    expect(url).not.toContain('offset=')
  })

  it('getSite reads the encoded site identity path', async () => {
    fetchMock.mockResolvedValueOnce(
      jsonResponse(200, {
        id: 'site/id',
        server_id: 'server-1',
        hostname: 'web-01',
        domain: 'example.com',
        doc_root: '/srv/www/example',
        created_at: '2026-08-22T08:00:00Z',
      }),
    )
    await getSite('site/id')
    expect(fetchMock.mock.calls[0][0]).toContain('/api/v1/sites/site%2Fid')
    expect((fetchMock.mock.calls[0][1] as RequestInit).method).toBe('GET')
  })

  it('listEvents carries evidence filters and the paired bigint cursor', async () => {
    fetchMock.mockResolvedValueOnce(jsonResponse(200, { items: [], count: 0, limit: 25 }))
    await listEvents({
      server_id: 'server-1',
      site_id: 'site-1',
      type: 'process',
      from: '2026-08-22T08:00:00Z',
      until: '2026-08-22T09:00:00Z',
      limit: 25,
      before: '2026-08-22T08:30:00Z',
      before_id: '42',
    })
    const url = fetchMock.mock.calls[0][0] as string
    expect(url).toContain('/api/v1/events?')
    expect(url).toContain('server_id=server-1')
    expect(url).toContain('site_id=site-1')
    expect(url).toContain('type=process')
    expect(url).toContain('before_id=42')
  })

  it('getEvent binds the encoded bigint and exact partition timestamp', async () => {
    fetchMock.mockResolvedValueOnce(jsonResponse(200, { id: '42' }))
    await getEvent('42/unsafe', '2026-08-22T09:00:00.123Z')
    const url = fetchMock.mock.calls[0][0] as string
    expect(url).toContain('/api/v1/events/42%2Funsafe?')
    expect(url).toContain('at=2026-08-22T09%3A00%3A00.123Z')
  })

  it('getSSHEventEvidence binds the same full partition identity to the typed route', async () => {
    fetchMock.mockResolvedValueOnce(
      jsonResponse(200, {
        event_id: '42',
        created_at: '2026-08-22T09:00:00.123Z',
        kind: 'accepted_login',
        source_ip: '45.9.148.99',
        method: 'publickey',
        source_port: 55222,
      }),
    )
    await getSSHEventEvidence('42/unsafe', '2026-08-22T09:00:00.123Z')
    const url = fetchMock.mock.calls[0][0] as string
    expect(url).toContain('/api/v1/events/42%2Funsafe/ssh?')
    expect(url).toContain('at=2026-08-22T09%3A00%3A00.123Z')
  })

  it('getProcessEventEvidence binds the same full partition identity to the typed route', async () => {
    fetchMock.mockResolvedValueOnce(
      jsonResponse(200, {
        event_id: '42',
        created_at: '2026-08-22T09:00:00.123Z',
        rule: 'miner',
        attack_type: 'cryptominer',
        pid: 4242,
      }),
    )
    await getProcessEventEvidence('42/unsafe', '2026-08-22T09:00:00.123Z')
    const url = fetchMock.mock.calls[0][0] as string
    expect(url).toContain('/api/v1/events/42%2Funsafe/process?')
    expect(url).toContain('at=2026-08-22T09%3A00%3A00.123Z')
  })

  it('getNetworkEventEvidence binds the same full partition identity to the typed route', async () => {
    fetchMock.mockResolvedValueOnce(
      jsonResponse(200, {
        event_id: '42',
        created_at: '2026-08-22T09:00:00.123Z',
        kind: 'outbound_connection',
        rule: 'c2_port',
      }),
    )
    await getNetworkEventEvidence('42/unsafe', '2026-08-22T09:00:00.123Z')
    const url = fetchMock.mock.calls[0][0] as string
    expect(url).toContain('/api/v1/events/42%2Funsafe/network?')
    expect(url).toContain('at=2026-08-22T09%3A00%3A00.123Z')
  })

  it('getFIMEventEvidence binds the same full partition identity to the typed route', async () => {
    fetchMock.mockResolvedValueOnce(
      jsonResponse(200, {
        event_id: '42',
        created_at: '2026-08-22T09:00:00.123Z',
        kind: 'baseline',
        file_count: 0,
      }),
    )
    await getFIMEventEvidence('42/unsafe', '2026-08-22T09:00:00.123Z')
    const url = fetchMock.mock.calls[0][0] as string
    expect(url).toContain('/api/v1/events/42%2Funsafe/fim?')
    expect(url).toContain('at=2026-08-22T09%3A00%3A00.123Z')
  })

  it('getHoneypotEventEvidence binds the same full partition identity to the typed route', async () => {
    fetchMock.mockResolvedValueOnce(
      jsonResponse(200, {
        event_id: '42',
        created_at: '2026-08-23T09:00:00.123Z',
        kind: 'baseline',
        decoy_count: 0,
      }),
    )
    await getHoneypotEventEvidence('42/unsafe', '2026-08-23T09:00:00.123Z')
    const url = fetchMock.mock.calls[0][0] as string
    expect(url).toContain('/api/v1/events/42%2Funsafe/honeypot?')
    expect(url).toContain('at=2026-08-23T09%3A00%3A00.123Z')
  })

  it('getWebShellEventEvidence binds the same full partition identity to the typed route', async () => {
    fetchMock.mockResolvedValueOnce(
      jsonResponse(200, {
        event_id: '42',
        created_at: '2026-08-23T15:00:00.123Z',
        kind: 'signature',
        attack_type: 'php_webshell',
        rule_ids: ['eval_user_input'],
      }),
    )
    await getWebShellEventEvidence('42/unsafe', '2026-08-23T15:00:00.123Z')
    const url = fetchMock.mock.calls[0][0] as string
    expect(url).toContain('/api/v1/events/42%2Funsafe/webshell?')
    expect(url).toContain('at=2026-08-23T15%3A00%3A00.123Z')
  })

  it('getWebLogEventEvidence binds the same full partition identity to the typed route', async () => {
    fetchMock.mockResolvedValueOnce(jsonResponse(200, { event_id: '42', attack_type: 'sqli' }))
    await getWebLogEventEvidence('42/unsafe', '2026-08-23T16:00:00.123Z')
    const url = fetchMock.mock.calls[0][0] as string
    expect(url).toContain('/api/v1/events/42%2Funsafe/weblog?')
    expect(url).toContain('at=2026-08-23T16%3A00%3A00.123Z')
  })

  it('getPersistenceEventEvidence binds the same full partition identity to the typed route', async () => {
    fetchMock.mockResolvedValueOnce(jsonResponse(200, { event_id: '42', rule: 'cron_command' }))
    await getPersistenceEventEvidence('42/unsafe', '2026-08-23T17:00:00.123Z')
    const url = fetchMock.mock.calls[0][0] as string
    expect(url).toContain('/api/v1/events/42%2Funsafe/persistence?')
    expect(url).toContain('at=2026-08-23T17%3A00%3A00.123Z')
  })

  it('getSSHResidencyEventEvidence binds the same full partition identity to the typed route', async () => {
    fetchMock.mockResolvedValueOnce(
      jsonResponse(200, { event_id: '42', rule: 'ssh_forced_command_shell' }),
    )
    await getSSHResidencyEventEvidence('42/unsafe', '2026-08-24T01:00:00.123Z')
    const url = fetchMock.mock.calls[0][0] as string
    expect(url).toContain('/api/v1/events/42%2Funsafe/ssh-residency?')
    expect(url).toContain('at=2026-08-24T01%3A00%3A00.123Z')
  })

  it('getCMSCoreIntegrityEventEvidence binds the same full partition identity to the typed route', async () => {
    fetchMock.mockResolvedValueOnce(
      jsonResponse(200, { event_id: '42', product: 'wordpress', issue: 'modified' }),
    )
    await getCMSCoreIntegrityEventEvidence('42/unsafe', '2026-08-24T02:00:00.123Z')
    const url = fetchMock.mock.calls[0][0] as string
    expect(url).toContain('/api/v1/events/42%2Funsafe/cms-core?')
    expect(url).toContain('at=2026-08-24T02%3A00%3A00.123Z')
  })

  it('getCMSDBAuditEventEvidence binds the same full partition identity to the typed route', async () => {
    fetchMock.mockResolvedValueOnce(
      jsonResponse(200, { event_id: '42', kind: 'account', classification: 'observed' }),
    )
    await getCMSDBAuditEventEvidence('42/unsafe', '2026-08-24T03:00:00.123Z')
    const url = fetchMock.mock.calls[0][0] as string
    expect(url).toContain('/api/v1/events/42%2Funsafe/cms-db-audit?')
    expect(url).toContain('at=2026-08-24T03%3A00%3A00.123Z')
  })

  it('getWordPressIntegrityEventEvidence binds the same full partition identity to the typed route', async () => {
    fetchMock.mockResolvedValueOnce(jsonResponse(200, { event_id: '42/unsafe' }))
    await getWordPressIntegrityEventEvidence('42/unsafe', '2026-08-24T04:00:00.123Z')
    const url = fetchMock.mock.calls[0][0] as string
    expect(url).toContain('/api/v1/events/42%2Funsafe/wordpress-integrity?')
    expect(url).toContain('at=2026-08-24T04%3A00%3A00.123Z')
  })

  it('getEyouCMSIntegrityEventEvidence binds the same full partition identity to the typed route', async () => {
    fetchMock.mockResolvedValueOnce(jsonResponse(200, { event_id: '42/unsafe' }))
    await getEyouCMSIntegrityEventEvidence('42/unsafe', '2026-08-24T05:00:00.123Z')
    const url = fetchMock.mock.calls[0][0] as string
    expect(url).toContain('/api/v1/events/42%2Funsafe/eyoucms-integrity?')
    expect(url).toContain('at=2026-08-24T05%3A00%3A00.123Z')
  })

  it('getSecurityBaselineEventEvidence binds the same full partition identity to the typed route', async () => {
    fetchMock.mockResolvedValueOnce(jsonResponse(200, { event_id: '42/unsafe' }))
    await getSecurityBaselineEventEvidence('42/unsafe', '2026-08-24T06:00:00.123Z')
    const url = fetchMock.mock.calls[0][0] as string
    expect(url).toContain('/api/v1/events/42%2Funsafe/security-baseline?')
    expect(url).toContain('at=2026-08-24T06%3A00%3A00.123Z')
  })

  it('getSiteIsolationEventEvidence binds the same full partition identity to the typed route', async () => {
    fetchMock.mockResolvedValueOnce(jsonResponse(200, { event_id: '42/unsafe' }))
    await getSiteIsolationEventEvidence('42/unsafe', '2026-08-24T07:00:00.123Z')
    const url = fetchMock.mock.calls[0][0] as string
    expect(url).toContain('/api/v1/events/42%2Funsafe/site-isolation?')
    expect(url).toContain('at=2026-08-24T07%3A00%3A00.123Z')
  })

  it('getPrivilegeSurfaceEventEvidence binds the same full partition identity to the typed route', async () => {
    fetchMock.mockResolvedValueOnce(jsonResponse(200, { event_id: '42/unsafe' }))
    await getPrivilegeSurfaceEventEvidence('42/unsafe', '2026-08-24T08:00:00.123Z')
    const url = fetchMock.mock.calls[0][0] as string
    expect(url).toContain('/api/v1/events/42%2Funsafe/privilege-surface?')
    expect(url).toContain('at=2026-08-24T08%3A00%3A00.123Z')
  })

  it('getInventorySnapshotEventEvidence binds the same full partition identity to the typed route', async () => {
    fetchMock.mockResolvedValueOnce(jsonResponse(200, { event_id: '42/unsafe' }))
    await getInventorySnapshotEventEvidence('42/unsafe', '2026-08-24T09:00:00.123Z')
    const url = fetchMock.mock.calls[0][0] as string
    expect(url).toContain('/api/v1/events/42%2Funsafe/inventory-snapshot?')
    expect(url).toContain('at=2026-08-24T09%3A00%3A00.123Z')
  })

  it('revokeAgent posts the exact lifecycle CAS to the encoded identity path', async () => {
    const id = '30000000-0000-4000-8000-000000000001'
    fetchMock.mockResolvedValueOnce(
      jsonResponse(200, {
        id,
        server_id: '40000000-0000-4000-8000-000000000001',
        status: 'revoked',
        lifecycle_version: 4,
        revoked_at: '2026-08-22T09:00:00Z',
      }),
    )
    await revokeAgent(id, 3)
    expect(fetchMock.mock.calls[0][0]).toContain(`/api/v1/agents/${id}/revoke`)
    const init = fetchMock.mock.calls[0][1] as RequestInit
    expect(init.method).toBe('POST')
    expect(JSON.parse(String(init.body))).toEqual({ expected_lifecycle_version: 3 })
  })
})

describe('finding resources', () => {
  const fetchMock = vi.fn()

  beforeEach(() => {
    vi.stubGlobal('fetch', fetchMock)
    configureClient({ getToken: () => null, onUnauthorized: () => {} })
  })

  afterEach(() => {
    vi.unstubAllGlobals()
    fetchMock.mockReset()
  })

  it('getFinding reads the stable encoded identity path', async () => {
    const id = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'
    fetchMock.mockResolvedValueOnce(jsonResponse(200, { id, title: 'finding' }))
    const result = await getFinding(id)
    expect(fetchMock.mock.calls[0][0]).toContain(`/api/v1/findings/${id}`)
    expect(result.id).toBe(id)
  })

  it('getFindingWorkload reads the JWT-scoped exact queue counters', async () => {
    fetchMock.mockResolvedValueOnce(jsonResponse(200, { my_active: 17, unassigned_active: 23 }))
    const result = await getFindingWorkload()
    const url = fetchMock.mock.calls[0][0] as string
    expect(url).toContain('/api/v1/findings/workload')
    expect(result).toEqual({ my_active: 17, unassigned_active: 23 })
  })

  it('uses bounded notification cursors and the idempotent read route', async () => {
    fetchMock
      .mockResolvedValueOnce(jsonResponse(200, { items: [], count: 0, limit: 25 }))
      .mockResolvedValueOnce(
        jsonResponse(200, {
          id: '7',
          kind: 'assigned',
          finding_id: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
          created_at: '2026-08-21T12:00:00Z',
          read_at: '2026-08-21T12:01:00Z',
        }),
      )
      .mockResolvedValueOnce(jsonResponse(200, { through_id: '7', marked: '1' }))
    await listNotifications({ limit: 25, before_id: '8' })
    await markNotificationRead('7')
    await markNotificationsReadThrough('7')
    expect(fetchMock.mock.calls[0][0]).toContain('/api/v1/notifications?limit=25&before_id=8')
    expect(fetchMock.mock.calls[1][0]).toContain('/api/v1/notifications/7/read')
    expect((fetchMock.mock.calls[1][1] as RequestInit).method).toBe('PUT')
    expect(fetchMock.mock.calls[2][0]).toContain('/api/v1/notifications/read-through')
    expect((fetchMock.mock.calls[2][1] as RequestInit).body).toBe('{"through_id":"7"}')
  })

  it('reads the exact JWT-scoped notification unread count', async () => {
    fetchMock.mockResolvedValueOnce(jsonResponse(200, { unread: 100 }))
    const result = await getNotificationUnreadCount()
    expect(fetchMock.mock.calls[0][0]).toContain('/api/v1/notifications/unread-count')
    expect(result).toEqual({ unread: 100 })
  })

  it('reads and updates only the two optional notification preferences', async () => {
    fetchMock
      .mockResolvedValueOnce(
        jsonResponse(200, {
          assigned: true,
          status_changed: true,
          comment_added: false,
          version: 2,
        }),
      )
      .mockResolvedValueOnce(
        jsonResponse(200, {
          assigned: true,
          status_changed: false,
          comment_added: false,
          version: 3,
        }),
      )
    await getNotificationPreferences()
    await updateNotificationPreferences({
      status_changed: false,
      comment_added: false,
      expected_version: 2,
    })
    expect(fetchMock.mock.calls[0][0]).toContain('/api/v1/notifications/preferences')
    const init = fetchMock.mock.calls[1][1] as RequestInit
    expect(init.method).toBe('PUT')
    expect(JSON.parse(init.body as string)).toEqual({
      status_changed: false,
      comment_added: false,
      expected_version: 2,
    })
    expect(init.body).not.toContain('assigned')
  })

  it('reads committed audit activity through fixed singleton filters', async () => {
    fetchMock.mockResolvedValueOnce(jsonResponse(200, { items: [], count: 0, limit: 25 }))
    await listAuditActivities({
      limit: 25,
      before_id: '42',
      target_type: 'finding',
      action: 'finding.status_changed',
      actor: 'system',
    })
    expect(fetchMock.mock.calls[0][0]).toContain(
      '/api/v1/audit-activities?limit=25&before_id=42&target_type=finding&action=finding.status_changed&actor=system',
    )
  })
})

describe('finding triage resources', () => {
  const fetchMock = vi.fn()

  beforeEach(() => {
    vi.stubGlobal('fetch', fetchMock)
    configureClient({ getToken: () => 'token', onUnauthorized: () => {} })
  })

  afterEach(() => {
    vi.unstubAllGlobals()
    fetchMock.mockReset()
  })

  it('PATCHes the requested status together with the optimistic version', async () => {
    fetchMock.mockResolvedValueOnce(
      jsonResponse(200, {
        id: 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa',
        status: 'contained',
        version: 3,
      }),
    )
    const result = await updateFindingStatus('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', 'contained', 2)
    const [url, init] = fetchMock.mock.calls[0] as [string, RequestInit]
    expect(url).toContain('/api/v1/findings/aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa/status')
    expect(init.method).toBe('PATCH')
    expect(JSON.parse(init.body as string)).toEqual({ status: 'contained', expected_version: 2 })
    expect(result.version).toBe(3)
  })

  it('pages one finding status history with an opaque decimal audit cursor', async () => {
    fetchMock.mockResolvedValueOnce(jsonResponse(200, { items: [], count: 0, limit: 10 }))
    await listFindingStatusHistory('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', {
      limit: 10,
      before_id: '9007199254740993',
    })
    const [url, init] = fetchMock.mock.calls[0] as [string, RequestInit]
    expect(url).toContain(
      '/api/v1/findings/aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa/history?limit=10&before_id=9007199254740993',
    )
    expect(init.method).toBe('GET')
  })

  it('pages one finding assignment history with an opaque decimal audit cursor', async () => {
    fetchMock.mockResolvedValueOnce(jsonResponse(200, { items: [], count: 0, limit: 10 }))
    await listFindingAssignmentHistory('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', {
      limit: 10,
      before_id: '9007199254740994',
    })
    const [url, init] = fetchMock.mock.calls[0] as [string, RequestInit]
    expect(url).toContain(
      '/api/v1/findings/aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa/assignment/history?limit=10&before_id=9007199254740994',
    )
    expect(init.method).toBe('GET')
  })

  it('reads the current assignment and bounded assignee directory', async () => {
    fetchMock
      .mockResolvedValueOnce(
        jsonResponse(200, {
          finding_id: 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa',
          assignee_active: false,
          assignment_version: 1,
        }),
      )
      .mockResolvedValueOnce(jsonResponse(200, { items: [], count: 0 }))
    await getFindingAssignment('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa')
    await listFindingAssignees()
    expect(fetchMock.mock.calls[0][0]).toContain(
      '/api/v1/findings/aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa/assignment',
    )
    expect(fetchMock.mock.calls[1][0]).toContain('/api/v1/findings/assignees')
  })

  it('PATCHes nullable assignee identity with the independent CAS version', async () => {
    fetchMock.mockResolvedValueOnce(
      jsonResponse(200, {
        finding_id: 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa',
        assignee_active: false,
        assignment_version: 2,
      }),
    )
    await updateFindingAssignment('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', null, 1)
    const [url, init] = fetchMock.mock.calls[0] as [string, RequestInit]
    expect(url).toContain('/api/v1/findings/aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa/assignment')
    expect(init.method).toBe('PATCH')
    expect(JSON.parse(init.body as string)).toEqual({
      assignee_user_id: null,
      expected_assignment_version: 1,
    })
  })

  it('lists and appends finding comments with a stable request UUID', async () => {
    fetchMock
      .mockResolvedValueOnce(jsonResponse(200, { items: [], count: 0, limit: 25 }))
      .mockResolvedValueOnce(
        jsonResponse(201, {
          comment_id: '1',
          request_id: '60000000-0000-4000-8000-000000000001',
          finding_id: 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa',
          actor_user_id: '40000000-0000-4000-8000-000000000001',
          actor_username: 'alice',
          body: '正在核查',
          created_at: '2026-08-21T08:00:00Z',
        }),
      )
    await listFindingComments('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', {
      limit: 25,
      before_id: '9',
    })
    await createFindingComment(
      'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa',
      '60000000-0000-4000-8000-000000000001',
      '正在核查',
    )
    expect(fetchMock.mock.calls[0][0]).toContain(
      '/api/v1/findings/aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa/comments?limit=25&before_id=9',
    )
    const [, init] = fetchMock.mock.calls[1] as [string, RequestInit]
    expect(init.method).toBe('POST')
    expect(JSON.parse(init.body as string)).toEqual({
      request_id: '60000000-0000-4000-8000-000000000001',
      body: '正在核查',
    })
  })

  it('submits an atomic finding status batch with per-row versions', async () => {
    fetchMock.mockResolvedValueOnce(jsonResponse(200, { items: [], count: 0 }))
    await batchUpdateFindingStatus('resolved', [
      { id: 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', expected_version: 2 },
    ])
    const [url, init] = fetchMock.mock.calls[0] as [string, RequestInit]
    expect(url).toContain('/api/v1/findings/status/batch')
    expect(init.method).toBe('PATCH')
    expect(JSON.parse(init.body as string)).toEqual({
      status: 'resolved',
      items: [{ id: 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', expected_version: 2 }],
    })
  })

  it('submits an atomic finding assignment batch with independent versions', async () => {
    fetchMock.mockResolvedValueOnce(jsonResponse(200, { items: [], count: 0 }))
    await batchUpdateFindingAssignment('40000000-0000-4000-8000-000000000002', [
      { id: 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', expected_assignment_version: 3 },
    ])
    const [url, init] = fetchMock.mock.calls[0] as [string, RequestInit]
    expect(url).toContain('/api/v1/findings/assignment/batch')
    expect(init.method).toBe('PATCH')
    expect(JSON.parse(init.body as string)).toEqual({
      assignee_user_id: '40000000-0000-4000-8000-000000000002',
      items: [
        {
          id: 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa',
          expected_assignment_version: 3,
        },
      ],
    })
  })
})
