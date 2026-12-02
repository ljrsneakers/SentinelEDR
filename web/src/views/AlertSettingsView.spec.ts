import { beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import AlertSettingsView from './AlertSettingsView.vue'
import {
  ApiError,
  createAlertChannelTest,
  createAlertDeliveryRetry,
  getAlertChannelTest,
  getAlertDeliveryRetry,
  getAlertChannelCredentials,
  listAlertDeliveryHistory,
  listAlertChannelPolicies,
  upsertAlertChannelPolicy,
  updateAlertChannelCredentials,
} from '@/api'
import type {
  AlertChannelPolicy,
  AlertChannelPolicyList,
  AlertChannelTest,
  AlertDeliveryHistoryList,
  AlertDeliveryRetry,
} from '@/api'

vi.mock('@/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/api')>()
  return {
    ...actual,
    listAlertChannelPolicies: vi.fn(),
    upsertAlertChannelPolicy: vi.fn(),
    createAlertChannelTest: vi.fn(),
    createAlertDeliveryRetry: vi.fn(),
    getAlertChannelTest: vi.fn(),
    getAlertDeliveryRetry: vi.fn(),
    getAlertChannelCredentials: vi.fn(),
    updateAlertChannelCredentials: vi.fn(),
    listAlertDeliveryHistory: vi.fn(),
  }
})

let authState: { role: string }
vi.mock('@/stores/auth', () => ({ useAuthStore: () => authState }))

const listMock = vi.mocked(listAlertChannelPolicies)
const upsertMock = vi.mocked(upsertAlertChannelPolicy)
const createTestMock = vi.mocked(createAlertChannelTest)
const createRetryMock = vi.mocked(createAlertDeliveryRetry)
const getTestMock = vi.mocked(getAlertChannelTest)
const getRetryMock = vi.mocked(getAlertDeliveryRetry)
const deliveryHistoryMock = vi.mocked(listAlertDeliveryHistory)
const getCredentialsMock = vi.mocked(getAlertChannelCredentials)
const updateCredentialsMock = vi.mocked(updateAlertChannelCredentials)

function policy(over: Partial<AlertChannelPolicy> = {}): AlertChannelPolicy {
  return {
    id: 'policy-12345678',
    name: '安全值班群',
    kind: 'telegram',
    min_severity: 'high',
    enabled: true,
    version: 1,
    created_at: '2026-08-11T08:00:00Z',
    updated_at: '2026-08-11T09:00:00Z',
    ...over,
  }
}

function list(items: AlertChannelPolicy[]): AlertChannelPolicyList {
  return { items, count: items.length }
}

function channelTest(over: Partial<AlertChannelTest> = {}): AlertChannelTest {
  return {
    request_id: '33333333-3333-4333-8333-333333333333',
    kind: 'telegram',
    tested_version: 1,
    status: 'succeeded',
    requested_at: '2026-08-26T08:00:00Z',
    claimed_at: '2026-08-26T08:00:01Z',
    completed_at: '2026-08-26T08:00:02Z',
    ...over,
  }
}

function deliveryList(over: Partial<AlertDeliveryHistoryList> = {}): AlertDeliveryHistoryList {
  return {
    items: [],
    count: 0,
    limit: 10,
    contract: {
      accepted_evidence: 'upstream_acceptance',
      delivery_receipt: 'unsupported',
      unknown_retry: 'manual_confirmation_only',
    },
    ...over,
  }
}

function deliveryRetry(over: Partial<AlertDeliveryRetry> = {}): AlertDeliveryRetry {
  return {
    request_id: '44444444-4444-4444-8444-444444444444',
    source_attempt_id: '22222222-2222-4222-8222-222222222222',
    attempt_id: '44444444-4444-4444-8444-444444444444',
    kind: 'telegram',
    status: 'accepted',
    requested_at: '2026-08-26T08:05:00Z',
    claimed_at: '2026-08-26T08:05:01Z',
    completed_at: '2026-08-26T08:05:02Z',
    ...over,
  }
}

describe('AlertSettingsView', () => {
  beforeEach(() => {
    authState = { role: 'admin' }
    listMock.mockReset()
    upsertMock.mockReset()
    createTestMock.mockReset()
    createRetryMock.mockReset()
    getTestMock.mockReset()
    getRetryMock.mockReset()
    deliveryHistoryMock.mockReset()
    getCredentialsMock.mockReset()
    updateCredentialsMock.mockReset()
    deliveryHistoryMock.mockResolvedValue(deliveryList())
    getCredentialsMock.mockResolvedValue({
      kind: 'telegram',
      mode: 'environment',
      has_saved_credentials: false,
      version: 1,
      updated_at: '2026-08-11T09:00:00Z',
    })
  })

  it('loads the tenant policy and renders its operational state', async () => {
    listMock.mockResolvedValueOnce(list([policy()]))
    const w = mount(AlertSettingsView)
    await flushPromises()

    expect(listMock).toHaveBeenCalledTimes(1)
    expect(w.text()).toContain('路由已启用')
    expect(w.text()).toContain('ACTIVE')
    expect((w.get('#policy-name').element as HTMLInputElement).value).toBe('安全值班群')
    expect(
      (w.get('.severity-option input[value="high"]').element as HTMLInputElement).checked,
    ).toBe(true)
    expect(w.text()).toContain('Worker 环境变量')
  })

  it('shows credential-free production delivery history and links to the finding', async () => {
    listMock.mockResolvedValueOnce(list([policy()]))
    deliveryHistoryMock.mockResolvedValueOnce(
      deliveryList({
        items: [
          {
            id: '22222222-2222-4222-8222-222222222222',
            finding_id: '33333333-3333-4333-8333-333333333333',
            kind: 'telegram',
            status: 'unknown',
            attempted_at: '2026-08-26T08:00:00Z',
            retry_available: false,
          },
        ],
        count: 1,
      }),
    )
    const w = mount(AlertSettingsView)
    await flushPromises()

    expect(deliveryHistoryMock).toHaveBeenCalledWith({
      kind: 'telegram',
      limit: 10,
      before: undefined,
      before_id: undefined,
    })
    expect(w.text()).toContain('结果无法确认')
    expect(w.text()).toContain('系统不会据此自动重发')
    expect(w.get('.delivery-row').attributes('href')).toBe(
      '/findings/33333333-3333-4333-8333-333333333333',
    )
    expect(w.text()).not.toContain('第三方响应正文')
  })

  it('requires an explicit duplicate-risk step before queuing one manual retry', async () => {
    listMock.mockResolvedValueOnce(list([policy()]))
    deliveryHistoryMock.mockResolvedValue(
      deliveryList({
        items: [
          {
            id: '22222222-2222-4222-8222-222222222222',
            finding_id: '33333333-3333-4333-8333-333333333333',
            kind: 'telegram',
            status: 'unknown',
            attempted_at: '2026-08-26T08:00:00Z',
            retry_available: true,
            retry_payload_until: '2026-09-02T08:00:00Z',
          },
        ],
        count: 1,
      }),
    )
    createRetryMock.mockResolvedValueOnce(deliveryRetry())
    vi.spyOn(globalThis.crypto, 'randomUUID').mockReturnValue(
      '44444444-4444-4444-8444-444444444444',
    )
    const w = mount(AlertSettingsView)
    await flushPromises()

    await w.get('.delivery-retry-button').trigger('click')
    expect(createRetryMock).not.toHaveBeenCalled()
    expect(w.text()).toContain('可能造成重复告警')

    await w.get('.delivery-retry-confirm .btn-danger-soft').trigger('click')
    await flushPromises()
    expect(createRetryMock).toHaveBeenCalledWith(
      '22222222-2222-4222-8222-222222222222',
      '44444444-4444-4444-8444-444444444444',
    )
    expect(w.text()).toContain('这一次新尝试已被上游接口接受')
  })

  it('discards a late history response when the operator switches channels', async () => {
    let resolveTelegram: ((value: AlertDeliveryHistoryList) => void) | undefined
    deliveryHistoryMock
      .mockImplementationOnce(
        () =>
          new Promise((resolve) => {
            resolveTelegram = resolve
          }),
      )
      .mockResolvedValueOnce(
        deliveryList({
          items: [
            {
              id: '22222222-2222-4222-8222-222222222223',
              finding_id: '33333333-3333-4333-8333-333333333334',
              kind: 'webhook',
              status: 'accepted',
              attempted_at: '2026-08-26T08:01:00Z',
              completed_at: '2026-08-26T08:01:01Z',
              retry_available: false,
            },
          ],
          count: 1,
        }),
      )
    listMock.mockResolvedValueOnce(list([policy()]))
    const w = mount(AlertSettingsView)
    await flushPromises()

    await w.get('[data-kind="webhook"]').trigger('click')
    await flushPromises()
    expect(w.text()).toContain('33333333')
    expect(w.text()).toContain('上游已接受')
    expect(w.text()).toContain('当前通道不支持')
    expect(deliveryHistoryMock.mock.calls[1]?.[0]?.kind).toBe('webhook')

    resolveTelegram?.(
      deliveryList({
        items: [
          {
            id: '22222222-2222-4222-8222-222222222224',
            finding_id: '44444444-4444-4444-8444-444444444444',
            kind: 'telegram',
            status: 'unknown',
            attempted_at: '2026-08-26T08:00:00Z',
            retry_available: false,
          },
        ],
        count: 1,
      }),
    )
    await flushPromises()
    expect(w.text()).not.toContain('44444444')
    expect(w.text()).toContain('33333333')
  })

  it('submits the visible fields with the current CAS version, then shows hot-apply feedback', async () => {
    listMock.mockResolvedValueOnce(list([policy()]))
    upsertMock.mockResolvedValueOnce(
      policy({ name: '夜间值班', min_severity: 'critical', enabled: false }),
    )
    const w = mount(AlertSettingsView)
    await flushPromises()

    await w.get('#policy-name').setValue(' 夜间值班 ')
    await w.get('.severity-option input[value="critical"]').setValue()
    await w.get('.switch-row input[type="checkbox"]').setValue(false)
    await w.get('form').trigger('submit')
    await flushPromises()

    expect(upsertMock).toHaveBeenCalledWith('telegram', {
      name: '夜间值班',
      min_severity: 'critical',
      enabled: false,
      expected_version: 1,
    })
    expect(w.text()).toContain('策略已保存')
    expect(w.text()).toContain('路由已停用')
  })

  it('switches to Webhook and saves an independent tenant policy', async () => {
    listMock.mockResolvedValueOnce(
      list([
        policy(),
        policy({
          id: 'webhook-12345678',
          kind: 'webhook',
          name: 'SOC 接收器',
          min_severity: 'critical',
          enabled: false,
        }),
      ]),
    )
    upsertMock.mockResolvedValueOnce(
      policy({
        id: 'webhook-12345678',
        kind: 'webhook',
        name: 'SOC 主接收器',
        min_severity: 'high',
        enabled: true,
      }),
    )
    const w = mount(AlertSettingsView)
    await flushPromises()

    await w.get('[data-kind="webhook"]').trigger('click')
    expect(w.text()).toContain('签名 Webhook 路由')
    expect((w.get('#policy-name').element as HTMLInputElement).value).toBe('SOC 接收器')
    expect(w.text()).toContain('ALERT_WEBHOOK_URL 与 ALERT_WEBHOOK_HMAC_SECRET')

    await w.get('#policy-name').setValue('SOC 主接收器')
    await w.get('.severity-option input[value="high"]').setValue()
    await w.get('.switch-row input[type="checkbox"]').setValue(true)
    await w.get('form').trigger('submit')
    await flushPromises()

    expect(upsertMock).toHaveBeenCalledWith('webhook', {
      name: 'SOC 主接收器',
      min_severity: 'high',
      enabled: true,
      expected_version: 1,
    })
    expect(w.text()).toContain('路由已启用')
  })

  it('shows environment-default mode before the first tenant policy is created', async () => {
    listMock.mockResolvedValueOnce(list([]))
    const w = mount(AlertSettingsView)
    await flushPromises()

    expect(w.text()).toContain('环境默认模式')
    expect(w.text()).toContain('ENV DEFAULT')
    expect(w.text()).toContain('首次保存将创建租户策略')
    expect(w.get('button[type="submit"]').attributes('disabled')).toBeUndefined()
  })

  it('reloads the current policy after a stale CAS response', async () => {
    listMock
      .mockResolvedValueOnce(list([policy({ version: 1 })]))
      .mockResolvedValueOnce(list([policy({ name: '其他管理员版本', version: 2 })]))
    upsertMock.mockRejectedValueOnce(new ApiError(409, 'stale', { error: 'stale' }))
    const w = mount(AlertSettingsView)
    await flushPromises()

    await w.get('#policy-name').setValue('我的版本')
    await w.get('form').trigger('submit')
    await flushPromises()

    expect(upsertMock).toHaveBeenCalledWith('telegram', {
      name: '我的版本',
      min_severity: 'high',
      enabled: true,
      expected_version: 1,
    })
    expect(listMock).toHaveBeenCalledTimes(2)
    expect((w.get('#policy-name').element as HTMLInputElement).value).toBe('其他管理员版本')
    expect(w.text()).toContain('已重新载入最新版本')
  })

  it('keeps analyst/viewer roles read-only and never calls the write endpoint', async () => {
    authState = { role: 'analyst' }
    listMock.mockResolvedValueOnce(list([policy()]))
    const w = mount(AlertSettingsView)
    await flushPromises()

    expect(w.text()).toContain('仅组织所有者或管理员可以修改')
    expect(w.get('#policy-name').attributes('disabled')).toBeDefined()
    expect(w.get('button[type="submit"]').attributes('disabled')).toBeDefined()
    expect(w.get('.connection-test button').attributes('disabled')).toBeDefined()
    await w.get('form').trigger('submit')
    await flushPromises()
    expect(upsertMock).not.toHaveBeenCalled()
    expect(createTestMock).not.toHaveBeenCalled()
  })

  it('starts a credential-free one-shot connection test for the saved version', async () => {
    const requestID = '33333333-3333-4333-8333-333333333333'
    vi.spyOn(globalThis.crypto, 'randomUUID').mockReturnValue(requestID)
    listMock.mockResolvedValueOnce(list([policy()]))
    createTestMock.mockResolvedValueOnce(channelTest())
    const w = mount(AlertSettingsView)
    await flushPromises()

    await w.get('.connection-test button').trigger('click')
    await flushPromises()

    expect(createTestMock).toHaveBeenCalledWith('telegram', {
      request_id: requestID,
      expected_version: 1,
    })
    expect(getTestMock).not.toHaveBeenCalled()
    expect(w.text()).toContain('测试消息已由通道接受')
    expect(w.text()).toContain('SUCCEEDED')
    expect(JSON.stringify(createTestMock.mock.calls[0])).not.toMatch(/token|secret|chat.?id|url/i)
  })

  it('renders write-only credential inputs and never prefills saved values', async () => {
    listMock.mockResolvedValueOnce(
      list([policy(), policy({ id: 'webhook-policy', kind: 'webhook', name: 'SOC Webhook' })]),
    )
    const w = mount(AlertSettingsView)
    await flushPromises()

    const inputs = w.findAll('input')
    const passwordInputs = inputs.filter((input) => input.attributes('type') === 'password')
    expect(passwordInputs).toHaveLength(2)
    expect(passwordInputs.every((input) => (input.element as HTMLInputElement).value === '')).toBe(
      true,
    )
    expect(w.text()).toContain('页面、API 响应、日志和审计均不会回显')

    await w.get('[data-kind="webhook"]').trigger('click')
    await flushPromises()
    expect(w.find('#webhook-url').exists()).toBe(true)
    expect(w.find('#webhook-secret').exists()).toBe(true)
  })

  it('atomically replaces a complete credential pair and clears the draft', async () => {
    listMock.mockResolvedValueOnce(list([policy()]))
    updateCredentialsMock.mockResolvedValueOnce({
      kind: 'telegram',
      mode: 'database',
      has_saved_credentials: true,
      version: 2,
      updated_at: '2026-08-26T09:00:00Z',
    })
    const w = mount(AlertSettingsView)
    await flushPromises()

    await w.get('#telegram-token').setValue('123456:replace-only-secret')
    await w.get('#telegram-chat-id').setValue('-1001234567890')
    await w.get('.credential-actions .btn-primary').trigger('click')
    await flushPromises()

    expect(updateCredentialsMock).toHaveBeenCalledWith('telegram', {
      expected_version: 1,
      clear: false,
      bot_token: '123456:replace-only-secret',
      chat_id: '-1001234567890',
    })
    expect((w.get('#telegram-token').element as HTMLInputElement).value).toBe('')
    expect((w.get('#telegram-chat-id').element as HTMLInputElement).value).toBe('')
    expect(w.text()).toContain('凭据已封存')
  })

  it('configures a complete write-only STARTTLS Email credential group', async () => {
    listMock.mockResolvedValueOnce(
      list([policy(), policy({ kind: 'email', id: 'email-policy', name: 'SOC Email' })]),
    )
    getCredentialsMock
      .mockResolvedValueOnce({
        kind: 'telegram',
        mode: 'environment',
        has_saved_credentials: false,
        version: 1,
      })
      .mockResolvedValueOnce({
        kind: 'email',
        mode: 'database',
        has_saved_credentials: true,
        version: 1,
      })
    updateCredentialsMock.mockResolvedValueOnce({
      kind: 'email',
      mode: 'database',
      has_saved_credentials: true,
      version: 2,
    })
    const w = mount(AlertSettingsView)
    await flushPromises()

    await w.get('[data-kind="email"]').trigger('click')
    await flushPromises()
    for (const [selector, value] of [
      ['#smtp-server', 'smtp.example.com:587'],
      ['#smtp-username', 'alerts@example.com'],
      ['#smtp-password', 'replace-only-secret'],
      ['#email-from', 'alerts@example.com'],
      ['#email-recipients', 'soc@example.com,oncall@example.com'],
    ] as const) {
      const input = w.get(selector)
      expect(input.attributes('type')).toBe('password')
      expect(input.attributes('autocomplete')).toBe('new-password')
      await input.setValue(value)
    }
    await w.get('.credential-actions .btn-primary').trigger('click')
    await flushPromises()

    expect(updateCredentialsMock).toHaveBeenCalledWith('email', {
      expected_version: 1,
      clear: false,
      smtp_server: 'smtp.example.com:587',
      smtp_username: 'alerts@example.com',
      smtp_password: 'replace-only-secret',
      from_address: 'alerts@example.com',
      recipients: 'soc@example.com,oncall@example.com',
    })
    expect((w.get('#smtp-password').element as HTMLInputElement).value).toBe('')
    expect(w.text()).toContain('SMTP 必须支持 STARTTLS')
  })
})
