import { beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import SettingsView from './SettingsView.vue'
import {
  ApiError,
  changeOwnPassword,
  getAccount,
  getAISettings,
  getMFAKeyRotationStatus,
  listOwnLoginHistory,
  listOwnSessions,
  setCurrentSessionDisplayName,
  revokeOwnSession,
  revokeOtherOwnSessions,
  revokeOwnSessions,
  setupMFA,
  cancelMFASetup,
  confirmMFA,
  disableMFA,
  regenerateMFARecoveryCodes,
  testAIConnection,
  updateAISettings,
} from '@/api'

vi.mock('@/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/api')>()
  return {
    ...actual,
    changeOwnPassword: vi.fn(),
    revokeOwnSessions: vi.fn(),
    setupMFA: vi.fn(),
    cancelMFASetup: vi.fn(),
    confirmMFA: vi.fn(),
    disableMFA: vi.fn(),
    regenerateMFARecoveryCodes: vi.fn(),
    getAccount: vi.fn(),
    getAISettings: vi.fn(),
    getMFAKeyRotationStatus: vi.fn(),
    listOwnLoginHistory: vi.fn(),
    listOwnSessions: vi.fn(),
    setCurrentSessionDisplayName: vi.fn(),
    revokeOwnSession: vi.fn(),
    revokeOtherOwnSessions: vi.fn(),
    testAIConnection: vi.fn(),
    updateAISettings: vi.fn(),
  }
})

const push = vi.fn()
vi.mock('vue-router', () => ({ useRouter: () => ({ push }) }))

const logout = vi.fn()
let authState: { role: string; username: string; logout: typeof logout }
vi.mock('@/stores/auth', () => ({ useAuthStore: () => authState }))

const eightRecoveryCodes = [
  'AAAA-BBBB-CCCC-DDDD',
  'EEEE-FFFF-GGGG-HHHH',
  'IIII-JJJJ-KKKK-LLLL',
  'MMMM-NNNN-OOOO-PPPP',
  'QQQQ-RRRR-SSSS-TTTT',
  'UUUU-VVVV-WWWW-XXXX',
  'YYYY-ZZZZ-2222-3333',
  '4444-5555-6666-7777',
]

describe('SettingsView', () => {
  beforeEach(() => {
    Object.defineProperty(navigator, 'clipboard', { value: undefined, configurable: true })
    authState = { role: 'owner', username: 'admin', logout }
    logout.mockReset()
    push.mockReset()
    vi.mocked(changeOwnPassword).mockReset()
    vi.mocked(revokeOwnSessions).mockReset()
    vi.mocked(setupMFA).mockReset()
    vi.mocked(cancelMFASetup).mockReset()
    vi.mocked(confirmMFA).mockReset()
    vi.mocked(disableMFA).mockReset()
    vi.mocked(regenerateMFARecoveryCodes).mockReset()
    vi.mocked(getAccount).mockReset()
    vi.mocked(getAISettings).mockReset()
    vi.mocked(getMFAKeyRotationStatus).mockReset()
    vi.mocked(listOwnLoginHistory).mockReset()
    vi.mocked(listOwnSessions).mockReset()
    vi.mocked(setCurrentSessionDisplayName).mockReset()
    vi.mocked(revokeOwnSession).mockReset()
    vi.mocked(revokeOtherOwnSessions).mockReset()
    vi.mocked(testAIConnection).mockReset()
    vi.mocked(updateAISettings).mockReset()
    vi.mocked(getAccount).mockResolvedValue({
      id: '20000000-0000-4000-8000-000000000001',
      org_id: '10000000-0000-4000-8000-000000000001',
      username: 'admin',
      role: 'owner',
      must_change_password: false,
      mfa_enabled: false,
      mfa_recovery_codes_remaining: 0,
    })
    vi.mocked(getAISettings).mockResolvedValue({
      enabled: false,
      provider: 'none',
      model: '',
      endpoint: '',
      has_api_key: false,
      source: 'database',
      version: 1,
    })
    vi.mocked(getMFAKeyRotationStatus).mockResolvedValue({
      scope: 'organization',
      phase: 'single_key',
      automation_enabled: false,
      previous_totp_remaining: 0,
      previous_recovery_sets_remaining: 0,
    })
    vi.mocked(listOwnLoginHistory).mockResolvedValue({ items: [], count: 0, limit: 20 })
    vi.mocked(listOwnSessions).mockResolvedValue({ items: [], count: 0 })
  })

  it('shows the authenticated user remaining recovery-code count without revealing codes', async () => {
    vi.mocked(getAccount).mockResolvedValue({
      id: '20000000-0000-4000-8000-000000000001',
      org_id: '10000000-0000-4000-8000-000000000001',
      username: 'admin',
      role: 'owner',
      must_change_password: false,
      mfa_enabled: true,
      mfa_recovery_codes_remaining: 3,
    })
    const wrapper = mount(SettingsView)
    await flushPromises()

    expect(wrapper.text()).toContain('恢复码剩余 3 / 8 枚')
    expect(wrapper.text()).not.toContain('恢复码摘要')
  })

  it('shows organization-scoped MFA key rotation dependencies without fake progress', async () => {
    vi.mocked(getMFAKeyRotationStatus).mockResolvedValue({
      scope: 'organization',
      phase: 'active_previous',
      automation_enabled: true,
      previous_totp_remaining: 12,
      previous_recovery_sets_remaining: 3,
    })
    const wrapper = mount(SettingsView)
    await flushPromises()

    expect(wrapper.text()).toContain('迁移进行中')
    expect(wrapper.text()).toContain('旧密钥 TOTP 密文')
    expect(wrapper.text()).toContain('12')
    expect(wrapper.text()).toContain('不可逆 HMAC，不能自动迁移')
    expect(wrapper.text()).toContain('该组织归零不代表全局已可退役旧密钥')
    expect(wrapper.text()).not.toContain('%')
  })

  it('prompts for TOTP regeneration when recovery codes are exhausted', async () => {
    vi.mocked(getAccount).mockResolvedValue({
      id: '20000000-0000-4000-8000-000000000001',
      org_id: '10000000-0000-4000-8000-000000000001',
      username: 'admin',
      role: 'owner',
      must_change_password: false,
      mfa_enabled: true,
      mfa_recovery_codes_remaining: 0,
    })
    const wrapper = mount(SettingsView)
    await flushPromises()

    expect(wrapper.text()).toContain('恢复码已用尽')
    expect(wrapper.text()).toContain('身份验证器仍可正常使用')
    expect(wrapper.text()).toContain('实时 TOTP 重新生成')
  })

  it('lists bounded access sessions and revokes another session', async () => {
    vi.mocked(listOwnSessions).mockResolvedValue({
      items: [
        {
          id: '33333333-3333-4333-8333-333333333333',
          generation: 2,
          session_kind: 'full',
          auth_method: 'password_recovery',
          display_name: '',
          created_at: '2026-08-21T04:00:00Z',
          expires_at: '2026-08-21T04:15:00Z',
          current: false,
        },
      ],
      count: 1,
    })
    vi.mocked(revokeOwnSession).mockResolvedValue(undefined)
    const wrapper = mount(SettingsView)
    await flushPromises()
    expect(wrapper.text()).toContain('其它访问会话')
    expect(wrapper.text()).toContain('建立时验证：密码 + 恢复码')
    const button = wrapper.findAll('button').find((item) => item.text() === '撤销')
    expect(button).toBeTruthy()
    await button?.trigger('click')
    await flushPromises()
    expect(revokeOwnSession).toHaveBeenCalledWith('33333333-3333-4333-8333-333333333333')
    expect(wrapper.text()).not.toContain('其它访问会话')
  })

  it('revokes every other session while preserving the current browser', async () => {
    vi.mocked(listOwnSessions).mockResolvedValue({
      items: [
        {
          id: '33333333-3333-4333-8333-333333333333',
          generation: 2,
          session_kind: 'full',
          auth_method: 'password_totp',
          display_name: '当前终端',
          created_at: '2026-08-21T04:00:00Z',
          expires_at: '2026-08-21T04:15:00Z',
          current: true,
        },
        {
          id: '44444444-4444-4444-8444-444444444444',
          generation: 1,
          session_kind: 'full',
          auth_method: 'unknown',
          display_name: '',
          created_at: '2026-08-21T03:00:00Z',
          expires_at: '2026-08-21T04:15:00Z',
          current: false,
        },
      ],
      count: 2,
    })
    vi.mocked(revokeOtherOwnSessions).mockResolvedValue(undefined)
    const wrapper = mount(SettingsView)
    await flushPromises()

    const button = wrapper.findAll('button').find((item) => item.text() === '撤销其它会话')
    expect(button).toBeTruthy()
    await button?.trigger('click')
    await flushPromises()

    expect(revokeOtherOwnSessions).toHaveBeenCalledTimes(1)
    expect(wrapper.text()).toContain('当前终端')
    expect(wrapper.text()).toContain('建立时验证：密码 + 身份验证器')
    expect(wrapper.text()).not.toContain('旧会话：登录方式未知')
    expect(wrapper.text()).not.toContain('其它访问会话')
    expect(logout).not.toHaveBeenCalled()
  })

  it('names only the current session as a user note', async () => {
    vi.mocked(listOwnSessions).mockResolvedValue({
      items: [
        {
          id: '33333333-3333-4333-8333-333333333333',
          generation: 2,
          session_kind: 'full',
          auth_method: 'password',
          display_name: '旧名称',
          created_at: '2026-08-21T04:00:00Z',
          expires_at: '2026-08-21T04:15:00Z',
          current: true,
        },
      ],
      count: 1,
    })
    vi.mocked(setCurrentSessionDisplayName).mockResolvedValue(undefined)
    const wrapper = mount(SettingsView)
    await flushPromises()

    expect(wrapper.text()).toContain('不是设备识别')
    await wrapper.get('#current-session-name').setValue('  办公室终端  ')
    await wrapper.get('.session-name-form').trigger('submit')
    await flushPromises()

    expect(setCurrentSessionDisplayName).toHaveBeenCalledWith({ display_name: '办公室终端' })
    expect(wrapper.text()).toContain('办公室终端')
  })

  it('lets an owner save a write-only AI key', async () => {
    vi.mocked(updateAISettings).mockResolvedValue({
      enabled: true,
      provider: 'deepseek',
      model: 'deepseek-chat',
      endpoint: '',
      has_api_key: true,
      source: 'database',
      version: 2,
    })
    const wrapper = mount(SettingsView)
    await flushPromises()

    await wrapper.get('.provider-option input[value="deepseek"]').setValue()
    await wrapper.get('.settings-form input[type="checkbox"]').setValue(true)
    const textInputs = wrapper.findAll('.settings-form input.input')
    await textInputs[0].setValue('deepseek-chat')
    await wrapper.get('.settings-form input[type="password"]').setValue('sk-browser-secret')
    await wrapper.get('.settings-form').trigger('submit')
    await flushPromises()

    expect(updateAISettings).toHaveBeenCalledWith({
      enabled: true,
      provider: 'deepseek',
      model: 'deepseek-chat',
      endpoint: '',
      expected_version: 1,
      api_key: 'sk-browser-secret',
    })
    expect(wrapper.text()).toContain('密钥永不回显')
    expect(wrapper.text()).not.toContain('sk-browser-secret')
  })

  it('reloads the latest AI settings after a version conflict', async () => {
    vi.mocked(getAISettings)
      .mockResolvedValueOnce({
        enabled: false,
        provider: 'none',
        model: '',
        endpoint: '',
        has_api_key: false,
        source: 'database',
        version: 1,
      })
      .mockResolvedValueOnce({
        enabled: false,
        provider: 'local',
        model: 'newer-model',
        endpoint: 'http://local-ai:8000/v1',
        has_api_key: false,
        source: 'database',
        version: 2,
      })
    vi.mocked(updateAISettings).mockRejectedValueOnce(new ApiError(409, 'stale', null))
    const wrapper = mount(SettingsView)
    await flushPromises()

    await wrapper.get('.settings-form').trigger('submit')
    await flushPromises()

    expect(updateAISettings).toHaveBeenCalledWith(expect.objectContaining({ expected_version: 1 }))
    expect(getAISettings).toHaveBeenCalledTimes(2)
    expect(wrapper.text()).toContain('已重新载入最新版本，请确认后重试')
    expect(
      (
        wrapper.get('.settings-form input[placeholder*="Provider 默认模型"]')
          .element as HTMLInputElement
      ).value,
    ).toBe('newer-model')
  })

  it('tests only the unchanged saved AI configuration without sending browser secrets', async () => {
    vi.mocked(getAISettings).mockResolvedValue({
      enabled: true,
      provider: 'deepseek',
      model: 'deepseek-chat',
      endpoint: '',
      has_api_key: true,
      source: 'database',
      version: 7,
    })
    vi.mocked(testAIConnection).mockResolvedValue({ status: 'ok', tested_version: 7 })
    const wrapper = mount(SettingsView)
    await flushPromises()

    const button = wrapper.findAll('button').find((item) => item.text() === '测试已保存配置')
    expect(button).toBeTruthy()
    expect(button?.attributes('disabled')).toBeUndefined()
    await button?.trigger('click')
    await flushPromises()

    expect(testAIConnection).toHaveBeenCalledTimes(1)
    expect(vi.mocked(testAIConnection).mock.calls[0]?.[0]).toBe(7)
    expect(wrapper.text()).toContain('AI 连接测试成功')
    expect(wrapper.text()).not.toContain('sk-')
  })

  it('requires dirty AI form changes to be saved before testing', async () => {
    vi.mocked(getAISettings).mockResolvedValue({
      enabled: true,
      provider: 'local',
      model: 'saved-model',
      endpoint: 'http://local-ai:8000/v1',
      has_api_key: false,
      source: 'database',
      version: 3,
    })
    const wrapper = mount(SettingsView)
    await flushPromises()

    await wrapper
      .get('.settings-form input[placeholder*="Provider 默认模型"]')
      .setValue('dirty-model')
    const button = wrapper.findAll('button').find((item) => item.text() === '测试已保存配置')
    expect(button?.attributes('disabled')).toBeDefined()
    expect(wrapper.text()).toContain('请先保存当前更改')
    await button?.trigger('click')
    expect(testAIConnection).not.toHaveBeenCalled()
  })

  it('reloads AI settings when a connection test reports a version conflict', async () => {
    vi.mocked(getAISettings)
      .mockResolvedValueOnce({
        enabled: true,
        provider: 'local',
        model: 'old-model',
        endpoint: 'http://local-ai:8000/v1',
        has_api_key: false,
        source: 'database',
        version: 4,
      })
      .mockResolvedValueOnce({
        enabled: true,
        provider: 'local',
        model: 'new-model',
        endpoint: 'http://local-ai:8000/v1',
        has_api_key: false,
        source: 'database',
        version: 5,
      })
    vi.mocked(testAIConnection).mockRejectedValue(new ApiError(409, 'stale', null))
    const wrapper = mount(SettingsView)
    await flushPromises()

    const button = wrapper.findAll('button').find((item) => item.text() === '测试已保存配置')
    await button?.trigger('click')
    await flushPromises()

    expect(vi.mocked(testAIConnection).mock.calls[0]?.[0]).toBe(4)
    expect(getAISettings).toHaveBeenCalledTimes(2)
    expect(wrapper.text()).toContain('已重新载入')
    expect(
      (
        wrapper.get('.settings-form input[placeholder*="Provider 默认模型"]')
          .element as HTMLInputElement
      ).value,
    ).toBe('new-model')
  })

  it('shows bounded successful login history and loads an older page', async () => {
    vi.mocked(listOwnLoginHistory)
      .mockResolvedValueOnce({
        items: [
          {
            generation: '9',
            method: 'password_totp',
            session_kind: 'full',
            occurred_at: '2026-08-21T01:02:03Z',
          },
        ],
        count: 1,
        limit: 20,
        next_before_generation: '9',
      })
      .mockResolvedValueOnce({
        items: [
          {
            generation: '8',
            method: 'password_recovery',
            session_kind: 'password_change',
            occurred_at: '2026-08-20T01:02:03Z',
          },
        ],
        count: 1,
        limit: 20,
      })
    const wrapper = mount(SettingsView)
    await flushPromises()

    expect(wrapper.text()).toContain('密码 + 身份验证器')
    expect(wrapper.text()).toContain('不采集来源 IP 或设备信息')
    await wrapper.get('.history-more').trigger('click')
    await flushPromises()

    expect(listOwnLoginHistory).toHaveBeenNthCalledWith(1, { limit: 20 })
    expect(listOwnLoginHistory).toHaveBeenNthCalledWith(2, {
      limit: 20,
      before_generation: '9',
    })
    expect(wrapper.text()).toContain('密码 + 恢复码')
    expect(wrapper.text()).toContain('临时改密会话')
  })

  it('changes the current password then clears the browser session', async () => {
    vi.mocked(changeOwnPassword).mockResolvedValue(undefined)
    const wrapper = mount(SettingsView)
    await flushPromises()

    const inputs = wrapper.findAll('.password-form input[type="password"]')
    await inputs[0].setValue('Current123!')
    await inputs[1].setValue('NextPassword456!')
    await inputs[2].setValue('NextPassword456!')
    await wrapper.get('.password-form').trigger('submit')
    await flushPromises()

    expect(changeOwnPassword).toHaveBeenCalledWith({
      current_password: 'Current123!',
      new_password: 'NextPassword456!',
    })
    expect(logout).toHaveBeenCalledTimes(1)
    expect(push).toHaveBeenCalledWith({ name: 'login', query: { changed: '1' } })
  })

  it('enables TOTP and shows one-time recovery codes before returning to login', async () => {
    const clipboard = { writeText: vi.fn().mockResolvedValue(undefined) }
    Object.defineProperty(navigator, 'clipboard', { value: clipboard, configurable: true })
    vi.mocked(setupMFA).mockResolvedValue({
      secret: 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP',
      otpauth_uri:
        'otpauth://totp/SentinelEDR%3Aadmin?algorithm=SHA1&digits=6&issuer=SentinelEDR&period=30&secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP',
    })
    vi.mocked(confirmMFA).mockResolvedValue({
      recovery_codes: eightRecoveryCodes,
      auth_version: 2,
    })
    const wrapper = mount(SettingsView)
    await flushPromises()

    await wrapper.get('.mfa-form input[type="password"]').setValue('Current123!')
    await wrapper.get('.mfa-form').trigger('submit')
    await flushPromises()
    expect(setupMFA).toHaveBeenCalledWith({ current_password: 'Current123!' })
    expect(wrapper.text()).toContain('请在 10 分钟内完成确认')
    expect(wrapper.text()).toContain('JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP')
    expect(wrapper.find('.totp-qr-frame svg').exists()).toBe(true)
    expect(wrapper.text()).toContain('不会发送到外部服务')

    await wrapper.get('.mfa-enrollment input').setValue('123456')
    await wrapper.get('.mfa-enrollment').trigger('submit')
    await flushPromises()
    expect(confirmMFA).toHaveBeenCalledWith({ code: '123456' })
    expect(wrapper.text()).toContain('AAAA-BBBB-CCCC-DDDD')
    expect(clipboard.writeText).not.toHaveBeenCalled()
    const copyButton = wrapper
      .findAll('button')
      .find((button) => button.text() === '复制全部恢复码')
    await copyButton?.trigger('click')
    await flushPromises()
    expect(clipboard.writeText).toHaveBeenCalledWith(eightRecoveryCodes.join('\n'))
    expect(wrapper.text()).toContain('已复制 8 枚恢复码')
    expect(wrapper.text()).toContain('剪贴板可能保留历史')
    expect(logout).toHaveBeenCalledTimes(1)
    expect(push).not.toHaveBeenCalled()
  })

  it('keeps one-time recovery codes visible when clipboard access fails', async () => {
    const clipboard = {
      writeText: vi.fn().mockRejectedValue(new Error('clipboard-secret-sentinel')),
    }
    Object.defineProperty(navigator, 'clipboard', { value: clipboard, configurable: true })
    vi.mocked(setupMFA).mockResolvedValue({
      secret: 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP',
      otpauth_uri:
        'otpauth://totp/SentinelEDR%3Aadmin?algorithm=SHA1&digits=6&issuer=SentinelEDR&period=30&secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP',
    })
    vi.mocked(confirmMFA).mockResolvedValue({ recovery_codes: eightRecoveryCodes, auth_version: 2 })
    const wrapper = mount(SettingsView)
    await flushPromises()

    await wrapper.get('.mfa-form input[type="password"]').setValue('Current123!')
    await wrapper.get('.mfa-form').trigger('submit')
    await flushPromises()
    await wrapper.get('.mfa-enrollment input').setValue('123456')
    await wrapper.get('.mfa-enrollment').trigger('submit')
    await flushPromises()
    const copyButton = wrapper
      .findAll('button')
      .find((button) => button.text() === '复制全部恢复码')
    await copyButton?.trigger('click')
    await flushPromises()

    expect(wrapper.text()).toContain('AAAA-BBBB-CCCC-DDDD')
    expect(wrapper.text()).toContain('无法访问剪贴板')
    expect(wrapper.text()).not.toContain('clipboard-secret-sentinel')
    expect(push).not.toHaveBeenCalled()
  })

  it('clears an expired pending enrollment and returns to setup', async () => {
    vi.mocked(setupMFA).mockResolvedValue({
      secret: 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP',
      otpauth_uri:
        'otpauth://totp/SentinelEDR%3Aadmin?algorithm=SHA1&digits=6&issuer=SentinelEDR&period=30&secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP',
    })
    vi.mocked(confirmMFA).mockRejectedValue(
      new ApiError(409, 'multi-factor enrollment expired secret-sentinel', null),
    )
    const wrapper = mount(SettingsView)
    await flushPromises()

    await wrapper.get('.mfa-form input[type="password"]').setValue('Current123!')
    await wrapper.get('.mfa-form').trigger('submit')
    await flushPromises()
    await wrapper.get('.mfa-enrollment input').setValue('123456')
    await wrapper.get('.mfa-enrollment').trigger('submit')
    await flushPromises()

    expect(wrapper.find('.mfa-enrollment').exists()).toBe(false)
    expect(wrapper.find('.mfa-form').exists()).toBe(true)
    expect(wrapper.text()).toContain('设置已过期或已变化，请重新开始')
    expect(wrapper.text()).not.toContain('JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP')
    expect(wrapper.text()).not.toContain('secret-sentinel')
  })

  it('rejects an invalid enrollment result before displaying a QR code', async () => {
    vi.mocked(setupMFA).mockResolvedValue({
      secret: 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP',
      otpauth_uri: 'https://example.invalid/qr?secret=browser-secret-sentinel',
    })
    const wrapper = mount(SettingsView)
    await flushPromises()

    await wrapper.get('.mfa-form input[type="password"]').setValue('Current123!')
    await wrapper.get('.mfa-form').trigger('submit')
    await flushPromises()

    expect(wrapper.text()).toContain('身份验证器设置数据无效')
    expect(wrapper.find('.totp-qr-frame').exists()).toBe(false)
    expect(wrapper.text()).not.toContain('browser-secret-sentinel')
  })

  it('clears the pending enrollment when setup is cancelled', async () => {
    vi.mocked(setupMFA).mockResolvedValue({
      secret: 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP',
      otpauth_uri:
        'otpauth://totp/SentinelEDR%3Aadmin?algorithm=SHA1&digits=6&issuer=SentinelEDR&period=30&secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP',
    })
    vi.mocked(cancelMFASetup).mockResolvedValue(undefined)
    const wrapper = mount(SettingsView)
    await flushPromises()

    await wrapper.get('.mfa-form input[type="password"]').setValue('Current123!')
    await wrapper.get('.mfa-form').trigger('submit')
    await flushPromises()
    await wrapper.get('.mfa-enrollment input').setValue('123456')
    const cancel = wrapper.findAll('button').find((button) => button.text() === '取消设置')
    await cancel?.trigger('click')
    await flushPromises()

    expect(cancelMFASetup).toHaveBeenCalledTimes(1)
    expect(wrapper.find('.mfa-enrollment').exists()).toBe(false)
    expect(wrapper.find('.mfa-form').exists()).toBe(true)
    expect(wrapper.text()).not.toContain('JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP')
  })

  it('clears the local secret and shows a fixed warning when cancellation is completion-unknown', async () => {
    vi.mocked(setupMFA).mockResolvedValue({
      secret: 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP',
      otpauth_uri:
        'otpauth://totp/SentinelEDR%3Aadmin?algorithm=SHA1&digits=6&issuer=SentinelEDR&period=30&secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP',
    })
    vi.mocked(cancelMFASetup).mockRejectedValue(new Error('cancel-network-secret-sentinel'))
    const wrapper = mount(SettingsView)
    await flushPromises()

    await wrapper.get('.mfa-form input[type="password"]').setValue('Current123!')
    await wrapper.get('.mfa-form').trigger('submit')
    await flushPromises()
    const cancel = wrapper.findAll('button').find((button) => button.text() === '取消设置')
    await cancel?.trigger('click')
    await flushPromises()

    expect(wrapper.find('.mfa-enrollment').exists()).toBe(false)
    expect(wrapper.text()).toContain('取消结果未确认')
    expect(wrapper.text()).not.toContain('cancel-network-secret-sentinel')
    expect(wrapper.text()).not.toContain('JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP')
  })

  it('replaces every recovery code only after a current password and live TOTP proof', async () => {
    vi.mocked(getAccount).mockResolvedValue({
      id: '20000000-0000-4000-8000-000000000001',
      org_id: '10000000-0000-4000-8000-000000000001',
      username: 'admin',
      role: 'owner',
      must_change_password: false,
      mfa_enabled: true,
      mfa_recovery_codes_remaining: 3,
    })
    vi.mocked(regenerateMFARecoveryCodes).mockResolvedValue({
      recovery_codes: eightRecoveryCodes,
      auth_version: 4,
    })
    const wrapper = mount(SettingsView)
    await flushPromises()

    const inputs = wrapper.findAll('.mfa-recovery-form input')
    await inputs[0].setValue('Current123!')
    await inputs[1].setValue('123456')
    await wrapper.get('.mfa-recovery-form').trigger('submit')
    await flushPromises()

    expect(regenerateMFARecoveryCodes).toHaveBeenCalledWith({
      current_password: 'Current123!',
      code: '123456',
    })
    expect(wrapper.text()).toContain('AAAA-BBBB-CCCC-DDDD')
    expect(wrapper.text()).toContain('4444-5555-6666-7777')
    expect(logout).toHaveBeenCalledTimes(1)
  })

  it('rejects a recovery code-shaped proof before requesting replacement codes', async () => {
    vi.mocked(getAccount).mockResolvedValue({
      id: '20000000-0000-4000-8000-000000000001',
      org_id: '10000000-0000-4000-8000-000000000001',
      username: 'admin',
      role: 'owner',
      must_change_password: false,
      mfa_enabled: true,
      mfa_recovery_codes_remaining: 3,
    })
    const wrapper = mount(SettingsView)
    await flushPromises()

    const inputs = wrapper.findAll('.mfa-recovery-form input')
    await inputs[0].setValue('Current123!')
    await inputs[1].setValue('ABCD12')
    await wrapper.get('.mfa-recovery-form').trigger('submit')
    await flushPromises()

    expect(regenerateMFARecoveryCodes).not.toHaveBeenCalled()
    expect(wrapper.text()).toContain('身份验证器的6位实时验证码')
  })

  it('logs out and hides transport details when recovery-code replacement is completion-unknown', async () => {
    vi.mocked(getAccount).mockResolvedValue({
      id: '20000000-0000-4000-8000-000000000001',
      org_id: '10000000-0000-4000-8000-000000000001',
      username: 'admin',
      role: 'owner',
      must_change_password: false,
      mfa_enabled: true,
      mfa_recovery_codes_remaining: 3,
    })
    vi.mocked(regenerateMFARecoveryCodes).mockRejectedValue(
      new ApiError(0, 'regeneration-network-secret-sentinel', null),
    )
    const wrapper = mount(SettingsView)
    await flushPromises()

    const inputs = wrapper.findAll('.mfa-recovery-form input')
    await inputs[0].setValue('Current123!')
    await inputs[1].setValue('123456')
    await wrapper.get('.mfa-recovery-form').trigger('submit')
    await flushPromises()

    expect(logout).toHaveBeenCalledTimes(1)
    expect(wrapper.text()).toContain('生成结果未确认')
    expect(wrapper.text()).not.toContain('regeneration-network-secret-sentinel')
    expect((inputs[0].element as HTMLInputElement).value).toBe('')
    expect((inputs[1].element as HTMLInputElement).value).toBe('')
  })

  it('revokes every current session after password confirmation and logs out', async () => {
    vi.mocked(revokeOwnSessions).mockResolvedValue(undefined)
    const wrapper = mount(SettingsView)
    await flushPromises()
    await wrapper.get('.session-revoke-form input[type="password"]').setValue('Current123!')
    await wrapper.get('.session-revoke-form').trigger('submit')
    await flushPromises()
    expect(revokeOwnSessions).toHaveBeenCalledWith({ current_password: 'Current123!' })
    expect(logout).toHaveBeenCalledTimes(1)
    expect(push).toHaveBeenCalledWith({ name: 'login', query: { sessions_revoked: '1' } })
  })

  it('logs out when session revocation completion is unknown', async () => {
    vi.mocked(revokeOwnSessions).mockRejectedValue(new Error('network completion unknown'))
    const wrapper = mount(SettingsView)
    await flushPromises()
    await wrapper.get('.session-revoke-form input[type="password"]').setValue('Current123!')
    await wrapper.get('.session-revoke-form').trigger('submit')
    await flushPromises()
    expect(logout).toHaveBeenCalledTimes(1)
    expect(push).toHaveBeenCalledWith({ name: 'login', query: { sessions_unknown: '1' } })
    expect(wrapper.text()).not.toContain('network completion unknown')
  })

  // ---- M4.516a (test debt for M4.514a D-44① and #244) ----

  async function submitPasswordChange(wrapper: ReturnType<typeof mount>): Promise<void> {
    const inputs = wrapper.findAll('.password-form input[type="password"]')
    await inputs[0].setValue('WrongCurrent123!')
    await inputs[1].setValue('NextPassword456!')
    await inputs[2].setValue('NextPassword456!')
    await wrapper.get('.password-form').trigger('submit')
    await flushPromises()
  }

  async function submitRevokeAll(wrapper: ReturnType<typeof mount>): Promise<void> {
    await wrapper.get('.session-revoke-form input[type="password"]').setValue('Current123!')
    await wrapper.get('.session-revoke-form').trigger('submit')
    await flushPromises()
  }

  it('M4.516a a 422 password change shows 当前密码错误 and keeps the browser session', async () => {
    vi.mocked(changeOwnPassword).mockRejectedValue(
      new ApiError(422, 'current credentials are invalid', {
        error: 'current credentials are invalid',
      }),
    )
    const wrapper = mount(SettingsView)
    await flushPromises()
    await submitPasswordChange(wrapper)

    expect(changeOwnPassword).toHaveBeenCalledTimes(1)
    expect(wrapper.get('.password-form [role="alert"]').text()).toBe('当前密码错误')
    expect(wrapper.text()).not.toContain('current credentials are invalid')
    expect(logout).not.toHaveBeenCalled()
    expect(push).not.toHaveBeenCalled()
  })

  it('M4.516a a 422 revoke-all shows 当前密码错误 and keeps the browser session', async () => {
    vi.mocked(revokeOwnSessions).mockRejectedValue(
      new ApiError(422, 'current credentials are invalid', {
        error: 'current credentials are invalid',
      }),
    )
    const wrapper = mount(SettingsView)
    await flushPromises()
    await submitRevokeAll(wrapper)

    expect(revokeOwnSessions).toHaveBeenCalledWith({ current_password: 'Current123!' })
    expect(wrapper.get('.password-form [role="alert"]').text()).toBe('当前密码错误')
    expect(wrapper.text()).not.toContain('current credentials are invalid')
    expect(
      (wrapper.get('.session-revoke-form input[type="password"]').element as HTMLInputElement)
        .value,
    ).toBe('')
    expect(logout).not.toHaveBeenCalled()
    expect(push).not.toHaveBeenCalled()
  })

  it.each([0, 408, 409, 500, 502, 503, 504])(
    'M4.516a revoke-all completion-unknown ApiError status %i clears local tokens (#244)',
    async (status) => {
      vi.mocked(revokeOwnSessions).mockRejectedValue(
        new ApiError(status, `completion-unknown-sentinel-${status}`, null),
      )
      const wrapper = mount(SettingsView)
      await flushPromises()
      await submitRevokeAll(wrapper)

      expect(logout).toHaveBeenCalledTimes(1)
      expect(push).toHaveBeenCalledWith({ name: 'login', query: { sessions_unknown: '1' } })
      expect(wrapper.text()).not.toContain('completion-unknown-sentinel')
      expect(wrapper.text()).not.toContain('当前密码错误')
    },
  )

  it.each([
    ['TypeError', () => new TypeError('Failed to fetch sentinel')],
    ['DOMException', () => new DOMException('aborted sentinel', 'AbortError')],
    ['plain object', () => ({ status: 422, message: 'lookalike sentinel' })],
    ['string', () => 'string sentinel'],
  ])(
    'M4.516a revoke-all completion-unknown non-ApiError (%s) clears local tokens (#244)',
    async (_label, makeError) => {
      vi.mocked(revokeOwnSessions).mockRejectedValue(makeError())
      const wrapper = mount(SettingsView)
      await flushPromises()
      await submitRevokeAll(wrapper)

      expect(logout).toHaveBeenCalledTimes(1)
      expect(push).toHaveBeenCalledWith({ name: 'login', query: { sessions_unknown: '1' } })
      expect(wrapper.text()).not.toContain('sentinel')
    },
  )

  it.each([
    [422, 'current credentials are invalid', '当前密码错误'],
    [400, 'invalid JSON body', 'invalid JSON body'],
  ])(
    'M4.516a revoke-all explicit rejection %i keeps local tokens',
    async (status, message, shown) => {
      vi.mocked(revokeOwnSessions).mockRejectedValue(
        new ApiError(status, message, { error: message }),
      )
      const wrapper = mount(SettingsView)
      await flushPromises()
      await submitRevokeAll(wrapper)

      expect(logout).not.toHaveBeenCalled()
      expect(push).not.toHaveBeenCalled()
      expect(wrapper.get('.password-form [role="alert"]').text()).toBe(shown)
    },
  )

  // ---- M4.508a D-44 ③④⑤ ----

  it('M4.508a③ typing a new API key resets "clear saved key" so the body never carries both', async () => {
    vi.mocked(getAISettings).mockResolvedValue({
      enabled: true,
      provider: 'deepseek',
      model: 'deepseek-chat',
      endpoint: '',
      has_api_key: true,
      source: 'database',
      version: 4,
    })
    vi.mocked(updateAISettings).mockResolvedValue({
      enabled: true,
      provider: 'deepseek',
      model: 'deepseek-chat',
      endpoint: '',
      has_api_key: true,
      source: 'database',
      version: 5,
    })
    const wrapper = mount(SettingsView)
    await flushPromises()

    const clear = wrapper.get('.clear-line input[type="checkbox"]')
    await clear.setValue(true)
    expect((clear.element as HTMLInputElement).checked).toBe(true)
    await wrapper.get('.settings-form input[type="password"]').setValue('sk-replacement-key')
    await flushPromises()
    expect((clear.element as HTMLInputElement).checked).toBe(false)

    await wrapper.get('.settings-form').trigger('submit')
    await flushPromises()
    expect(updateAISettings).toHaveBeenCalledTimes(1)
    const body = vi.mocked(updateAISettings).mock.calls[0][0]
    expect(body.api_key).toBe('sk-replacement-key')
    expect(body).not.toHaveProperty('clear_api_key')
  })

  it('M4.508a③ clearing the saved key alone still sends only clear_api_key', async () => {
    vi.mocked(getAISettings).mockResolvedValue({
      enabled: false,
      provider: 'deepseek',
      model: '',
      endpoint: '',
      has_api_key: true,
      source: 'database',
      version: 4,
    })
    vi.mocked(updateAISettings).mockResolvedValue({
      enabled: false,
      provider: 'deepseek',
      model: '',
      endpoint: '',
      has_api_key: false,
      source: 'database',
      version: 5,
    })
    const wrapper = mount(SettingsView)
    await flushPromises()
    await wrapper.get('.clear-line input[type="checkbox"]').setValue(true)
    await wrapper.get('.settings-form').trigger('submit')
    await flushPromises()
    const body = vi.mocked(updateAISettings).mock.calls[0][0]
    expect(body.clear_api_key).toBe(true)
    expect(body).not.toHaveProperty('api_key')
  })

  it('M4.508a④ shows an environment provider alias but requires an explicit supported choice', async () => {
    vi.mocked(getAISettings).mockResolvedValue({
      enabled: true,
      provider: 'claude',
      model: 'claude-x',
      endpoint: '',
      has_api_key: true,
      source: 'environment',
      version: 0,
    })
    vi.mocked(updateAISettings).mockResolvedValue({
      enabled: true,
      provider: 'anthropic',
      model: 'claude-x',
      endpoint: '',
      has_api_key: true,
      source: 'database',
      version: 1,
    })
    const wrapper = mount(SettingsView)
    await flushPromises()

    expect(wrapper.get('.provider-alias').text()).toContain('claude')
    expect(wrapper.get('.provider-alias').text()).toContain('Anthropic')
    const radios = wrapper.findAll('.provider-option input[type="radio"]')
    expect(radios.some((radio) => (radio.element as HTMLInputElement).checked)).toBe(false)

    await wrapper.get('.settings-form input[type="password"]').setValue('sk-anthropic')
    await wrapper.get('.settings-form').trigger('submit')
    await flushPromises()
    expect(updateAISettings).not.toHaveBeenCalled()
    expect(wrapper.text()).toContain('请先显式选择一个受支持的 Provider')

    await wrapper.get('.provider-option input[value="anthropic"]').setValue()
    expect(wrapper.find('.provider-alias').exists()).toBe(false)
    await wrapper.get('.settings-form').trigger('submit')
    await flushPromises()
    expect(updateAISettings).toHaveBeenCalledTimes(1)
    expect(updateAISettings).toHaveBeenCalledWith(
      expect.objectContaining({
        provider: 'anthropic',
        expected_version: 0,
        api_key: 'sk-anthropic',
      }),
    )
  })

  const pendingEnrollment = {
    secret: 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP',
    otpauth_uri:
      'otpauth://totp/SentinelEDR%3Aadmin?algorithm=SHA1&digits=6&issuer=SentinelEDR&period=30&secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP',
  }
  const disabledProfile = {
    id: '20000000-0000-4000-8000-000000000001',
    org_id: '10000000-0000-4000-8000-000000000001',
    username: 'admin',
    role: 'owner',
    must_change_password: false,
    mfa_enabled: false,
    mfa_recovery_codes_remaining: 0,
  }

  async function startEnrollmentAndConfirm(wrapper: ReturnType<typeof mount>): Promise<void> {
    await wrapper.get('.mfa-form input[type="password"]').setValue('Current123!')
    await wrapper.get('.mfa-form').trigger('submit')
    await flushPromises()
    await wrapper.get('.mfa-enrollment input').setValue('123456')
    await wrapper.get('.mfa-enrollment').trigger('submit')
    await flushPromises()
  }

  it('M4.508a⑤ an unknown confirmation re-reads the profile and keeps a still-pending setup', async () => {
    vi.mocked(setupMFA).mockResolvedValue(pendingEnrollment)
    vi.mocked(confirmMFA).mockRejectedValue(new ApiError(500, 'internal error', null))
    const wrapper = mount(SettingsView)
    await flushPromises()
    await startEnrollmentAndConfirm(wrapper)

    expect(getAccount).toHaveBeenCalledTimes(2)
    expect(wrapper.text()).toContain('确认结果未确认；服务端显示双重验证尚未启用')
    expect(wrapper.text()).not.toContain('设置已过期')
    expect(wrapper.find('.mfa-enrollment').exists()).toBe(true)
    expect(logout).not.toHaveBeenCalled()
  })

  it('M4.508a⑤ an unknown confirmation that actually enabled MFA says codes were lost', async () => {
    vi.mocked(setupMFA).mockResolvedValue(pendingEnrollment)
    vi.mocked(confirmMFA).mockRejectedValue(new ApiError(0, 'Failed to fetch', null))
    vi.mocked(getAccount)
      .mockResolvedValueOnce(disabledProfile)
      .mockResolvedValueOnce({
        ...disabledProfile,
        mfa_enabled: true,
        mfa_recovery_codes_remaining: 8,
      })
    const wrapper = mount(SettingsView)
    await flushPromises()
    await startEnrollmentAndConfirm(wrapper)

    expect(wrapper.text()).toContain('双重验证已启用，但本次一次性恢复码未能送达')
    expect(wrapper.text()).not.toContain('设置已过期')
    expect(wrapper.text()).not.toContain('JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP')
    expect(logout).toHaveBeenCalledTimes(1)
  })

  it('M4.508a⑤ an unknown confirmation whose re-read is 401 routes to login with guidance', async () => {
    vi.mocked(setupMFA).mockResolvedValue(pendingEnrollment)
    vi.mocked(confirmMFA).mockRejectedValue(new ApiError(503, 'unavailable', null))
    vi.mocked(getAccount)
      .mockResolvedValueOnce(disabledProfile)
      .mockRejectedValueOnce(new ApiError(401, 'unauthorized', null))
    const wrapper = mount(SettingsView)
    await flushPromises()
    await startEnrollmentAndConfirm(wrapper)

    expect(push).toHaveBeenCalledWith({ name: 'login', query: { mfa_unknown: '1' } })
    expect(wrapper.text()).not.toContain('设置已过期')
  })
})
