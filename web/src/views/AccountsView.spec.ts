import { beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import AccountsView from './AccountsView.vue'
import {
  createManagedAccount,
  deleteManagedAccount,
  listDeletedManagedAccounts,
  listManagedAccounts,
  resetManagedAccountPassword,
  resetManagedAccountMFA,
  revokeManagedAccountSessions,
  restoreManagedAccount,
  updateManagedAccount,
} from '@/api'

vi.mock('@/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/api')>()
  return {
    ...actual,
    createManagedAccount: vi.fn(),
    deleteManagedAccount: vi.fn(),
    listDeletedManagedAccounts: vi.fn(),
    listManagedAccounts: vi.fn(),
    restoreManagedAccount: vi.fn(),
    updateManagedAccount: vi.fn(),
    resetManagedAccountPassword: vi.fn(),
    resetManagedAccountMFA: vi.fn(),
    revokeManagedAccountSessions: vi.fn(),
  }
})

const existing = {
  id: '20000000-0000-4000-8000-000000000001',
  username: 'admin',
  role: 'owner' as const,
  is_active: true,
  auth_version: 1,
  must_change_password: false,
  mfa_enabled: false,
  created_at: '2026-08-21T10:00:00Z',
}

describe('AccountsView', () => {
  beforeEach(() => {
    vi.mocked(listManagedAccounts)
      .mockReset()
      .mockResolvedValue({
        items: [existing],
        count: 1,
        limit: 50,
      })
    vi.mocked(createManagedAccount).mockReset()
    vi.mocked(deleteManagedAccount).mockReset()
    vi.mocked(listDeletedManagedAccounts).mockReset().mockResolvedValue({
      items: [],
      count: 0,
      limit: 50,
    })
    vi.mocked(updateManagedAccount).mockReset()
    vi.mocked(resetManagedAccountPassword).mockReset()
    vi.mocked(resetManagedAccountMFA).mockReset()
    vi.mocked(revokeManagedAccountSessions).mockReset()
    vi.mocked(restoreManagedAccount).mockReset()
  })

  it('renders only credential-free account facts', async () => {
    const wrapper = mount(AccountsView)
    await flushPromises()
    expect(wrapper.text()).toContain('admin')
    expect(wrapper.text()).toContain('组织所有者')
    expect(wrapper.text()).toContain('1有效')
    expect(wrapper.text()).not.toContain('password_hash')
  })

  it('creates an account and clears the initial password from component state', async () => {
    vi.mocked(createManagedAccount).mockResolvedValue({
      id: '20000000-0000-4000-8000-000000000002',
      username: 'alice',
      role: 'analyst',
      is_active: true,
      auth_version: 1,
      must_change_password: true,
      mfa_enabled: false,
      created_at: '2026-08-21T11:00:00Z',
    })
    const wrapper = mount(AccountsView)
    await flushPromises()
    const inputs = wrapper.findAll('.create-form input.input')
    await inputs[0].setValue('alice')
    await inputs[1].setValue('Secret123!')
    await inputs[2].setValue('Secret123!')
    await wrapper.get('.role-option input[value="analyst"]').setValue()
    await wrapper.get('.create-form').trigger('submit')
    await flushPromises()

    expect(createManagedAccount).toHaveBeenCalledWith({
      username: 'alice',
      password: 'Secret123!',
      role: 'analyst',
    })
    expect(wrapper.text()).toContain('账号 alice 已创建')
    expect((inputs[1].element as HTMLInputElement).value).toBe('')
    expect(wrapper.text()).not.toContain('Secret123!')
  })

  it('updates a role with auth-version CAS and adopts the returned version', async () => {
    vi.mocked(updateManagedAccount).mockResolvedValue({
      ...existing,
      role: 'admin',
      auth_version: 2,
    })
    const wrapper = mount(AccountsView)
    await flushPromises()
    await wrapper.get('.authorization-control select').setValue('admin')
    await wrapper.get('.apply-role').trigger('click')
    await flushPromises()

    expect(updateManagedAccount).toHaveBeenCalledWith(existing.id, {
      expected_auth_version: 1,
      role: 'admin',
    })
    expect(wrapper.text()).toContain('旧登录令牌已失效')
    expect(wrapper.text()).toContain('AUTH v2')
  })

  it('revokes another account session generation without changing authorization facts', async () => {
    vi.spyOn(window, 'confirm').mockReturnValue(true)
    vi.mocked(revokeManagedAccountSessions).mockResolvedValue({ ...existing, auth_version: 2 })
    const wrapper = mount(AccountsView)
    await flushPromises()
    await wrapper.get('.session-button').trigger('click')
    await flushPromises()
    expect(revokeManagedAccountSessions).toHaveBeenCalledWith(existing.id, {
      expected_auth_version: 1,
    })
    expect(wrapper.text()).toContain('全部既有登录令牌已撤销')
    expect(wrapper.text()).toContain('AUTH v2')
  })

  it('resets another account with a temporary password and clears both fields', async () => {
    vi.mocked(resetManagedAccountPassword).mockResolvedValue({
      ...existing,
      auth_version: 2,
      must_change_password: true,
    })
    const wrapper = mount(AccountsView)
    await flushPromises()
    await wrapper.get('.reset-button').trigger('click')
    const fields = wrapper.findAll('.reset-panel input')
    await fields[0].setValue('Temporary123!')
    await fields[1].setValue('Temporary123!')
    await wrapper.get('.reset-panel').trigger('submit')
    await flushPromises()

    expect(resetManagedAccountPassword).toHaveBeenCalledWith(existing.id, {
      expected_auth_version: 1,
      temporary_password: 'Temporary123!',
    })
    expect(wrapper.text()).toContain('安全的带外渠道')
    expect(wrapper.text()).toContain('待首次改密')
    expect(wrapper.text()).not.toContain('Temporary123!')
  })

  it('resets enabled MFA with auth-version CAS and removes the recovery action', async () => {
    vi.spyOn(window, 'confirm').mockReturnValue(true)
    vi.mocked(listManagedAccounts).mockResolvedValue({
      items: [{ ...existing, mfa_enabled: true }],
      count: 1,
      limit: 50,
    })
    vi.mocked(resetManagedAccountMFA).mockResolvedValue({
      ...existing,
      auth_version: 2,
      mfa_enabled: false,
    })
    const wrapper = mount(AccountsView)
    await flushPromises()
    const button = wrapper.findAll('button').find((item) => item.text() === '重置 MFA')
    expect(button).toBeDefined()
    await button!.trigger('click')
    await flushPromises()

    expect(resetManagedAccountMFA).toHaveBeenCalledWith(existing.id, {
      expected_auth_version: 1,
    })
    expect(wrapper.text()).toContain('旧TOTP、恢复码和登录会话均已失效')
    expect(wrapper.text()).not.toContain('重置 MFA')
    expect(wrapper.text()).toContain('AUTH v2')
  })

  it('requires the exact username before soft deleting an account', async () => {
    vi.mocked(deleteManagedAccount).mockResolvedValue()
    const wrapper = mount(AccountsView)
    await flushPromises()
    await wrapper.get('.delete-button').trigger('click')
    await wrapper.get('.delete-panel input').setValue('wrong')
    await wrapper.get('.delete-panel').trigger('submit')
    await flushPromises()
    expect(deleteManagedAccount).not.toHaveBeenCalled()
    expect(wrapper.text()).toContain('请输入完整用户名')

    await wrapper.get('.delete-panel input').setValue(existing.username)
    await wrapper.get('.delete-panel').trigger('submit')
    await flushPromises()
    expect(deleteManagedAccount).toHaveBeenCalledWith(existing.id, { expected_auth_version: 1 })
    expect(wrapper.text()).toContain('历史审计和协作记录仍保留')
    expect(wrapper.text()).not.toContain(existing.id)
  })

  it('restores the same UUID as inactive with a new temporary password', async () => {
    const tombstone = {
      id: '20000000-0000-4000-8000-000000000009',
      username: 'former',
      role: 'viewer' as const,
      auth_version: 2,
      created_at: '2026-08-20T10:00:00Z',
      deleted_at: '2026-08-21T10:00:00Z',
    }
    vi.mocked(listDeletedManagedAccounts).mockResolvedValue({
      items: [tombstone],
      count: 1,
      limit: 50,
    })
    vi.mocked(restoreManagedAccount).mockResolvedValue({
      id: tombstone.id,
      username: tombstone.username,
      role: tombstone.role,
      is_active: false,
      auth_version: 3,
      must_change_password: true,
      mfa_enabled: false,
      created_at: tombstone.created_at,
    })
    const wrapper = mount(AccountsView)
    await flushPromises()
    await wrapper.get('.deleted-account-row button').trigger('click')
    await wrapper.get('.restore-panel input[autocomplete="off"]').setValue(tombstone.username)
    const passwords = wrapper.findAll('.restore-panel input[type="password"]')
    await passwords[0].setValue('Temporary123!')
    await passwords[1].setValue('Temporary123!')
    await wrapper.get('.restore-panel').trigger('submit')
    await flushPromises()

    expect(restoreManagedAccount).toHaveBeenCalledWith(tombstone.id, {
      expected_auth_version: 2,
      temporary_password: 'Temporary123!',
    })
    expect(wrapper.text()).toContain('仍保持停用')
    expect(wrapper.text()).not.toContain('删除于')
  })
})
