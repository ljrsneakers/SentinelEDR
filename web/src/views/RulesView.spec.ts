import { beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import RulesView from './RulesView.vue'
import {
  ApiError,
  createSecurityRule,
  listSecurityRules,
  updateSecurityRule,
  type SecurityRule,
} from '@/api'

vi.mock('@/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/api')>()
  return {
    ...actual,
    listSecurityRules: vi.fn(),
    createSecurityRule: vi.fn(),
    updateSecurityRule: vi.fn(),
  }
})

let authState: { role: string }
vi.mock('@/stores/auth', () => ({ useAuthStore: () => authState }))

const listMock = vi.mocked(listSecurityRules)
const createMock = vi.mocked(createSecurityRule)
const updateMock = vi.mocked(updateSecurityRule)

function rule(over: Partial<SecurityRule> = {}): SecurityRule {
  return {
    id: 'rule-12345678',
    name: '高频 SSH 失败',
    category: 'ssh',
    conditions: {
      schema: 'event-v1',
      min_source_score: 65,
      source_severities: ['medium'],
      required_entity_keys: ['ip'],
      data_equals: { attack_type: 'ssh_bruteforce' },
    },
    score: 85,
    severity: 'high',
    enabled: true,
    version: 3,
    created_at: '2026-08-12T08:00:00Z',
    updated_at: '2026-08-12T09:00:00Z',
    ...over,
  }
}

describe('RulesView', () => {
  beforeEach(() => {
    authState = { role: 'admin' }
    listMock.mockReset()
    createMock.mockReset()
    updateMock.mockReset()
  })

  it('loads rules and exposes the monotonic safety boundary', async () => {
    listMock.mockResolvedValueOnce({ items: [rule()], count: 1, limit: 25, offset: 0 })
    const wrapper = mount(RulesView)
    await flushPromises()

    expect(wrapper.text()).toContain('高频 SSH 失败')
    expect(wrapper.text()).toContain('只能生成或抬升告警')
    expect(wrapper.text()).toContain('REV 3')
    expect(listMock).toHaveBeenCalledWith({ limit: 25, offset: 0 })
    expect(
      (wrapper.get('input[placeholder="例如 ssh_bruteforce"]').element as HTMLInputElement).value,
    ).toBe('ssh_bruteforce')
  })

  it('pages through rule history without treating the current page as the tenant total', async () => {
    listMock
      .mockResolvedValueOnce({ items: [rule()], count: 25, limit: 25, offset: 0 })
      .mockResolvedValueOnce({
        items: [rule({ id: 'rule-page-2', name: '第二页规则' })],
        count: 1,
        limit: 25,
        offset: 25,
      })
    const wrapper = mount(RulesView)
    await flushPromises()

    expect(wrapper.text()).toContain('条本页规则')
    await wrapper.get('.pager-btns button:last-child').trigger('click')
    await flushPromises()

    expect(listMock).toHaveBeenLastCalledWith({ limit: 25, offset: 25 })
    expect(wrapper.text()).toContain('第二页规则')
  })

  it('creates an event-v1 rule without sending the server-owned schema discriminator', async () => {
    const created = rule({ id: 'new-rule', name: '可疑进程启动', version: 1 })
    listMock
      .mockResolvedValueOnce({ items: [], count: 0, limit: 25, offset: 0 })
      .mockResolvedValueOnce({ items: [created], count: 1, limit: 25, offset: 0 })
    createMock.mockResolvedValueOnce(created)
    const wrapper = mount(RulesView)
    await flushPromises()

    await wrapper.get('input[maxlength="80"]').setValue(' 可疑进程启动 ')
    await wrapper.get('select').setValue('process')
    await wrapper.get('form').trigger('submit')
    await flushPromises()

    expect(createMock).toHaveBeenCalledTimes(1)
    const body = createMock.mock.calls[0][0]
    expect(body.name).toBe('可疑进程启动')
    expect(body.category).toBe('process')
    expect(body.conditions).toEqual({
      min_source_score: 60,
      source_severities: [],
      required_entity_keys: ['ip'],
      data_equals: {},
    })
    expect(body).not.toHaveProperty('version')
    expect(body.conditions).not.toHaveProperty('schema')
    expect(wrapper.text()).toContain('规则已保存')
  })

  it('sends optimistic version on update and translates conflicts into reload guidance', async () => {
    listMock.mockResolvedValueOnce({ items: [rule()], count: 1, limit: 25, offset: 0 })
    updateMock.mockRejectedValueOnce(
      new ApiError(409, 'rule was changed or no longer exists; reload and retry', {}),
    )
    const wrapper = mount(RulesView)
    await flushPromises()

    await wrapper.get('form').trigger('submit')
    await flushPromises()

    expect(updateMock).toHaveBeenCalledWith(
      'rule-12345678',
      expect.objectContaining({ version: 3, name: '高频 SSH 失败' }),
    )
    expect(wrapper.text()).toContain('请重新加载后再保存')
  })

  it('distinguishes enabled-capacity conflicts from stale-version conflicts', async () => {
    listMock.mockResolvedValueOnce({ items: [rule()], count: 1, limit: 25, offset: 0 })
    updateMock.mockRejectedValueOnce(new ApiError(409, 'enabled rule capacity reached', {}))
    const wrapper = mount(RulesView)
    await flushPromises()

    await wrapper.get('form').trigger('submit')
    await flushPromises()

    expect(wrapper.text()).toContain('已达到 1,024 条启用规则上限')
    expect(wrapper.text()).not.toContain('请重新加载后再保存')
  })

  it('M4.508a⑨ tells the operator to rename on a duplicate-name 409 instead of reloading', async () => {
    listMock.mockResolvedValueOnce({ items: [rule()], count: 1, limit: 25, offset: 0 })
    updateMock.mockRejectedValueOnce(new ApiError(409, 'a rule with this name already exists', {}))
    const wrapper = mount(RulesView)
    await flushPromises()

    await wrapper.get('form').trigger('submit')
    await flushPromises()

    expect(wrapper.text()).toContain('已存在同名规则；请修改规则名称后再保存')
    expect(wrapper.text()).not.toContain('被其他管理员修改')
    expect(wrapper.text()).not.toContain('启用规则上限')
  })

  it('keeps analyst and viewer roles read-only', async () => {
    authState = { role: 'viewer' }
    listMock.mockResolvedValueOnce({ items: [rule()], count: 1, limit: 25, offset: 0 })
    const wrapper = mount(RulesView)
    await flushPromises()

    expect(wrapper.text()).toContain('当前角色为只读')
    expect(wrapper.get('input[maxlength="80"]').attributes('disabled')).toBeDefined()
    expect(wrapper.find('button.btn-primary').exists()).toBe(true)
    await wrapper.get('form').trigger('submit')
    expect(updateMock).not.toHaveBeenCalled()
  })
})
