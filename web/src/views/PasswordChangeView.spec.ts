import { beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import PasswordChangeView from './PasswordChangeView.vue'
import { ApiError, changeOwnPassword } from '@/api'

vi.mock('@/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/api')>()
  return { ...actual, changeOwnPassword: vi.fn() }
})

const logout = vi.fn()
const replace = vi.fn()
vi.mock('@/stores/auth', () => ({ useAuthStore: () => ({ logout }) }))
vi.mock('vue-router', () => ({ useRouter: () => ({ replace }) }))

describe('PasswordChangeView', () => {
  beforeEach(() => {
    vi.mocked(changeOwnPassword).mockReset()
    logout.mockReset()
    replace.mockReset()
  })

  it('changes a temporary password, clears fields, and requires a fresh login', async () => {
    vi.mocked(changeOwnPassword).mockResolvedValue(undefined)
    const wrapper = mount(PasswordChangeView)
    const inputs = wrapper.findAll('input')
    await inputs[0].setValue('Temporary123!')
    await inputs[1].setValue('Permanent456!')
    await inputs[2].setValue('Permanent456!')
    await wrapper.get('form').trigger('submit')
    await flushPromises()

    expect(changeOwnPassword).toHaveBeenCalledWith({
      current_password: 'Temporary123!',
      new_password: 'Permanent456!',
    })
    expect(logout).toHaveBeenCalledOnce()
    expect(replace).toHaveBeenCalledWith({ name: 'login', query: { changed: '1' } })
    expect(inputs.every((input) => (input.element as HTMLInputElement).value === '')).toBe(true)
    expect(wrapper.text()).not.toContain('Temporary123!')
  })

  it('M4.516a a 422 shows 临时密码错误 and stays on the page without logout', async () => {
    vi.mocked(changeOwnPassword).mockRejectedValue(
      new ApiError(422, 'current credentials are invalid', {
        error: 'current credentials are invalid',
      }),
    )
    const wrapper = mount(PasswordChangeView)
    const inputs = wrapper.findAll('input')
    await inputs[0].setValue('WrongTemporary123!')
    await inputs[1].setValue('Permanent456!')
    await inputs[2].setValue('Permanent456!')
    await wrapper.get('form').trigger('submit')
    await flushPromises()

    expect(changeOwnPassword).toHaveBeenCalledTimes(1)
    expect(wrapper.get('[role="alert"]').text()).toBe('临时密码错误')
    expect(wrapper.text()).not.toContain('current credentials are invalid')
    expect(logout).not.toHaveBeenCalled()
    expect(replace).not.toHaveBeenCalled()
    expect(wrapper.find('form').exists()).toBe(true)
    expect(wrapper.get('button').attributes('disabled')).toBeUndefined()
  })

  it('M4.516a a non-credential failure keeps the server message instead of 临时密码错误', async () => {
    vi.mocked(changeOwnPassword).mockRejectedValue(
      new ApiError(409, 'account changed; sign in again', null),
    )
    const wrapper = mount(PasswordChangeView)
    const inputs = wrapper.findAll('input')
    await inputs[0].setValue('Temporary123!')
    await inputs[1].setValue('Permanent456!')
    await inputs[2].setValue('Permanent456!')
    await wrapper.get('form').trigger('submit')
    await flushPromises()

    expect(wrapper.get('[role="alert"]').text()).toBe('account changed; sign in again')
    expect(logout).not.toHaveBeenCalled()
    expect(replace).not.toHaveBeenCalled()
  })

  it('rejects mismatched confirmation before the API', async () => {
    const wrapper = mount(PasswordChangeView)
    const inputs = wrapper.findAll('input')
    await inputs[0].setValue('Temporary123!')
    await inputs[1].setValue('Permanent456!')
    await inputs[2].setValue('Different789!')
    await wrapper.get('form').trigger('submit')
    expect(changeOwnPassword).not.toHaveBeenCalled()
    expect(wrapper.text()).toContain('两次输入的新密码不一致')
  })
})
