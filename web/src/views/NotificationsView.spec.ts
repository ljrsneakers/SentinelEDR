import { beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import NotificationsView from './NotificationsView.vue'
import {
  ApiError,
  getNotificationPreferences,
  listNotifications,
  markNotificationRead,
  markNotificationsReadThrough,
  updateNotificationPreferences,
} from '@/api'

const push = vi.fn()
const refreshUnreadCount = vi.fn()
let exactUnreadCount: number | null = null
vi.mock('vue-router', () => ({ useRouter: () => ({ push }) }))
vi.mock('@/stores/notifications', () => ({
  useNotificationStore: () => ({
    get unreadCount() {
      return exactUnreadCount
    },
    refreshUnreadCount,
  }),
}))
vi.mock('@/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/api')>()
  return {
    ...actual,
    listNotifications: vi.fn(),
    markNotificationRead: vi.fn(),
    markNotificationsReadThrough: vi.fn(),
    getNotificationPreferences: vi.fn(),
    updateNotificationPreferences: vi.fn(),
  }
})

const listMock = vi.mocked(listNotifications)
const markMock = vi.mocked(markNotificationRead)
const markThroughMock = vi.mocked(markNotificationsReadThrough)
const getPreferencesMock = vi.mocked(getNotificationPreferences)
const updatePreferencesMock = vi.mocked(updateNotificationPreferences)
const first = {
  id: '7',
  kind: 'assigned' as const,
  finding_id: '33333333-3333-4333-8333-333333333333',
  created_at: '2026-08-21T12:00:00Z',
}

describe('NotificationsView', () => {
  beforeEach(() => {
    listMock.mockReset()
    markMock.mockReset()
    markThroughMock.mockReset()
    getPreferencesMock.mockReset().mockResolvedValue({
      assigned: true,
      status_changed: true,
      comment_added: true,
      version: 0,
    })
    updatePreferencesMock.mockReset()
    push.mockReset()
    exactUnreadCount = null
    refreshUnreadCount.mockReset().mockResolvedValue(true)
  })

  it('renders only fixed assignment copy and falls back to current-window unread', async () => {
    listMock.mockResolvedValue({ items: [first], count: 1, limit: 25 })
    const wrapper = mount(NotificationsView)
    await flushPromises()
    expect(wrapper.text()).toContain('新的告警负责人任务')
    expect(wrapper.text()).toContain('当前窗口未读')
    expect(wrapper.text()).toContain('1')
    expect(wrapper.html()).not.toContain('v-html')
  })

  it('renders fixed status-change copy without exposing status, actor, or evidence', async () => {
    const statusChanged = { ...first, id: '8', kind: 'status_changed' as const }
    listMock.mockResolvedValue({ items: [statusChanged], count: 1, limit: 25 })
    const wrapper = mount(NotificationsView)
    await flushPromises()
    expect(wrapper.text()).toContain('你负责的告警状态已变更')
    expect(wrapper.text()).toContain('该告警的处置状态已经更新，请查看最新详情。')
    expect(wrapper.html()).not.toContain('v-html')
  })

  it('renders fixed comment copy without exposing comment body, author, or source id', async () => {
    const commentAdded = { ...first, id: '9', kind: 'comment_added' as const }
    listMock.mockResolvedValue({ items: [commentAdded], count: 1, limit: 25 })
    const wrapper = mount(NotificationsView)
    await flushPromises()
    expect(wrapper.text()).toContain('你负责的告警有新评论')
    expect(wrapper.text()).toContain('该告警新增了一条协作评论，请进入详情查看。')
    expect(wrapper.html()).not.toContain('v-html')
  })

  it('shows the exact global unread snapshot when available', async () => {
    exactUnreadCount = 42
    listMock.mockResolvedValue({ items: [first], count: 1, limit: 25 })
    const wrapper = mount(NotificationsView)
    await flushPromises()
    expect(wrapper.text()).toContain('全部未读')
    expect(wrapper.find('.summary-value').text()).toBe('42')
  })

  it('keeps assignment mandatory and saves only future optional notification choices', async () => {
    listMock.mockResolvedValue({ items: [], count: 0, limit: 25 })
    getPreferencesMock.mockResolvedValue({
      assigned: true,
      status_changed: true,
      comment_added: true,
      version: 4,
    })
    updatePreferencesMock.mockResolvedValue({
      assigned: true,
      status_changed: false,
      comment_added: true,
      version: 5,
    })
    const wrapper = mount(NotificationsView)
    await flushPromises()

    const assigned = wrapper.get('[data-testid="preference-assigned"]')
    expect((assigned.element as HTMLInputElement).checked).toBe(true)
    expect((assigned.element as HTMLInputElement).disabled).toBe(true)
    await wrapper.get('[data-testid="preference-status"]').setValue(false)
    await wrapper.get('.preferences-head button').trigger('click')
    await flushPromises()

    expect(updatePreferencesMock).toHaveBeenCalledWith({
      status_changed: false,
      comment_added: true,
      expected_version: 4,
    })
    expect(wrapper.text()).toContain('仅影响之后发生的新通知')
  })

  it('reloads authoritative preferences after a version conflict', async () => {
    listMock.mockResolvedValue({ items: [], count: 0, limit: 25 })
    getPreferencesMock
      .mockResolvedValueOnce({
        assigned: true,
        status_changed: true,
        comment_added: true,
        version: 1,
      })
      .mockResolvedValueOnce({
        assigned: true,
        status_changed: false,
        comment_added: false,
        version: 2,
      })
    updatePreferencesMock.mockRejectedValue(new ApiError(409, 'conflict', {}))
    const wrapper = mount(NotificationsView)
    await flushPromises()
    await wrapper.get('[data-testid="preference-comment"]').setValue(false)
    await wrapper.get('.preferences-head button').trigger('click')
    await flushPromises()

    expect(getPreferencesMock).toHaveBeenCalledTimes(2)
    expect(wrapper.text()).toContain('已载入最新设置')
    expect(
      (wrapper.get('[data-testid="preference-status"]').element as HTMLInputElement).checked,
    ).toBe(false)
  })

  it('marks the notification before navigating to the stable finding route', async () => {
    listMock.mockResolvedValue({ items: [first], count: 1, limit: 25 })
    markMock.mockResolvedValue({ ...first, read_at: '2026-08-21T12:01:00Z' })
    const wrapper = mount(NotificationsView)
    await flushPromises()
    await wrapper.get('.open-button').trigger('click')
    await flushPromises()
    expect(markMock).toHaveBeenCalledWith('7')
    expect(refreshUnreadCount).toHaveBeenCalled()
    expect(push).toHaveBeenCalledWith({
      name: 'finding-detail',
      params: { id: first.finding_id },
    })
  })

  it('keeps unread state and does not navigate when mark-read fails', async () => {
    listMock.mockResolvedValue({ items: [first], count: 1, limit: 25 })
    markMock.mockRejectedValue(new Error('offline'))
    const wrapper = mount(NotificationsView)
    await flushPromises()
    await wrapper.get('.open-button').trigger('click')
    await flushPromises()
    expect(wrapper.text()).toContain('已读状态保存失败')
    expect(push).not.toHaveBeenCalled()
  })

  it('loads earlier notifications with the opaque bigint cursor', async () => {
    listMock
      .mockResolvedValueOnce({ items: [first], count: 1, limit: 25, next_before_id: '7' })
      .mockResolvedValueOnce({ items: [{ ...first, id: '6' }], count: 1, limit: 25 })
    const wrapper = mount(NotificationsView)
    await flushPromises()
    await wrapper.get('.load-more button').trigger('click')
    await flushPromises()
    expect(listMock).toHaveBeenNthCalledWith(2, { limit: 25, before_id: '7' })
    expect(wrapper.findAll('.notification-row')).toHaveLength(2)
  })

  it('marks only the authoritative current watermark then rereads page and exact count', async () => {
    exactUnreadCount = 1
    listMock.mockResolvedValueOnce({ items: [first], count: 1, limit: 25 }).mockResolvedValueOnce({
      items: [{ ...first, read_at: '2026-08-21T12:01:00Z' }],
      count: 1,
      limit: 25,
    })
    markThroughMock.mockResolvedValue({ through_id: '7', marked: '1' })
    const wrapper = mount(NotificationsView)
    await flushPromises()

    await wrapper.get('.mark-all-button').trigger('click')
    await flushPromises()

    expect(markThroughMock).toHaveBeenCalledWith('7')
    expect(listMock).toHaveBeenCalledTimes(2)
    expect(refreshUnreadCount).toHaveBeenCalledTimes(2)
    expect(wrapper.find('.notification-row').classes()).not.toContain('unread')
  })

  it('freezes the failed watermark for retry while newer notifications stay outside it', async () => {
    exactUnreadCount = 2
    const newer = { ...first, id: '8' }
    listMock
      .mockResolvedValueOnce({ items: [first], count: 1, limit: 25 })
      .mockResolvedValueOnce({ items: [newer, first], count: 2, limit: 25 })
      .mockResolvedValueOnce({
        items: [newer, { ...first, read_at: '2026-08-21T12:01:00Z' }],
        count: 2,
        limit: 25,
      })
    markThroughMock
      .mockRejectedValueOnce(new Error('response lost'))
      .mockResolvedValueOnce({ through_id: '7', marked: '0' })
    const wrapper = mount(NotificationsView)
    await flushPromises()

    await wrapper.get('.mark-all-button').trigger('click')
    await flushPromises()
    expect(wrapper.text()).toContain('同一快照水位安全重试')
    expect(wrapper.get('.mark-all-button').text()).toContain('重试全部已读')

    await wrapper.get('.mark-all-button').trigger('click')
    await flushPromises()
    expect(markThroughMock.mock.calls).toEqual([['7'], ['7']])
    expect(wrapper.findAll('.notification-row')[0].classes()).toContain('unread')
    expect(wrapper.findAll('.notification-row')[1].classes()).not.toContain('unread')
  })
})
