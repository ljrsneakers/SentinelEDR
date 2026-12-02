import { beforeEach, describe, expect, it, vi } from 'vitest'
import { createPinia, setActivePinia } from 'pinia'
import { getNotificationUnreadCount } from '@/api'
import { useNotificationStore } from './notifications'

vi.mock('@/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/api')>()
  return { ...actual, getNotificationUnreadCount: vi.fn() }
})

const countMock = vi.mocked(getNotificationUnreadCount)

describe('notification store', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    countMock.mockReset()
  })

  it.each([0, 99, 100, Number.MAX_SAFE_INTEGER])(
    'keeps exact safe unread count %s',
    async (unread) => {
      countMock.mockResolvedValue({ unread })
      const store = useNotificationStore()
      expect(await store.refreshUnreadCount()).toBe(true)
      expect(store.unreadCount).toBe(unread)
    },
  )

  it.each([-1, Number.MAX_SAFE_INTEGER + 1, 1.5])(
    'rejects invalid success %s and preserves the last trustworthy count',
    async (unread) => {
      countMock.mockResolvedValue({ unread })
      const store = useNotificationStore()
      store.unreadCount = 7
      expect(await store.refreshUnreadCount()).toBe(false)
      expect(store.unreadCount).toBe(7)
    },
  )

  it('keeps null on the first dependency failure and preserves a trustworthy snapshot later', async () => {
    countMock.mockRejectedValue(new Error('offline'))
    const store = useNotificationStore()
    expect(await store.refreshUnreadCount()).toBe(false)
    expect(store.unreadCount).toBeNull()

    store.unreadCount = 23
    expect(await store.refreshUnreadCount()).toBe(false)
    expect(store.unreadCount).toBe(23)
  })

  it('reset invalidates an older-account request', async () => {
    let resolve!: (value: { unread: number }) => void
    countMock.mockImplementation(() => new Promise((done) => (resolve = done)))
    const store = useNotificationStore()
    const pending = store.refreshUnreadCount()
    store.reset()
    resolve({ unread: 17 })
    expect(await pending).toBe(false)
    expect(store.unreadCount).toBeNull()
  })

  it('never lets user A overwrite a newer user B snapshot', async () => {
    let resolveA!: (value: { unread: number }) => void
    countMock.mockImplementationOnce(() => new Promise((done) => (resolveA = done)))
    countMock.mockResolvedValueOnce({ unread: 4 })
    const store = useNotificationStore()
    const pendingA = store.refreshUnreadCount()
    store.reset()
    expect(await store.refreshUnreadCount()).toBe(true)
    resolveA({ unread: 99 })
    expect(await pendingA).toBe(false)
    expect(store.unreadCount).toBe(4)
  })
})
