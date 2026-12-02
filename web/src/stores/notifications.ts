import { defineStore } from 'pinia'
import { getNotificationUnreadCount } from '@/api'

interface NotificationState {
  unreadCount: number | null
  requestVersion: number
}

// The store owns only the exact JWT-scoped unread snapshot used by the app shell.
// AppLayout schedules bounded foreground refreshes; failures preserve an existing
// trustworthy snapshot while reset() still invalidates every older-account request.
export const useNotificationStore = defineStore('notifications', {
  state: (): NotificationState => ({ unreadCount: null, requestVersion: 0 }),

  actions: {
    reset(): void {
      this.requestVersion++
      this.unreadCount = null
    },

    async refreshUnreadCount(): Promise<boolean> {
      const version = ++this.requestVersion
      try {
        const value = await getNotificationUnreadCount()
        if (!Number.isSafeInteger(value.unread) || value.unread < 0)
          throw new Error('invalid unread count')
        if (version !== this.requestVersion) return false
        this.unreadCount = value.unread
        return true
      } catch {
        return false
      }
    },
  },
})
