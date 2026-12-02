<script setup lang="ts">
// The authenticated app shell: fixed sidebar nav + top bar + routed content.
// Blank-layout routes (login, 404) bypass this via App.vue, so this component
// can assume an active session and read the auth store directly.
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { useAuthStore } from '@/stores/auth'
import { useNotificationStore } from '@/stores/notifications'

interface NavItem {
  to: string
  label: string
  // Inline SVG path(s) for a 24x24 stroked icon.
  icon: string
  ownerOnly?: boolean
  adminOnly?: boolean
}

interface NavGroup {
  title: string
  items: NavItem[]
}

// Navigation model. Grouped to match the mental model: 总览 / 检测 / 资产 / 情报 / 配置.
const groups: NavGroup[] = [
  {
    title: '总览',
    items: [
      {
        to: '/',
        label: '概览',
        icon: 'M4 13h6V4H4v9Zm0 7h6v-5H4v5Zm10 0h6V11h-6v9Zm0-16v5h6V4h-6Z',
      },
      {
        to: '/notifications',
        label: '通知中心',
        icon: 'M18 8a6 6 0 0 0-12 0c0 7-3 7-3 9h18c0-2-3-2-3-9ZM10 21h4',
      },
    ],
  },
  {
    title: '威胁检测',
    items: [
      {
        to: '/findings',
        label: '威胁告警',
        icon: 'M12 3 3 7v5c0 5 3.8 8.5 9 9 5.2-.5 9-4 9-9V7l-9-4Z',
      },
      {
        to: '/events',
        label: '原始事件',
        icon: 'M4 5h16v14H4zM8 9h8M8 13h5M8 17h3M4 5l3-3h10l3 3',
      },
      { to: '/chains', label: '攻击链溯源', icon: 'M7 7h4v4H7zM13 13h4v4h-4zM11 9h2M9 11v2' },
      {
        to: '/commands',
        label: '处置记录',
        icon: 'M12 3a9 9 0 1 0 9 9M12 3a9 9 0 0 0-9 9M5 5l14 14',
      },
      { to: '/recordings', label: '行为录像', icon: 'M4 6h11v12H4zM15 10l5-3v10l-5-3' },
      { to: '/reports', label: '安全报告', icon: 'M6 3h9l3 3v15H6zM14 3v4h4M9 12h6M9 16h6' },
    ],
  },
  {
    title: '资产',
    items: [
      { to: '/servers', label: '服务器', icon: 'M3 5h18v6H3zM3 13h18v6H3zM7 8h.01M7 16h.01' },
      {
        to: '/agents',
        label: '探针',
        icon: 'M12 3v4M12 17v4M3 12h4M17 12h4M12 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6Z',
      },
      {
        to: '/agent-installers',
        label: '安装新探针',
        ownerOnly: true,
        icon: 'M12 3v12M7 10l5 5 5-5M5 19h14M4 5h4M16 5h4',
      },
      {
        to: '/agent-upgrades',
        label: '探针升级',
        ownerOnly: true,
        icon: 'M12 3v12M7 8l5-5 5 5M5 15v5h14v-5M8 12h8',
      },
      {
        to: '/agent-maintenance-upgrades',
        label: '维护工具升级',
        ownerOnly: true,
        icon: 'M5 5h14v5H5zM8 10v9h8v-9M9 7h6M10 14h4M12 3v2',
      },
      {
        to: '/agent-configs',
        label: '探针配置',
        ownerOnly: true,
        icon: 'M5 4h14v6H5zM5 14h14v6H5zM9 7h6M8 17h2M14 17h2',
      },
      {
        to: '/sites',
        label: '站点',
        icon: 'M3 5h18v14H3zM3 9h18M7 5v4M9 14h6M12 11v6',
      },
    ],
  },
  {
    title: '情报',
    items: [
      {
        to: '/threat-intel',
        label: '威胁情报',
        icon: 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18ZM3 12h18M12 3c2.5 2.5 3.8 5.7 3.8 9S14.5 18.5 12 21M12 3C9.5 5.5 8.2 8.7 8.2 12S9.5 18.5 12 21',
      },
    ],
  },
  {
    title: '配置',
    items: [
      {
        to: '/rules',
        label: '检测规则',
        icon: 'M4 5h16v4H4zM4 11h16v8H4zM8 14h4M15 14h1M8 17h6',
      },
      {
        to: '/alert-settings',
        label: '告警策略',
        icon: 'M4 7h10M18 7h2M4 12h2M10 12h10M4 17h7M15 17h5M14 5v4M6 10v4M11 15v4',
      },
      {
        to: '/settings',
        label: '系统设置',
        icon: 'M12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8ZM4 12h2M18 12h2M12 4v2M12 18v2M6.3 6.3l1.4 1.4M16.3 16.3l1.4 1.4M17.7 6.3l-1.4 1.4M7.7 16.3l-1.4 1.4',
      },
      {
        to: '/accounts',
        label: '账号管理',
        ownerOnly: true,
        icon: 'M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2M9 11a4 4 0 1 0 0-8 4 4 0 0 0 0 8ZM19 8v6M16 11h6',
      },
      {
        to: '/audit-activities',
        label: '审计活动',
        adminOnly: true,
        icon: 'M5 3h14v18H5zM9 7h6M9 11h6M9 15h4M3 7h2M3 11h2M3 15h2',
      },
    ],
  },
]

const route = useRoute()
const router = useRouter()
const auth = useAuthStore()
const notifications = useNotificationStore()
const NOTIFICATION_POLL_MS = 60_000
let notificationPollTimer: number | null = null
let notificationRefreshInFlight = false

const notificationBadge = computed(() => {
  const count = notifications.unreadCount
  if (count === null || count < 1) return ''
  return count > 99 ? '99+' : String(count)
})

async function refreshNotificationBadge(): Promise<void> {
  if (document.visibilityState !== 'visible' || notificationRefreshInFlight) return
  notificationRefreshInFlight = true
  try {
    await notifications.refreshUnreadCount()
  } finally {
    notificationRefreshInFlight = false
  }
}

function stopNotificationPolling(): void {
  if (notificationPollTimer === null) return
  window.clearInterval(notificationPollTimer)
  notificationPollTimer = null
}

function startNotificationPolling(): void {
  if (document.visibilityState !== 'visible' || notificationPollTimer !== null) return
  notificationPollTimer = window.setInterval(() => {
    void refreshNotificationBadge()
  }, NOTIFICATION_POLL_MS)
}

function onNotificationVisibilityChange(): void {
  if (document.visibilityState !== 'visible') {
    stopNotificationPolling()
    return
  }
  void refreshNotificationBadge()
  startNotificationPolling()
}

onMounted(() => {
  // A remounted shell may belong to a different login. Hide any prior snapshot
  // before asking the JWT-scoped endpoint for the current user's exact count.
  notifications.reset()
  document.addEventListener('visibilitychange', onNotificationVisibilityChange)
  if (document.visibilityState === 'visible') {
    void refreshNotificationBadge()
    startNotificationPolling()
  }
})

onBeforeUnmount(() => {
  stopNotificationPolling()
  document.removeEventListener('visibilitychange', onNotificationVisibilityChange)
  notifications.reset()
})

const pageTitle = computed(() => (route.meta.title as string | undefined) ?? '')
const roleLabel = computed(() => {
  const map: Record<string, string> = {
    owner: '组织所有者',
    admin: '管理员',
    analyst: '分析师',
    viewer: '只读',
  }
  return map[auth.role] ?? auth.role ?? '用户'
})

const menuOpen = ref(false)

async function logout() {
  stopNotificationPolling()
  notifications.reset()
  await auth.signOut()
  router.push({ name: 'login' })
}

// True when the current route is (or is under) the item's path — so
// /servers/:id keeps 服务器 highlighted.
function isActive(to: string): boolean {
  if (to === '/') return route.path === '/'
  return route.path === to || route.path.startsWith(to + '/')
}
</script>

<template>
  <div class="shell">
    <aside class="sidebar">
      <div class="brand">
        <span class="brand-mark" aria-hidden="true">
          <svg viewBox="0 0 24 24" width="22" height="22">
            <path
              fill="none"
              stroke="currentColor"
              stroke-width="2"
              stroke-linejoin="round"
              d="M12 2 4 5v6c0 5 3.4 8.9 8 10 4.6-1.1 8-5 8-10V5l-8-3Z"
            />
            <path fill="none" stroke="currentColor" stroke-width="2" d="m8.5 12 2.5 2.5 4.5-5" />
          </svg>
        </span>
        <span class="brand-name">SentinelEDR</span>
      </div>

      <nav class="nav">
        <div v-for="group in groups" :key="group.title" class="nav-group">
          <div class="nav-group-title">{{ group.title }}</div>
          <RouterLink
            v-for="item in group.items.filter(
              (entry) =>
                (!entry.ownerOnly || auth.role === 'owner') &&
                (!entry.adminOnly || auth.role === 'admin' || auth.role === 'owner'),
            )"
            :key="item.to"
            :to="item.to"
            class="nav-item"
            :class="{ active: isActive(item.to) }"
            :aria-label="item.label"
            :title="item.label"
          >
            <svg class="nav-icon" viewBox="0 0 24 24" width="18" height="18" aria-hidden="true">
              <path
                :d="item.icon"
                fill="none"
                stroke="currentColor"
                stroke-width="1.7"
                stroke-linecap="round"
                stroke-linejoin="round"
              />
            </svg>
            <span>{{ item.label }}</span>
            <span
              v-if="item.to === '/notifications' && notificationBadge"
              class="notification-badge"
              :title="`未读通知 ${notifications.unreadCount} 条`"
              :aria-label="`未读通知 ${notifications.unreadCount} 条`"
            >
              {{ notificationBadge }}
            </span>
          </RouterLink>
        </div>
      </nav>

      <div class="sidebar-foot faint">v0.1 · 控制台</div>
    </aside>

    <div class="main">
      <header class="topbar">
        <h1 class="topbar-title">{{ pageTitle }}</h1>
        <div class="topbar-right">
          <div class="usermenu" @click="menuOpen = !menuOpen" @keydown.esc="menuOpen = false">
            <button class="usermenu-btn" type="button">
              <span class="avatar" aria-hidden="true">{{
                (auth.username || '?').slice(0, 1).toUpperCase()
              }}</span>
              <span class="usermenu-meta">
                <span class="usermenu-name">{{ auth.username || '未登录' }}</span>
                <span class="usermenu-role faint">{{ roleLabel }}</span>
              </span>
            </button>
            <div v-if="menuOpen" class="usermenu-pop card">
              <RouterLink class="usermenu-link" to="/settings#account" @click="menuOpen = false">
                账户与密码
              </RouterLink>
              <button class="usermenu-action" type="button" @click.stop="logout">退出登录</button>
            </div>
          </div>
        </div>
      </header>

      <main class="content">
        <slot />
      </main>
    </div>
  </div>
</template>

<style scoped>
.shell {
  display: flex;
  height: 100%;
}
.sidebar {
  width: var(--sidebar-w);
  flex-shrink: 0;
  background: var(--c-surface);
  border-right: 1px solid var(--c-border);
  display: flex;
  flex-direction: column;
  height: 100%;
  position: sticky;
  top: 0;
}
.brand {
  display: flex;
  align-items: center;
  gap: var(--sp-2);
  height: var(--topbar-h);
  padding: 0 var(--sp-4);
  border-bottom: 1px solid var(--c-border);
  color: var(--c-accent);
}
.brand-name {
  font-size: var(--fs-lg);
  font-weight: 700;
  letter-spacing: 0.02em;
  color: var(--c-text);
}
.nav {
  flex: 1;
  overflow-y: auto;
  padding: var(--sp-4) var(--sp-3);
}
.nav-group + .nav-group {
  margin-top: var(--sp-5);
}
.nav-group-title {
  font-size: var(--fs-xs);
  text-transform: uppercase;
  letter-spacing: 0.08em;
  color: var(--c-text-faint);
  padding: 0 var(--sp-3);
  margin-bottom: var(--sp-2);
}
.nav-item {
  display: flex;
  align-items: center;
  gap: var(--sp-3);
  padding: var(--sp-2) var(--sp-3);
  border-radius: var(--r-md);
  color: var(--c-text-muted);
  font-size: var(--fs-md);
  font-weight: 500;
  margin-bottom: 2px;
  transition:
    background var(--t-fast),
    color var(--t-fast);
}
.nav-item:hover {
  background: var(--c-surface-2);
  color: var(--c-text);
}
.nav-item.active {
  background: var(--c-accent-soft);
  color: var(--c-accent);
}
.nav-icon {
  flex-shrink: 0;
}
.notification-badge {
  min-width: 22px;
  height: 18px;
  margin-left: auto;
  padding: 0 6px;
  border: 1px solid color-mix(in srgb, var(--c-danger) 72%, var(--c-border));
  border-radius: 2px;
  background: color-mix(in srgb, var(--c-danger) 18%, var(--c-surface));
  color: var(--c-danger);
  font-family: var(--font-mono);
  font-size: 10px;
  font-weight: 700;
  line-height: 16px;
  text-align: center;
}
.sidebar-foot {
  padding: var(--sp-3) var(--sp-4);
  font-size: var(--fs-xs);
  border-top: 1px solid var(--c-border);
}
.main {
  flex: 1;
  min-width: 0;
  display: flex;
  flex-direction: column;
}
.topbar {
  height: var(--topbar-h);
  flex-shrink: 0;
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 0 var(--sp-5);
  border-bottom: 1px solid var(--c-border);
  background: color-mix(in srgb, var(--c-bg) 82%, transparent);
  backdrop-filter: blur(6px);
  position: sticky;
  top: 0;
  z-index: 10;
}
.topbar-title {
  font-size: var(--fs-xl);
  font-weight: 600;
}
.usermenu {
  position: relative;
}
.usermenu-btn {
  display: flex;
  align-items: center;
  gap: var(--sp-2);
  background: transparent;
  border: 1px solid transparent;
  border-radius: var(--r-md);
  padding: var(--sp-1) var(--sp-2);
  cursor: pointer;
  color: var(--c-text);
}
.usermenu-btn:hover {
  background: var(--c-surface-2);
}
.avatar {
  width: 28px;
  height: 28px;
  border-radius: var(--r-full);
  background: var(--c-accent);
  color: var(--c-text-inverse);
  display: grid;
  place-items: center;
  font-weight: 700;
  font-size: var(--fs-sm);
}
.usermenu-meta {
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  line-height: 1.2;
}
.usermenu-name {
  font-size: var(--fs-sm);
  font-weight: 600;
}
.usermenu-role {
  font-size: var(--fs-xs);
}
.usermenu-pop {
  position: absolute;
  right: 0;
  top: calc(100% + 6px);
  min-width: 140px;
  padding: var(--sp-2);
  box-shadow: var(--shadow-lg);
  z-index: 20;
}
.usermenu-action,
.usermenu-link {
  display: block;
  width: 100%;
  text-align: left;
  background: transparent;
  border: none;
  color: var(--c-text);
  padding: var(--sp-2) var(--sp-3);
  border-radius: var(--r-sm);
  cursor: pointer;
  font-size: var(--fs-md);
}
.usermenu-action:hover,
.usermenu-link:hover {
  background: var(--c-surface-3);
  color: var(--c-danger);
}
.content {
  flex: 1;
  overflow-y: auto;
}

@media (max-width: 760px) {
  .sidebar {
    width: 56px;
  }
  .brand {
    justify-content: center;
    padding: 0;
  }
  .brand-name,
  .nav-group-title,
  .nav-item > span:not(.notification-badge),
  .sidebar-foot,
  .usermenu-meta {
    display: none;
  }
  .nav {
    padding: var(--sp-3) var(--sp-2);
  }
  .nav-group + .nav-group {
    margin-top: var(--sp-3);
    padding-top: var(--sp-3);
    border-top: 1px solid var(--c-border);
  }
  .nav-item {
    position: relative;
    justify-content: center;
    gap: 0;
    min-height: 40px;
    padding: var(--sp-2);
  }
  .notification-badge {
    position: absolute;
    top: 1px;
    right: -3px;
    min-width: 16px;
    height: 16px;
    padding: 0 3px;
    font-size: 9px;
    line-height: 14px;
  }
  .topbar {
    padding: 0 var(--sp-3);
  }
  .topbar-title {
    overflow: hidden;
    max-width: calc(100vw - 128px);
    font-size: var(--fs-lg);
    text-overflow: ellipsis;
    white-space: nowrap;
  }
}
</style>
