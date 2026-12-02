// Application router. History mode (nginx/dev-proxy both fall back to
// index.html), with a global guard that gates every non-public route behind an
// authenticated session and bounces logged-in users away from /login.
//
// Views are lazy-loaded so the initial bundle stays small; each route chunk is
// fetched on first navigation.

import { createRouter, createWebHistory, type RouteRecordRaw } from 'vue-router'
import { useAuthStore } from '@/stores/auth'

const routes: RouteRecordRaw[] = [
  {
    path: '/login',
    name: 'login',
    component: () => import('@/views/LoginView.vue'),
    meta: { public: true, layout: 'blank' },
  },
  {
    path: '/change-password',
    name: 'change-password',
    component: () => import('@/views/PasswordChangeView.vue'),
    meta: { title: '首次修改密码', layout: 'blank', passwordChangeOnly: true },
  },
  {
    path: '/',
    name: 'dashboard',
    component: () => import('@/views/DashboardView.vue'),
    meta: { title: '概览' },
  },
  {
    path: '/findings',
    name: 'findings',
    component: () => import('@/views/FindingsView.vue'),
    meta: { title: '威胁告警' },
  },
  {
    path: '/notifications',
    name: 'notifications',
    component: () => import('@/views/NotificationsView.vue'),
    meta: { title: '通知中心' },
  },
  {
    path: '/findings/:id',
    name: 'finding-detail',
    component: () => import('@/views/FindingsView.vue'),
    meta: { title: '告警详情' },
  },
  {
    path: '/servers',
    name: 'servers',
    component: () => import('@/views/ServersView.vue'),
    meta: { title: '服务器资产' },
  },
  {
    path: '/servers/:id',
    name: 'server-detail',
    component: () => import('@/views/ServerDetailView.vue'),
    meta: { title: '服务器详情' },
  },
  {
    path: '/agents',
    name: 'agents',
    component: () => import('@/views/AgentsView.vue'),
    meta: { title: '探针管理' },
  },
  {
    path: '/agent-installers',
    name: 'agent-installers',
    component: () => import('@/views/AgentInstallersView.vue'),
    meta: { title: '安装新探针', ownerOnly: true },
  },
  {
    path: '/agents/:id',
    name: 'agent-detail',
    component: () => import('@/views/AgentDetailView.vue'),
    meta: { title: '探针详情' },
  },
  {
    path: '/agent-upgrades',
    name: 'agent-upgrades',
    component: () => import('@/views/AgentUpgradesView.vue'),
    meta: { title: '探针升级', ownerOnly: true },
  },
  {
    path: '/agent-maintenance-upgrades',
    name: 'agent-maintenance-upgrades',
    component: () => import('@/views/AgentMaintenanceUpgradesView.vue'),
    meta: { title: '维护工具升级', ownerOnly: true },
  },
  {
    path: '/agent-configs',
    name: 'agent-configs',
    component: () => import('@/views/AgentConfigsView.vue'),
    meta: { title: '探针配置', ownerOnly: true },
  },
  {
    path: '/sites',
    name: 'sites',
    component: () => import('@/views/SitesView.vue'),
    meta: { title: '站点资产' },
  },
  {
    path: '/sites/:id',
    name: 'site-detail',
    component: () => import('@/views/SiteDetailView.vue'),
    meta: { title: '站点详情' },
  },
  {
    path: '/events',
    name: 'events',
    component: () => import('@/views/EventsView.vue'),
    meta: { title: '原始事件' },
  },
  {
    path: '/events/:id',
    name: 'event-detail',
    component: () => import('@/views/EventDetailView.vue'),
    meta: { title: '事件详情' },
  },
  {
    path: '/host-responses/:id',
    name: 'host-response-status',
    component: () => import('@/views/HostResponseStatusView.vue'),
    meta: { title: '主机处置账本', adminOnly: true },
  },
  {
    path: '/chains',
    name: 'chains',
    component: () => import('@/views/ChainsView.vue'),
    meta: { title: '攻击链溯源' },
  },
  {
    path: '/chains/:id',
    name: 'chain-detail',
    component: () => import('@/views/ChainDetailView.vue'),
    meta: { title: '攻击链详情' },
  },
  {
    path: '/commands',
    name: 'commands',
    component: () => import('@/views/CommandsView.vue'),
    meta: { title: '处置记录' },
  },
  {
    path: '/reports',
    name: 'reports',
    component: () => import('@/views/ReportsView.vue'),
    meta: { title: '安全报告' },
  },
  {
    path: '/reports/:id',
    name: 'report-detail',
    component: () => import('@/views/ReportDetailView.vue'),
    meta: { title: '报告详情' },
  },
  {
    path: '/recordings',
    name: 'recordings',
    component: () => import('@/views/RecordingsView.vue'),
    meta: { title: '行为录像' },
  },
  {
    path: '/recordings/:id',
    name: 'recording-detail',
    component: () => import('@/views/RecordingDetailView.vue'),
    meta: { title: '录像回放' },
  },
  {
    path: '/threat-intel',
    name: 'threat-intel',
    component: () => import('@/views/ThreatIntelView.vue'),
    meta: { title: '威胁情报' },
  },
  {
    path: '/rules',
    name: 'rules',
    component: () => import('@/views/RulesView.vue'),
    meta: { title: '检测规则' },
  },
  {
    path: '/alert-settings',
    name: 'alert-settings',
    component: () => import('@/views/AlertSettingsView.vue'),
    meta: { title: '告警策略' },
  },
  {
    path: '/settings',
    name: 'settings',
    component: () => import('@/views/SettingsView.vue'),
    meta: { title: '系统设置' },
  },
  {
    path: '/accounts',
    name: 'accounts',
    component: () => import('@/views/AccountsView.vue'),
    meta: { title: '账号管理', ownerOnly: true },
  },
  {
    path: '/audit-activities',
    name: 'audit-activities',
    component: () => import('@/views/AuditActivitiesView.vue'),
    meta: { title: '审计活动', adminOnly: true },
  },
  {
    path: '/:pathMatch(.*)*',
    name: 'not-found',
    component: () => import('@/views/NotFoundView.vue'),
    meta: { public: true, title: '页面未找到' },
  },
]

export const router = createRouter({
  history: createWebHistory(),
  routes,
  scrollBehavior() {
    return { top: 0 }
  },
})

// Global auth guard. Public routes pass through; everything else requires a
// valid session. An authenticated user hitting /login is sent to the dashboard.
router.beforeEach(async (to) => {
  const auth = useAuthStore()
  await auth.ensureRestored()
  const isPublic = to.meta.public === true

  if (!isPublic && !auth.isAuthenticated) {
    return { name: 'login', query: { redirect: to.fullPath } }
  }
  if (auth.isAuthenticated && auth.mustChangePassword && to.name !== 'change-password') {
    return { name: 'change-password' }
  }
  if (to.name === 'change-password' && auth.isAuthenticated && !auth.mustChangePassword) {
    return { name: 'dashboard' }
  }
  if (to.meta.ownerOnly === true && auth.role !== 'owner') {
    return { name: 'dashboard' }
  }
  if (to.meta.adminOnly === true && auth.role !== 'admin' && auth.role !== 'owner') {
    return { name: 'dashboard' }
  }
  if (to.name === 'login' && auth.isAuthenticated) {
    return { name: 'dashboard' }
  }
  return true
})

// Keep the document title in sync with the active route.
router.afterEach((to) => {
  const title = (to.meta.title as string | undefined) ?? ''
  document.title = title ? `${title} · SentinelEDR` : 'SentinelEDR 控制台'
})

export default router
