import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { flushPromises, mount, RouterLinkStub, type VueWrapper } from '@vue/test-utils'
import AppLayout from './AppLayout.vue'

const { pushMock, logoutMock, resetNotificationsMock, refreshNotificationsMock } = vi.hoisted(
  () => ({
    pushMock: vi.fn(),
    logoutMock: vi.fn(),
    resetNotificationsMock: vi.fn(),
    refreshNotificationsMock: vi.fn(),
  }),
)

let routePath = '/'
let routeMeta: Record<string, unknown> = { title: '安全概览' }
vi.mock('vue-router', async (importOriginal) => {
  const actual = await importOriginal<typeof import('vue-router')>()
  return {
    ...actual,
    useRoute: () => ({ path: routePath, meta: routeMeta }),
    useRouter: () => ({ push: pushMock }),
  }
})

let authState: { role: string; username: string; signOut: () => Promise<void> }
vi.mock('@/stores/auth', () => ({ useAuthStore: () => authState }))
let notificationState: {
  unreadCount: number | null
  reset: () => void
  refreshUnreadCount: () => Promise<boolean>
}
vi.mock('@/stores/notifications', () => ({ useNotificationStore: () => notificationState }))

const mountedWrappers: VueWrapper[] = []

function mountShell(slot = '<p class="probe">内容</p>') {
  const wrapper = mount(AppLayout, {
    slots: { default: slot },
    global: { stubs: { RouterLink: RouterLinkStub } },
  })
  mountedWrappers.push(wrapper)
  return wrapper
}

// Locate a nav link by its target path (RouterLinkStub exposes the `to` prop).
function navItem(w: ReturnType<typeof mountShell>, to: string) {
  const link = w.findAllComponents(RouterLinkStub).find((l) => l.props('to') === to)
  if (!link) throw new Error(`nav link not found: ${to}`)
  return link
}

function isActive(w: ReturnType<typeof mountShell>, to: string): boolean {
  return navItem(w, to).classes().includes('active')
}

describe('AppLayout', () => {
  beforeEach(() => {
    Object.defineProperty(document, 'visibilityState', { configurable: true, value: 'visible' })
    routePath = '/'
    routeMeta = { title: '安全概览' }
    authState = { role: 'analyst', username: 'alice', signOut: logoutMock }
    notificationState = {
      unreadCount: null,
      reset: resetNotificationsMock,
      refreshUnreadCount: refreshNotificationsMock,
    }
    pushMock.mockReset()
    logoutMock.mockReset()
    resetNotificationsMock.mockReset()
    refreshNotificationsMock.mockReset().mockResolvedValue(true)
  })

  afterEach(() => {
    for (const wrapper of mountedWrappers.splice(0)) wrapper.unmount()
    vi.useRealTimers()
  })

  it('根路由只在精确 / 时高亮，不误染其他条目', async () => {
    routePath = '/'
    const w = mountShell()

    // '/' is exact-match only — otherwise it would light up on every route.
    expect(isActive(w, '/')).toBe(true)
    expect(isActive(w, '/findings')).toBe(false)
    expect(isActive(w, '/servers')).toBe(false)
  })

  it('子路由保持父项高亮：/servers/:id 仍点亮「服务器」', async () => {
    routePath = '/servers/abc-123'
    const w = mountShell()

    // startsWith(to + '/') keeps the parent lit on a detail route…
    expect(isActive(w, '/servers')).toBe(true)
    // …while '/' stays dark (exact-only) and siblings are unaffected.
    expect(isActive(w, '/')).toBe(false)
    expect(isActive(w, '/agents')).toBe(false)
  })

  it('相邻前缀不误伤：/servers-foo 不点亮「服务器」', async () => {
    // The trailing-slash guard is the whole point — a plain startsWith(to) would
    // wrongly light 服务器 here. This pins that off-by-one shut.
    routePath = '/servers-foo'
    const w = mountShell()

    expect(isActive(w, '/servers')).toBe(false)
  })

  it('精确列表路由本身即高亮', async () => {
    routePath = '/findings'
    const w = mountShell()

    expect(isActive(w, '/findings')).toBe(true)
    expect(isActive(w, '/chains')).toBe(false)
  })

  it('加载本人精确未读数并用有界侧栏徽标显示', async () => {
    notificationState.unreadCount = 100
    const w = mountShell()
    expect(resetNotificationsMock).toHaveBeenCalledTimes(1)
    expect(refreshNotificationsMock).toHaveBeenCalledTimes(1)
    const badge = navItem(w, '/notifications').get('.notification-badge')
    expect(badge.text()).toBe('99+')
    expect(badge.attributes('aria-label')).toBe('未读通知 100 条')

    notificationState.unreadCount = 0
    expect(mountShell().find('.notification-badge').exists()).toBe(false)
  })

  it('仅在前台每 60 秒刷新一次且卸载后停止', async () => {
    vi.useFakeTimers()
    const w = mountShell()
    expect(refreshNotificationsMock).toHaveBeenCalledTimes(1)
    await flushPromises()

    await vi.advanceTimersByTimeAsync(60_000)
    expect(refreshNotificationsMock).toHaveBeenCalledTimes(2)
    await vi.advanceTimersByTimeAsync(120_000)
    expect(refreshNotificationsMock).toHaveBeenCalledTimes(4)

    w.unmount()
    await vi.advanceTimersByTimeAsync(120_000)
    expect(refreshNotificationsMock).toHaveBeenCalledTimes(4)
    expect(resetNotificationsMock).toHaveBeenCalledTimes(2)
  })

  it('后台暂停，恢复可见时立即刷新并重新启动周期', async () => {
    vi.useFakeTimers()
    Object.defineProperty(document, 'visibilityState', { configurable: true, value: 'hidden' })
    mountShell()
    await vi.advanceTimersByTimeAsync(180_000)
    expect(refreshNotificationsMock).not.toHaveBeenCalled()

    Object.defineProperty(document, 'visibilityState', { configurable: true, value: 'visible' })
    document.dispatchEvent(new Event('visibilitychange'))
    expect(refreshNotificationsMock).toHaveBeenCalledTimes(1)
    await flushPromises()
    await vi.advanceTimersByTimeAsync(60_000)
    expect(refreshNotificationsMock).toHaveBeenCalledTimes(2)
  })

  it('在途刷新期间多个 tick 仍保持 single-flight', async () => {
    vi.useFakeTimers()
    let resolve!: (value: boolean) => void
    refreshNotificationsMock.mockImplementation(() => new Promise((done) => (resolve = done)))
    mountShell()
    expect(refreshNotificationsMock).toHaveBeenCalledTimes(1)

    await vi.advanceTimersByTimeAsync(180_000)
    expect(refreshNotificationsMock).toHaveBeenCalledTimes(1)
    resolve(true)
    await flushPromises()
    await vi.advanceTimersByTimeAsync(60_000)
    expect(refreshNotificationsMock).toHaveBeenCalledTimes(2)
  })

  it('页标题取自 route.meta.title，缺省回退空串', async () => {
    routeMeta = { title: '威胁告警' }
    const withTitle = mountShell()
    expect(withTitle.find('.topbar-title').text()).toBe('威胁告警')

    routeMeta = {}
    const noTitle = mountShell()
    expect(noTitle.find('.topbar-title').text()).toBe('')
  })

  it('角色标签中文映射，未知角色回退原值', async () => {
    const cases: Array<[string, string]> = [
      ['owner', '组织所有者'],
      ['admin', '管理员'],
      ['analyst', '分析师'],
      ['viewer', '只读'],
      ['root', 'root'], // unmapped → raw role verbatim
    ]
    for (const [role, label] of cases) {
      authState = { role, username: 'alice', signOut: logoutMock }
      const w = mountShell()
      expect(w.find('.usermenu-role').text()).toBe(label)
    }
  })

  it('配置分组包含告警策略并在对应路由高亮', async () => {
    routePath = '/alert-settings'
    const w = mountShell()

    expect(navItem(w, '/alert-settings').text()).toContain('告警策略')
    expect(navItem(w, '/rules').text()).toContain('检测规则')
    expect(isActive(w, '/alert-settings')).toBe(true)
    expect(isActive(w, '/threat-intel')).toBe(false)
  })

  it('资产分组包含站点目录并在详情路由保持高亮', () => {
    routePath = '/sites/30000000-0000-4000-8000-000000000001'
    const w = mountShell()
    expect(navItem(w, '/sites').text()).toContain('站点')
    expect(isActive(w, '/sites')).toBe(true)
    expect(isActive(w, '/servers')).toBe(false)
  })

  it('威胁检测分组包含原始事件并在复合身份详情保持高亮', () => {
    routePath = '/events/42'
    const w = mountShell()
    expect(navItem(w, '/events').text()).toContain('原始事件')
    expect(isActive(w, '/events')).toBe(true)
    expect(isActive(w, '/findings')).toBe(false)
  })

  it('账号管理导航仅向 owner 显示', () => {
    expect(mountShell().text()).not.toContain('账号管理')
    authState = { role: 'owner', username: 'alice', signOut: logoutMock }
    expect(navItem(mountShell(), '/accounts').text()).toContain('账号管理')
  })

  it('审计活动导航仅向 admin 与 owner 显示', () => {
    expect(mountShell().text()).not.toContain('审计活动')
    authState = { role: 'admin', username: 'alice', signOut: logoutMock }
    expect(navItem(mountShell(), '/audit-activities').text()).toContain('审计活动')
    authState = { role: 'owner', username: 'alice', signOut: logoutMock }
    expect(navItem(mountShell(), '/audit-activities').text()).toContain('审计活动')
  })

  it('头像取用户名首字母大写，缺省显示 ?', async () => {
    authState = { role: 'analyst', username: 'alice', signOut: logoutMock }
    expect(mountShell().find('.avatar').text()).toBe('A')

    authState = { role: 'analyst', username: '', signOut: logoutMock }
    expect(mountShell().find('.avatar').text()).toBe('?')
  })

  it('用户菜单默认收起，点击展开', async () => {
    const w = mountShell()
    expect(w.find('.usermenu-pop').exists()).toBe(false)

    await w.find('.usermenu').trigger('click')
    expect(w.find('.usermenu-pop').exists()).toBe(true)
  })

  it('登出：撤销浏览器会话后跳转登录页', async () => {
    vi.useFakeTimers()
    const w = mountShell()
    await flushPromises()
    await w.find('.usermenu').trigger('click')
    await w.find('.usermenu-action').trigger('click')

    expect(logoutMock).toHaveBeenCalledTimes(1)
    expect(pushMock).toHaveBeenCalledWith({ name: 'login' })
    expect(resetNotificationsMock).toHaveBeenCalledTimes(2)
    await vi.advanceTimersByTimeAsync(120_000)
    expect(refreshNotificationsMock).toHaveBeenCalledTimes(1)
  })

  it('默认插槽渲染进内容区', async () => {
    const w = mountShell('<section class="probe">研判面板</section>')
    expect(w.find('.content .probe').exists()).toBe(true)
    expect(w.find('.content').text()).toContain('研判面板')
  })
})
