/* eslint-disable vue/one-component-per-file --
   This is a test file, not an SFC: it intentionally declares two tiny probe
   components (keyed vs blank branch) to observe App's remount behavior. */
import { describe, it, expect, beforeEach } from 'vitest'
import { mount, flushPromises } from '@vue/test-utils'
import { createRouter, createMemoryHistory, type Router } from 'vue-router'
import { defineComponent, h } from 'vue'
import App from './App.vue'

// Regression guard for the `:key="route.path"` on App's <RouterView> (fixes the
// stale detail-view + leaked-timer defects from the M2.6t view audit). A
// param-only navigation (/servers/a → /servers/b) stays on the SAME route
// record, so vue-router reuses the component instance by default and onMounted
// never re-fires — leaving the previous server's data on screen. Keying the
// RouterView by route.path forces a full unmount/remount on every path change.
//
// Probe counts its own setup() invocations: 1 without the key (reused), 2 with
// it (remounted). BlankProbe covers the v-if (blank-layout) branch, which is
// keyed too.
let mounts = 0
const RouteProbe = defineComponent({
  name: 'RouteProbe',
  setup() {
    mounts += 1
    return () => h('div', { class: 'probe' }, 'probe')
  },
})

let blankMounts = 0
const BlankProbe = defineComponent({
  name: 'BlankProbe',
  setup() {
    blankMounts += 1
    return () => h('div', { class: 'blank-probe' }, 'blank')
  },
})

function newRouter(): Router {
  return createRouter({
    history: createMemoryHistory(),
    routes: [
      // No `layout` meta → App renders the AppLayout (non-blank) branch.
      { path: '/servers/:id', name: 'server', component: RouteProbe },
      // layout:'blank' → App renders the bare RouterView branch.
      { path: '/login', name: 'login', component: BlankProbe, meta: { layout: 'blank' } },
    ],
  })
}

// Passthrough stub so the non-blank branch renders its RouterView child without
// pulling the real shell (which drags in the nav + auth store).
const AppLayoutStub = { name: 'AppLayout', template: '<div class="layout"><slot /></div>' }

describe('App shell', () => {
  beforeEach(() => {
    mounts = 0
    blankMounts = 0
  })

  it('remounts the routed view when only the path param changes (keyed RouterView)', async () => {
    const router = newRouter()
    router.push('/servers/a')
    await router.isReady()

    const w = mount(App, {
      global: { plugins: [router], stubs: { AppLayout: AppLayoutStub } },
    })
    await flushPromises()

    // Rendered inside the AppLayout wrapper on first load.
    expect(mounts).toBe(1)
    expect(w.find('.layout .probe').exists()).toBe(true)

    // Same route record, different :id — the key (route.path) changes, so the old
    // instance is torn down and a fresh one mounts. Without the key this stays 1.
    await router.push('/servers/b')
    await flushPromises()
    expect(mounts).toBe(2)
  })

  it('renders blank-layout routes bare (no AppLayout wrapper) and keys them too', async () => {
    const router = newRouter()
    router.push('/login')
    await router.isReady()

    const w = mount(App, {
      global: { plugins: [router], stubs: { AppLayout: AppLayoutStub } },
    })
    await flushPromises()

    expect(blankMounts).toBe(1)
    // Blank branch: the view is NOT wrapped in .layout.
    expect(w.find('.layout').exists()).toBe(false)
    expect(w.find('.blank-probe').exists()).toBe(true)
  })
})
