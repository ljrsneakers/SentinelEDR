import { describe, it, expect } from 'vitest'
import { mount } from '@vue/test-utils'
import AsyncState from './AsyncState.vue'

const content = { default: '<div class="content">happy path</div>' }

describe('AsyncState', () => {
  it('renders the default slot when there is nothing to signal', () => {
    const w = mount(AsyncState, { slots: content })
    expect(w.find('.content').exists()).toBe(true)
    expect(w.find('.state').exists()).toBe(false)
  })

  it('shows the error message with a retry button that emits retry', async () => {
    const w = mount(AsyncState, { props: { error: '加载失败：500' }, slots: content })
    expect(w.find('.state-error').exists()).toBe(true)
    expect(w.find('.state-msg').text()).toBe('加载失败：500')
    // Error state hides the happy-path content.
    expect(w.find('.content').exists()).toBe(false)

    await w.find('.state-error button').trigger('click')
    expect(w.emitted('retry')).toHaveLength(1)
  })

  it('gives error precedence over loading, empty, and content', () => {
    const w = mount(AsyncState, {
      props: { error: 'boom', loading: true, empty: true },
      slots: content,
    })
    expect(w.find('.state-error').exists()).toBe(true)
    expect(w.find('.state-loading').exists()).toBe(false)
    expect(w.find('.state-empty').exists()).toBe(false)
  })

  it('shows the spinner and default loading text while loading', () => {
    const w = mount(AsyncState, { props: { loading: true }, slots: content })
    expect(w.find('.state-loading').exists()).toBe(true)
    expect(w.find('.spinner').exists()).toBe(true)
    expect(w.find('.state-msg').text()).toBe('加载中…')
    expect(w.find('.content').exists()).toBe(false)
  })

  it('honors a custom loadingText', () => {
    const w = mount(AsyncState, { props: { loading: true, loadingText: '正在拉取探针…' } })
    expect(w.find('.state-msg').text()).toBe('正在拉取探针…')
  })

  it('gives loading precedence over empty and content', () => {
    const w = mount(AsyncState, { props: { loading: true, empty: true }, slots: content })
    expect(w.find('.state-loading').exists()).toBe(true)
    expect(w.find('.state-empty').exists()).toBe(false)
  })

  it('shows the empty state with default and custom text, above the content slot', () => {
    const dflt = mount(AsyncState, { props: { empty: true }, slots: content })
    expect(dflt.find('.state-empty').exists()).toBe(true)
    expect(dflt.find('.state-msg').text()).toBe('暂无数据')
    // Empty outranks the happy-path slot.
    expect(dflt.find('.content').exists()).toBe(false)

    const custom = mount(AsyncState, { props: { empty: true, emptyText: '没有匹配的告警' } })
    expect(custom.find('.state-msg').text()).toBe('没有匹配的告警')
  })
})
