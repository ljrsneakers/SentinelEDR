import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { flushPromises, mount, RouterLinkStub } from '@vue/test-utils'
import RecordingDetailView from './RecordingDetailView.vue'
import { getRecording } from '@/api'
import type { StoredRecording, RecordingEvent } from '@/api'

// Partial-mock the API barrel: stub the one read this view issues on mount.
vi.mock('@/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/api')>()
  return { ...actual, getRecording: vi.fn() }
})
// Supply useRoute (recording id) but keep the rest of vue-router real.
vi.mock('vue-router', async (importOriginal) => {
  const actual = await importOriginal<typeof import('vue-router')>()
  return { ...actual, useRoute: () => ({ params: { id: 'rec-1' } }) }
})

const getRecordingMock = vi.mocked(getRecording)
const STEP_MS = 800 // mirrors the view's internal player cadence

function ev(over: Partial<RecordingEvent> = {}): RecordingEvent {
  return { ts: '2026-08-07T08:00:00Z', kind: 'exec', detail: 'cmd', ...over }
}

function recording(timeline: RecordingEvent[]): StoredRecording {
  return {
    id: 'rec-1',
    server_id: 'srv-1',
    session_kind: 'ssh_pty',
    actor_user: 'root',
    src_ip: '45.9.148.99',
    trace_key: 'sess:rec-1',
    event_count: timeline.length,
    started_at: '2026-08-07T08:00:00Z',
    ended_at: '2026-08-07T08:10:00Z',
    created_at: '2026-08-07T07:59:00Z',
    timeline,
  }
}

const threeEvents: RecordingEvent[] = [
  ev({ ts: '2026-08-07T08:00:00Z', kind: 'exec', detail: 'whoami' }),
  ev({ ts: '2026-08-07T08:01:00Z', kind: 'file', detail: 'cat /etc/passwd' }),
  ev({ ts: '2026-08-07T08:02:00Z', kind: 'net', detail: 'curl 45.9.148.99' }),
]

function mountView() {
  return mount(RecordingDetailView, { global: { stubs: { RouterLink: RouterLinkStub } } })
}

// Exact-text button lookup — the player controls are all plain <button>s.
function btn(w: ReturnType<typeof mountView>, text: string) {
  const found = w.findAll('button').find((b) => b.text() === text)
  if (!found) throw new Error(`button not found: ${text}`)
  return found
}

function pos(w: ReturnType<typeof mountView>): string {
  return w.find('.player-pos').text()
}

describe('RecordingDetailView', () => {
  beforeEach(() => {
    getRecordingMock.mockReset()
    getRecordingMock.mockResolvedValue(recording(threeEvents))
  })

  afterEach(() => {
    vi.useRealTimers()
    vi.restoreAllMocks()
  })

  it('加载录像并渲染会话元信息与动作时间线', async () => {
    const w = mountView()
    await flushPromises()

    expect(getRecordingMock).toHaveBeenCalledWith('rec-1')
    expect(w.text()).toContain('会话回放')
    expect(w.find('.meta-grid').exists()).toBe(true)
    expect(w.text()).toContain('rec-1')

    // Three timeline rows; player starts at the first step, only it highlighted.
    expect(w.findAll('.tl-row')).toHaveLength(3)
    expect(pos(w)).toBe('1 / 3')
    expect(w.findAll('.tl-row[data-state="on"]')).toHaveLength(1)
    expect(w.text()).toContain('whoami')
  })

  it('#4 回归：卸载时清理回放定时器，杜绝 setInterval 泄漏', async () => {
    const w = mountView()
    await flushPromises()

    // Start playback so a live interval handle exists, capture it…
    const setSpy = vi.spyOn(window, 'setInterval')
    await btn(w, '播放').trigger('click')
    expect(setSpy).toHaveBeenCalledTimes(1)
    const handle = setSpy.mock.results[0].value

    // …then prove onUnmounted clears exactly that handle. Without the cleanup the
    // interval would keep firing against a torn-down component (the leak M2.6t #4
    // fixed, which a param-only route change re-triggers via the keyed RouterView).
    const clearSpy = vi.spyOn(window, 'clearInterval')
    w.unmount()
    expect(clearSpy).toHaveBeenCalledWith(handle)
  })

  it('单步控制：下一步/上一步/重置移动游标并守边界', async () => {
    const w = mountView()
    await flushPromises()

    expect(pos(w)).toBe('1 / 3')
    await btn(w, '下一步').trigger('click')
    expect(pos(w)).toBe('2 / 3')
    await btn(w, '下一步').trigger('click')
    expect(pos(w)).toBe('3 / 3')
    // At the end the next control is disabled.
    expect(btn(w, '下一步').attributes('disabled')).toBeDefined()

    await btn(w, '上一步').trigger('click')
    expect(pos(w)).toBe('2 / 3')
    await btn(w, '重置').trigger('click')
    expect(pos(w)).toBe('1 / 3')
  })

  it('自动播放沿时间线推进并到末尾自动停止', async () => {
    const w = mountView()
    await flushPromises()

    // Switch to fake timers only after the load promise settled (avoids stalling
    // flushPromises, which schedules real macrotasks).
    vi.useFakeTimers()
    const toggle = w.find('.btn-primary')
    await toggle.trigger('click')
    expect(toggle.text()).toBe('暂停')

    // Three ticks: 0→1→2, then the terminal tick auto-stops.
    vi.advanceTimersByTime(STEP_MS * 3)
    await w.vm.$nextTick()

    expect(pos(w)).toBe('3 / 3')
    expect(w.find('.btn-primary').text()).toBe('播放')
  })

  it('空时间线：提示暂无事件且不渲染播放器', async () => {
    getRecordingMock.mockResolvedValue(recording([]))
    const w = mountView()
    await flushPromises()

    expect(w.text()).toContain('该录像暂无事件记录')
    expect(w.find('.player').exists()).toBe(false)
    expect(w.findAll('.tl-row')).toHaveLength(0)
  })

  it('数据刷新后播放器复位到起点（watch(data) 复位）', async () => {
    const w = mountView()
    await flushPromises()

    await btn(w, '下一步').trigger('click')
    expect(pos(w)).toBe('2 / 3')

    // Reload yields a fresh (shorter) recording; the data watcher must reset the
    // cursor so the previous session's position never bleeds into the new one.
    getRecordingMock.mockResolvedValue(recording([ev(), ev()]))
    await btn(w, '刷新').trigger('click')
    await flushPromises()

    expect(pos(w)).toBe('1 / 2')
  })
})
