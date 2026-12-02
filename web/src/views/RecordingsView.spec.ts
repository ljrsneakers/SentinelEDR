import { beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import RecordingsView from './RecordingsView.vue'
import { listRecordings } from '@/api'
import type { KeysetList, RecordingMeta } from '@/api'

vi.mock('@/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/api')>()
  return { ...actual, listRecordings: vi.fn() }
})
vi.mock('vue-router', async (importOriginal) => {
  const actual = await importOriginal<typeof import('vue-router')>()
  return { ...actual, useRouter: () => ({ push: vi.fn() }) }
})

const listRecordingsMock = vi.mocked(listRecordings)

function recording(id: string, createdAt: string): RecordingMeta {
  return {
    id,
    server_id: '13500000-0000-4000-8000-000000000013',
    session_kind: 'ssh_pty',
    event_count: 0,
    created_at: createdAt,
  }
}

function page(
  items: RecordingMeta[],
  nextBefore?: string,
  nextBeforeId?: string,
): KeysetList<RecordingMeta> {
  return {
    items,
    count: items.length,
    limit: 25,
    ...(nextBefore ? { next_before: nextBefore } : {}),
    ...(nextBeforeId ? { next_before_id: nextBeforeId } : {}),
  }
}

describe('RecordingsView keyset pagination', () => {
  beforeEach(() => listRecordingsMock.mockReset())

  it('uses both cursor fields for load-more and appends rows', async () => {
    listRecordingsMock
      .mockResolvedValueOnce(
        page([recording('r2', '2026-08-18T08:00:00Z')], '2026-08-18T08:00:00Z', 'r2'),
      )
      .mockResolvedValueOnce(page([recording('r1', '2026-08-18T07:00:00Z')]))
    const wrapper = mount(RecordingsView)
    await flushPromises()

    await wrapper.find('.load-more button').trigger('click')
    await flushPromises()

    expect(listRecordingsMock).toHaveBeenNthCalledWith(1, {
      session_kind: undefined,
      server_id: undefined,
      trace_key: undefined,
      limit: 25,
    })
    expect(listRecordingsMock).toHaveBeenNthCalledWith(2, {
      session_kind: undefined,
      server_id: undefined,
      trace_key: undefined,
      limit: 25,
      before: '2026-08-18T08:00:00Z',
      before_id: 'r2',
    })
    expect(wrapper.findAll('tbody tr')).toHaveLength(2)
  })

  it('resets accumulated rows and both cursors when filters change', async () => {
    listRecordingsMock
      .mockResolvedValueOnce(
        page([recording('r2', '2026-08-18T08:00:00Z')], '2026-08-18T08:00:00Z', 'r2'),
      )
      .mockResolvedValueOnce(page([recording('r1', '2026-08-18T07:00:00Z')]))
    const wrapper = mount(RecordingsView)
    await flushPromises()

    await wrapper.find('select[aria-label="会话类型"]').setValue('webshell')
    await flushPromises()

    expect(listRecordingsMock).toHaveBeenLastCalledWith({
      session_kind: 'webshell',
      server_id: undefined,
      trace_key: undefined,
      limit: 25,
    })
    expect(wrapper.findAll('tbody tr')).toHaveLength(1)
    expect(wrapper.find('.load-more').exists()).toBe(false)
  })

  it('does not expose load-more when the server returns only half a cursor', async () => {
    listRecordingsMock.mockResolvedValueOnce(
      page([recording('r2', '2026-08-18T08:00:00Z')], '2026-08-18T08:00:00Z'),
    )
    const wrapper = mount(RecordingsView)
    await flushPromises()
    expect(wrapper.find('.load-more').exists()).toBe(false)
  })
})
