import { describe, it, expect, vi, beforeEach } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import CommandsView from './CommandsView.vue'
import { listCommands } from '@/api'
import type { CommandView, KeysetList } from '@/api'

// Partial-mock the API barrel: override only the read binding, keep everything
// else real (ApiError, which useAsync's toMessage relies on, must stay callable).
vi.mock('@/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/api')>()
  return { ...actual, listCommands: vi.fn() }
})

const listCommandsMock = vi.mocked(listCommands)

function cmd(over: Partial<CommandView> = {}): CommandView {
  return {
    id: 'cmd-1',
    agent_id: 'agent-77',
    action: 'block_ip',
    ip: '45.9.148.99',
    reason: '暴力破解来源',
    status: 'acked',
    ttl_sec: 3600,
    created_at: '2026-08-07T09:00:00Z',
    ...over,
  }
}

function page(
  items: CommandView[],
  nextBefore?: string,
  nextBeforeId?: string,
): KeysetList<CommandView> {
  return {
    items,
    count: items.length,
    limit: 25,
    ...(nextBefore ? { next_before: nextBefore } : {}),
    ...(nextBeforeId ? { next_before_id: nextBeforeId } : {}),
  }
}

describe('CommandsView', () => {
  beforeEach(() => {
    listCommandsMock.mockReset()
  })

  it('loads on mount and renders a row per command with zh-CN labels', async () => {
    listCommandsMock.mockResolvedValueOnce(
      page([
        cmd(),
        cmd({ id: 'cmd-2', action: 'unblock_ip', status: 'pending', ip: '45.9.148.100' }),
      ]),
    )
    const w = mount(CommandsView)
    await flushPromises()

    expect(listCommandsMock).toHaveBeenCalledTimes(1)
    const rows = w.findAll('tbody tr')
    expect(rows).toHaveLength(2)
    // Action + status render as zh-CN labels, not raw wire enums.
    expect(w.text()).toContain('封禁 IP')
    expect(w.text()).toContain('解封 IP')
    expect(w.text()).toContain('已执行')
    expect(w.text()).toContain('待下发')
    expect(w.text()).toContain('45.9.148.99')
  })

  it('shows the empty state when no commands are returned', async () => {
    listCommandsMock.mockResolvedValueOnce(page([]))
    const w = mount(CommandsView)
    await flushPromises()
    expect(w.text()).toContain('暂无处置记录')
    expect(w.findAll('tbody tr')).toHaveLength(0)
  })

  it('reloads with the new status param when the status filter changes', async () => {
    listCommandsMock.mockResolvedValue(page([cmd()]))
    const w = mount(CommandsView)
    await flushPromises()
    expect(listCommandsMock).toHaveBeenCalledTimes(1)

    await w.get('#command-status').setValue('failed')
    await flushPromises()

    expect(listCommandsMock).toHaveBeenCalledTimes(2)
    expect(listCommandsMock.mock.calls[1][0]).toMatchObject({ status: 'failed', limit: 25 })
  })

  it('reloads with the action param when the action filter changes', async () => {
    listCommandsMock.mockResolvedValue(page([cmd()]))
    const w = mount(CommandsView)
    await flushPromises()

    await w.get('#command-action').setValue('unblock_ip')
    await flushPromises()

    expect(listCommandsMock).toHaveBeenCalledTimes(2)
    expect(listCommandsMock.mock.calls[1][0]).toMatchObject({ action: 'unblock_ip' })
  })

  it('loads more with paired cursors and fails closed on a legacy half cursor', async () => {
    const cursorTime = '2026-08-07T09:00:00Z'
    const cursorID = '33333333-3333-3333-3333-333333333333'
    listCommandsMock
      .mockResolvedValueOnce(page([cmd({ id: cursorID })], cursorTime, cursorID))
      .mockResolvedValueOnce(page([cmd({ id: '22222222-2222-2222-2222-222222222222' })]))
    const w = mount(CommandsView)
    await flushPromises()
    await w.get('.load-more button').trigger('click')
    await flushPromises()
    expect(listCommandsMock).toHaveBeenNthCalledWith(2, {
      limit: 25,
      before: cursorTime,
      before_id: cursorID,
    })
    expect(w.findAll('tbody tr')).toHaveLength(2)

    listCommandsMock.mockReset()
    listCommandsMock.mockResolvedValueOnce(page([cmd()], cursorTime))
    const legacy = mount(CommandsView)
    await flushPromises()
    expect(legacy.find('.load-more').exists()).toBe(false)
  })
})
