import { describe, it, expect, vi, beforeEach } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import ResponseActionBar from './ResponseActionBar.vue'
import { blockIp, unblockIp } from '@/api'

// Partial-mock the API barrel: override only the two write verbs, keep everything
// else real (ApiError, which toMessage relies on via useAsync, must stay callable).
vi.mock('@/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/api')>()
  return { ...actual, blockIp: vi.fn(), unblockIp: vi.fn() }
})

const blockIpMock = vi.mocked(blockIp)
const unblockIpMock = vi.mocked(unblockIp)

const PROPS = { agentId: 'agent-1', ip: '45.9.148.99' }

function queued(action: 'block_ip' | 'unblock_ip') {
  return { id: 'cmd-1', agent_id: PROPS.agentId, action, ip: PROPS.ip, status: 'queued' as const }
}

describe('ResponseActionBar', () => {
  beforeEach(() => {
    blockIpMock.mockReset()
    unblockIpMock.mockReset()
  })

  it('arms a confirm step and does not enqueue on the first block click', async () => {
    const w = mount(ResponseActionBar, { props: PROPS })
    await w.get('[data-act="block"]').trigger('click')
    // No network yet — only the confirm affordance is shown.
    expect(blockIpMock).not.toHaveBeenCalled()
    expect(w.text()).toContain('确认封禁')
    expect(w.find('[data-act="confirm"]').exists()).toBe(true)
  })

  it('enqueues a block only after explicit confirm and shows the queued note', async () => {
    blockIpMock.mockResolvedValueOnce(queued('block_ip'))
    const w = mount(ResponseActionBar, { props: PROPS })
    await w.get('[data-act="block"]').trigger('click')
    await w.get('[data-act="confirm"]').trigger('click')
    await flushPromises()
    expect(blockIpMock).toHaveBeenCalledTimes(1)
    expect(blockIpMock).toHaveBeenCalledWith('agent-1', '45.9.148.99')
    expect(w.text()).toContain('封禁指令已下发')
    // A successful enqueue emits `done` with the action verb.
    expect(w.emitted('done')?.[0]).toEqual(['block_ip'])
  })

  it('reports a duplicate enqueue distinctly (idempotent no-op)', async () => {
    blockIpMock.mockResolvedValueOnce({ ...queued('block_ip'), id: '', status: 'duplicate' })
    const w = mount(ResponseActionBar, { props: PROPS })
    await w.get('[data-act="block"]').trigger('click')
    await w.get('[data-act="confirm"]').trigger('click')
    await flushPromises()
    expect(w.text()).toContain('封禁指令已在队列中')
  })

  it('cancels the confirm step without any network call', async () => {
    const w = mount(ResponseActionBar, { props: PROPS })
    await w.get('[data-act="block"]').trigger('click')
    await w.get('[data-act="cancel"]').trigger('click')
    expect(blockIpMock).not.toHaveBeenCalled()
    // Back to idle: both entry actions are visible again.
    expect(w.find('[data-act="block"]').exists()).toBe(true)
    expect(w.find('[data-act="unblock"]').exists()).toBe(true)
  })

  it('routes the unblock verb to unblockIp', async () => {
    unblockIpMock.mockResolvedValueOnce(queued('unblock_ip'))
    const w = mount(ResponseActionBar, { props: PROPS })
    await w.get('[data-act="unblock"]').trigger('click')
    await w.get('[data-act="confirm"]').trigger('click')
    await flushPromises()
    expect(unblockIpMock).toHaveBeenCalledTimes(1)
    expect(unblockIpMock).toHaveBeenCalledWith('agent-1', '45.9.148.99')
    expect(blockIpMock).not.toHaveBeenCalled()
    expect(w.text()).toContain('解封指令已下发')
  })

  it('surfaces the server error message and retries on demand', async () => {
    blockIpMock
      .mockRejectedValueOnce(new Error('refusing to block reserved/non-routable ip (loopback)'))
      .mockResolvedValueOnce(queued('block_ip'))
    const w = mount(ResponseActionBar, { props: PROPS })
    await w.get('[data-act="block"]').trigger('click')
    await w.get('[data-act="confirm"]').trigger('click')
    await flushPromises()
    // Failure surfaces the verbatim message and offers a retry.
    expect(w.text()).toContain('refusing to block reserved/non-routable ip (loopback)')
    expect(w.find('[data-act="retry"]').exists()).toBe(true)
    expect(w.emitted('done')).toBeUndefined()

    await w.get('[data-act="retry"]').trigger('click')
    await flushPromises()
    expect(blockIpMock).toHaveBeenCalledTimes(2)
    expect(w.text()).toContain('封禁指令已下发')
    expect(w.emitted('done')?.[0]).toEqual(['block_ip'])
  })
})
