import { describe, it, expect, vi, beforeEach } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import BatchResponseBar from './BatchResponseBar.vue'
import { blockIp } from '@/api'

// Partial-mock the API barrel: override only blockIp, keep everything else real
// (ApiError, which toMessage relies on via useAsync, must stay callable).
vi.mock('@/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/api')>()
  return { ...actual, blockIp: vi.fn() }
})

const blockIpMock = vi.mocked(blockIp)

const PROPS = { agentId: 'agent-1', ips: ['45.9.148.99', '45.9.148.100', '45.9.148.101'] }

function queued(ip: string) {
  return {
    id: 'cmd-' + ip,
    agent_id: 'agent-1',
    action: 'block_ip' as const,
    ip,
    status: 'queued' as const,
  }
}

function dup(ip: string) {
  return { ...queued(ip), id: '', status: 'duplicate' as const }
}

describe('BatchResponseBar', () => {
  beforeEach(() => {
    blockIpMock.mockReset()
  })

  it('arms a confirm step and does not enqueue on the first block-all click', async () => {
    const w = mount(BatchResponseBar, { props: PROPS })
    await w.get('[data-act="block-all"]').trigger('click')
    // No network yet — only the confirm affordance is shown, naming the IP count.
    expect(blockIpMock).not.toHaveBeenCalled()
    expect(w.text()).toContain('确认封禁全部')
    expect(w.text()).toContain('3')
    expect(w.find('[data-act="confirm"]').exists()).toBe(true)
  })

  it('enqueues one block per ip after explicit confirm and reports all queued', async () => {
    blockIpMock
      .mockResolvedValueOnce(queued('45.9.148.99'))
      .mockResolvedValueOnce(queued('45.9.148.100'))
      .mockResolvedValueOnce(queued('45.9.148.101'))
    const w = mount(BatchResponseBar, { props: PROPS })
    await w.get('[data-act="block-all"]').trigger('click')
    await w.get('[data-act="confirm"]').trigger('click')
    await flushPromises()
    // One enqueue per IP, in list order, each with (agentId, ip).
    expect(blockIpMock).toHaveBeenCalledTimes(3)
    expect(blockIpMock).toHaveBeenNthCalledWith(1, 'agent-1', '45.9.148.99')
    expect(blockIpMock).toHaveBeenNthCalledWith(2, 'agent-1', '45.9.148.100')
    expect(blockIpMock).toHaveBeenNthCalledWith(3, 'agent-1', '45.9.148.101')
    expect(w.text()).toContain('已下发 3 条封禁指令')
    // A fully-successful batch emits `done` with the tallies.
    expect(w.emitted('done')?.[0]).toEqual([{ queued: 3, duplicate: 0 }])
  })

  it('aggregates a mix of queued and duplicate results', async () => {
    blockIpMock
      .mockResolvedValueOnce(queued('45.9.148.99'))
      .mockResolvedValueOnce(queued('45.9.148.100'))
      .mockResolvedValueOnce(dup('45.9.148.101'))
    const w = mount(BatchResponseBar, { props: PROPS })
    await w.get('[data-act="block-all"]').trigger('click')
    await w.get('[data-act="confirm"]').trigger('click')
    await flushPromises()
    expect(w.text()).toContain('已下发 2 条，1 条已在队列中')
    expect(w.emitted('done')?.[0]).toEqual([{ queued: 2, duplicate: 1 }])
  })

  it('surfaces the first server error on partial failure and retries the full batch', async () => {
    blockIpMock
      .mockResolvedValueOnce(queued('45.9.148.99'))
      .mockRejectedValueOnce(new Error('refusing to block reserved/non-routable ip (loopback)'))
      .mockResolvedValueOnce(queued('45.9.148.101'))
    const w = mount(BatchResponseBar, { props: PROPS })
    await w.get('[data-act="block-all"]').trigger('click')
    await w.get('[data-act="confirm"]').trigger('click')
    await flushPromises()
    // Partial failure → error phase: verbatim server message + failed count, no done.
    expect(w.text()).toContain('refusing to block reserved/non-routable ip (loopback)')
    expect(w.text()).toContain('1 条失败')
    expect(w.find('[data-act="retry"]').exists()).toBe(true)
    expect(w.emitted('done')).toBeUndefined()

    // Retry re-blocks all three; already-queued IPs come back as duplicates.
    blockIpMock
      .mockResolvedValueOnce(dup('45.9.148.99'))
      .mockResolvedValueOnce(dup('45.9.148.100'))
      .mockResolvedValueOnce(dup('45.9.148.101'))
    await w.get('[data-act="retry"]').trigger('click')
    await flushPromises()
    expect(blockIpMock).toHaveBeenCalledTimes(6)
    expect(w.text()).toContain('3 条封禁指令已在队列中')
    expect(w.emitted('done')?.[0]).toEqual([{ queued: 0, duplicate: 3 }])
  })

  it('cancels the confirm step without any network call', async () => {
    const w = mount(BatchResponseBar, { props: PROPS })
    await w.get('[data-act="block-all"]').trigger('click')
    await w.get('[data-act="cancel"]').trigger('click')
    expect(blockIpMock).not.toHaveBeenCalled()
    // Back to idle: the entry action is visible again.
    expect(w.find('[data-act="block-all"]').exists()).toBe(true)
  })

  it('reports a total failure with the first server message and emits no done', async () => {
    blockIpMock.mockRejectedValue(
      new Error('refusing to block reserved/non-routable ip (loopback)'),
    )
    const w = mount(BatchResponseBar, { props: PROPS })
    await w.get('[data-act="block-all"]').trigger('click')
    await w.get('[data-act="confirm"]').trigger('click')
    await flushPromises()
    expect(w.text().startsWith('全部 3 条封禁失败：')).toBe(true)
    expect(w.text()).toContain('refusing to block reserved/non-routable ip (loopback)')
    expect(w.emitted('done')).toBeUndefined()
  })
})
