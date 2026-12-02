import { describe, it, expect } from 'vitest'
import { mount } from '@vue/test-utils'
import Pagination from './Pagination.vue'

// Mount helper with sensible defaults; each test overrides only what it exercises.
function mountPager(
  props: Partial<{ offset: number; limit: number; count: number; hasNext: boolean }>,
) {
  return mount(Pagination, {
    props: { offset: 0, limit: 20, count: 20, hasNext: true, ...props },
  })
}

const prevBtn = (w: ReturnType<typeof mountPager>) => w.findAll('button')[0]
const nextBtn = (w: ReturnType<typeof mountPager>) => w.findAll('button')[1]

describe('Pagination', () => {
  it('shows the 1-based window and disables prev on the first page', () => {
    const w = mountPager({ offset: 0, count: 20 })
    expect(w.find('.pager-range').text()).toBe('1–20')
    expect(prevBtn(w).attributes('disabled')).toBeDefined()
    expect(nextBtn(w).attributes('disabled')).toBeUndefined()
  })

  it('offsets the window and enables prev on a later page', () => {
    const w = mountPager({ offset: 20, count: 20 })
    expect(w.find('.pager-range').text()).toBe('21–40')
    expect(prevBtn(w).attributes('disabled')).toBeUndefined()
  })

  it('shows a short final window and disables next when hasNext is false', () => {
    const w = mountPager({ offset: 40, count: 5, hasNext: false })
    expect(w.find('.pager-range').text()).toBe('41–45')
    expect(nextBtn(w).attributes('disabled')).toBeDefined()
  })

  it('collapses the range to 0 when the page is empty', () => {
    // count 0 ⇒ from is 0 (not offset+1), to is offset+0.
    const w = mountPager({ offset: 0, count: 0, hasNext: false })
    expect(w.find('.pager-range').text()).toBe('0–0')
  })

  it('advances by one page-size on next', async () => {
    const w = mountPager({ offset: 20, count: 20, hasNext: true })
    await nextBtn(w).trigger('click')
    expect(w.emitted('update:offset')).toEqual([[40]])
  })

  it('retreats by one page-size on prev', async () => {
    const w = mountPager({ offset: 40, count: 20 })
    await prevBtn(w).trigger('click')
    expect(w.emitted('update:offset')).toEqual([[20]])
  })

  it('clamps prev to 0 rather than going negative', async () => {
    // A partial first step (offset 10 < limit 20) still lands on 0, never below.
    const w = mountPager({ offset: 10, limit: 20, count: 10 })
    await prevBtn(w).trigger('click')
    expect(w.emitted('update:offset')).toEqual([[0]])
  })

  it('does not emit when the disabled next is clicked', async () => {
    const w = mountPager({ offset: 40, count: 5, hasNext: false })
    // The guard in next() is belt-and-suspenders beyond the disabled attribute.
    await nextBtn(w).trigger('click')
    expect(w.emitted('update:offset')).toBeUndefined()
  })

  it('does not emit when the disabled prev is clicked on the first page', async () => {
    const w = mountPager({ offset: 0, count: 20 })
    await prevBtn(w).trigger('click')
    expect(w.emitted('update:offset')).toBeUndefined()
  })
})
