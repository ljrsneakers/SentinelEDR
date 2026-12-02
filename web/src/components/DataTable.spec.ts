import { describe, it, expect } from 'vitest'
import { h } from 'vue'
import type { DefineComponent } from 'vue'
import { mount } from '@vue/test-utils'
import DataTable from './DataTable.vue'
import type { Column } from './table'

interface Row {
  id: string
  name: string
  score: number | null
}

// DataTable is a generic SFC (<T extends object>); at a mount() call vue-tsc widens
// that parameter to its `object` constraint, which rejects Column<Row>[] props. Bind
// it to the concrete Row type here so the props stay type-checked in this spec.
const Table = DataTable as unknown as DefineComponent<{
  columns: Column<Row>[]
  rows: Row[]
  rowKey: (item: Row) => string
  clickable?: boolean
}>

const columns: Column<Row>[] = [
  { key: 'name', label: '名称' },
  { key: 'score', label: '分数', align: 'right', mono: true },
]

const rows: Row[] = [
  { id: 'a', name: 'alpha', score: 10 },
  { id: 'b', name: 'beta', score: null },
]

function mountTable(props: Partial<{ rows: Row[]; clickable: boolean }> = {}, slots = {}) {
  return mount(Table, {
    props: { columns, rows, rowKey: (r: Row) => r.id, ...props },
    slots,
  })
}

describe('DataTable', () => {
  it('renders a header cell per column with its label and alignment', () => {
    const w = mountTable()
    const ths = w.findAll('thead th')
    expect(ths.map((th) => th.text())).toEqual(['名称', '分数'])
    // Default alignment is left; the score column opts into right.
    expect(ths[0].attributes('style')).toContain('text-align: left')
    expect(ths[1].attributes('style')).toContain('text-align: right')
  })

  it('renders one row per item and falls back to — for a null cell value', () => {
    const w = mountTable()
    const bodyRows = w.findAll('tbody tr')
    expect(bodyRows).toHaveLength(2)
    // Row a shows its raw values; row b's null score degrades to the em dash.
    expect(bodyRows[0].findAll('td').map((td) => td.text())).toEqual(['alpha', '10'])
    expect(bodyRows[1].findAll('td').map((td) => td.text())).toEqual(['beta', '—'])
  })

  it('applies the mono class only to columns that opt in', () => {
    const w = mountTable()
    const firstRowCells = w.findAll('tbody tr')[0].findAll('td')
    expect(firstRowCells[0].classes()).not.toContain('mono') // name column
    expect(firstRowCells[1].classes()).toContain('mono') // score column
  })

  it('lets a cell-<key> scoped slot override the default rendering with item + value', () => {
    const w = mountTable(
      {},
      {
        'cell-score': (slotProps: { item: Row; value: unknown }) =>
          h('span', { class: 'slotted' }, `${slotProps.item.name}=${slotProps.value}`),
      },
    )
    const slotted = w.findAll('.slotted')
    // The slot receives both the row item and the resolved cell value.
    expect(slotted.map((s) => s.text())).toEqual(['alpha=10', 'beta=null'])
  })

  it('emits row-click with the item when clickable', async () => {
    const w = mountTable({ clickable: true })
    const bodyRows = w.findAll('tbody tr')
    expect(bodyRows[0].classes()).toContain('clickable')
    await bodyRows[1].trigger('click')
    expect(w.emitted('row-click')).toEqual([[rows[1]]])
  })

  it('does not emit or mark rows clickable by default', async () => {
    const w = mountTable()
    const firstRow = w.findAll('tbody tr')[0]
    expect(firstRow.classes()).not.toContain('clickable')
    await firstRow.trigger('click')
    expect(w.emitted('row-click')).toBeUndefined()
  })

  it('renders the header but no body rows for an empty dataset', () => {
    const w = mountTable({ rows: [] })
    expect(w.findAll('thead th')).toHaveLength(2)
    expect(w.findAll('tbody tr')).toHaveLength(0)
  })
})
