import { describe, it, expect } from 'vitest'
import { diffEntities } from './entitydiff'

describe('diffEntities', () => {
  it('classifies each key as added / removed / changed / unchanged', () => {
    const d = diffEntities(
      { user: 'www', pid: '1001', marker: 'gone' },
      { user: 'root', pid: '1001', file: '/tmp/x' },
    )
    // before side: user changed, pid unchanged, marker removed.
    expect(d.before).toEqual({ user: 'changed', pid: 'unchanged', marker: 'removed' })
    // after side: user changed, pid unchanged, file added.
    expect(d.after).toEqual({ user: 'changed', pid: 'unchanged', file: 'added' })
    expect(d.summary).toEqual({ added: 1, removed: 1, changed: 1, unchanged: 1 })
  })

  it('treats a missing side as all-added or all-removed, and no snapshot as empty', () => {
    expect(diffEntities(undefined, { ip: '1.2.3.4' })).toEqual({
      before: {},
      after: { ip: 'added' },
      summary: { added: 1, removed: 0, changed: 0, unchanged: 0 },
    })
    expect(diffEntities({ ip: '1.2.3.4' }, undefined)).toEqual({
      before: { ip: 'removed' },
      after: {},
      summary: { added: 0, removed: 1, changed: 0, unchanged: 0 },
    })
    expect(diffEntities()).toEqual({
      before: {},
      after: {},
      summary: { added: 0, removed: 0, changed: 0, unchanged: 0 },
    })
  })

  it('counts a changed key exactly once (not once per side)', () => {
    const d = diffEntities({ a: '1', b: '2' }, { a: '9', b: '8' })
    expect(d.summary).toEqual({ added: 0, removed: 0, changed: 2, unchanged: 0 })
    expect(d.before).toEqual({ a: 'changed', b: 'changed' })
    expect(d.after).toEqual({ a: 'changed', b: 'changed' })
  })
})
