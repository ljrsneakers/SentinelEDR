// Column descriptor shared by DataTable and its callers. Kept in a plain .ts
// module (not the .vue SFC) so views can import the type without pulling the
// component, and so the generic parameter threads through cleanly.
export interface Column<T> {
  // Property key on the row object. Also used to name the custom cell slot
  // (`cell-<key>`). Stringified for slot names, so non-string keys are allowed
  // but discouraged.
  key: keyof T & string
  label: string
  width?: string
  align?: 'left' | 'right' | 'center'
  // Render the default (unslotted) cell in the monospace style — ids, ips.
  mono?: boolean
}
