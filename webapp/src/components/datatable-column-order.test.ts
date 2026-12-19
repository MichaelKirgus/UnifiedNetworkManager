/**
 * Unit tests for the column-order preference helpers behind DataTable column
 * drag & drop. `orderColumnsByPref` turns a page's column list + a saved key
 * order into the render order; `mergeColumnOrder` writes a new VISIBLE-column
 * arrangement back into the FULL order without disturbing hidden columns.
 */
import { describe, it, expect } from 'vitest';
import { orderColumnsByPref, mergeColumnOrder } from './useTablePrefs';

const cols = [
  { key: 'name', header: 'Name' },
  { key: 'status', header: 'Status' },
  { key: 'extra', header: 'Extra' },
];

const keysOf = (list: { key: string }[]) => list.map((c) => c.key);

describe('orderColumnsByPref', () => {
  it('returns the page order when no saved order exists', () => {
    expect(keysOf(orderColumnsByPref(cols, undefined))).toEqual(['name', 'status', 'extra']);
    expect(keysOf(orderColumnsByPref(cols, []))).toEqual(['name', 'status', 'extra']);
  });

  it('applies a saved key order', () => {
    expect(keysOf(orderColumnsByPref(cols, ['status', 'extra', 'name']))).toEqual(['status', 'extra', 'name']);
  });

  it('drops keys the page no longer defines and appends new columns in page order', () => {
    // Saved layout predates the `extra` column and mentions a removed `ghost`.
    expect(keysOf(orderColumnsByPref(cols, ['ghost', 'status']))).toEqual(['status', 'name', 'extra']);
  });

  it('collapses duplicate keys in a saved order to their first occurrence', () => {
    expect(keysOf(orderColumnsByPref(cols, ['name', 'name', 'status']))).toEqual(['name', 'status', 'extra']);
  });
});

describe('mergeColumnOrder', () => {
  it('keeps hidden columns in their slots and permutes only the visible ones', () => {
    // Full order: name, status, extra, note — status and note are hidden, so
    // they are absent from visibleNext. The user dragged Extra in front of
    // Name; status/note must keep their positions.
    const base = ['name', 'status', 'extra', 'note'];
    expect(mergeColumnOrder(base, ['extra', 'name'])).toEqual(['extra', 'status', 'name', 'note']);
  });

  it('is the identity when the visible order is unchanged', () => {
    const base = ['name', 'status', 'extra'];
    expect(mergeColumnOrder(base, ['name', 'status', 'extra'])).toEqual(base);
  });
});