import { expect, test } from 'vitest'
import { axisTicks } from './axis.ts'
import { plural, timeAgo } from './format.ts'

test('plural', () => {
  expect(plural(1, 'file')).toBe('1 file')
  expect(plural(0, 'file')).toBe('0 files')
  expect(plural(1234, 'line')).toBe('1,234 lines')
})

test('timeAgo', () => {
  const now = Date.parse('2026-12-26T12:00:00Z')
  expect(timeAgo('2026-12-26T11:59:30Z', now)).toBe('just now')
  expect(timeAgo('2026-12-26T11:55:00Z', now)).toBe('5 minutes ago')
  expect(timeAgo('2026-12-26T09:00:00Z', now)).toBe('3 hours ago')
  expect(timeAgo('2026-12-25T11:00:00Z', now)).toBe('yesterday')
})

test.each([
  [0, [0, 1]],
  [1, [0, 1]],
  [4, [0, 1, 2, 3, 4]],
  [16, [0, 5, 10, 15, 20]],
  [100, [0, 20, 40, 60, 80, 100]],
  [1234, [0, 500, 1000, 1500]],
])('axis for a maximum of %i', (max, ticks) => {
  expect(axisTicks(max)).toEqual(ticks)
})

test('the axis always covers the maximum with few whole steps', () => {
  for (let max = 0; max <= 3000; max++) {
    const ticks = axisTicks(max)
    expect(ticks.at(-1)).toBeGreaterThanOrEqual(max)
    expect(ticks.length).toBeLessThanOrEqual(6)
    expect(new Set(ticks).size).toBe(ticks.length)
  }
})
