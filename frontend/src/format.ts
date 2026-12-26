import type { Counts, Level, Report, Scan } from './api.ts'

export const LEVELS: Level[] = ['high', 'medium', 'low']
export const LEVEL_NAMES: Record<Level, string> = { high: 'High', medium: 'Medium', low: 'Low' }

const numbers = new Intl.NumberFormat('en')
const dates = new Intl.DateTimeFormat('en', {
  day: 'numeric',
  month: 'short',
  hour: '2-digit',
  minute: '2-digit',
  hourCycle: 'h23',
})
const relative = new Intl.RelativeTimeFormat('en', { numeric: 'auto' })

/** `plural(2, 'file')` is "2 files". */
export function plural(count: number, noun: string): string {
  return `${numbers.format(count)} ${noun}${count === 1 ? '' : 's'}`
}

export function total(counts: Counts): number {
  return counts.high + counts.medium + counts.low
}

export function resultHeadline(scan: Counts & { test_findings: number }): string {
  if (total(scan) === 0 && scan.test_findings > 0) return 'No problems found outside of test code'
  return total(scan) === 0 ? 'No problems found' : `${plural(total(scan), 'problem')} found`
}

/** The label of these scans is owner/repository#number. */
export function pullRequestUrl(scan: Scan): string {
  return `https://github.com/${scan.label.replace('#', '/pull/')}`
}

export function formatDate(iso: string): string {
  return dates.format(new Date(iso))
}

export function timeAgo(iso: string, now = Date.now()): string {
  const seconds = (new Date(iso).getTime() - now) / 1000
  if (seconds > -60) return 'just now'
  if (seconds > -3600) return relative.format(Math.round(seconds / 60), 'minute')
  if (seconds > -86_400) return relative.format(Math.round(seconds / 3600), 'hour')
  if (seconds > -30 * 86_400) return relative.format(Math.round(seconds / 86_400), 'day')
  return formatDate(iso)
}

export function scanDuration(scan: Pick<Report, 'started_at' | 'finished_at'>): string {
  if (!scan.started_at || !scan.finished_at) return ''
  const ms = new Date(scan.finished_at).getTime() - new Date(scan.started_at).getTime()
  if (ms < 1000) return 'less than a second'
  return plural(Math.round(ms / 1000), 'second')
}
