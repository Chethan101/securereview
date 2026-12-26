/** Round axis values from 0 up to at least `max`, in at most five steps. */
export function axisTicks(max: number): number[] {
  const magnitude = 10 ** Math.floor(Math.log10(Math.max(max, 1)))
  const steps = [0.1, 0.2, 0.5, 1, 2, 5].map((factor) => factor * magnitude)
  const step = steps.find((size) => size >= 1 && size * 5 >= max) ?? magnitude
  const count = Math.max(Math.ceil(max / step), 1)
  return Array.from({ length: count + 1 }, (_, index) => Math.round(index * step))
}
