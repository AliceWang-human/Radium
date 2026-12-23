import { isMacDesktop } from '@/utils/identity'

// Mac reports a completely covered window as hidden. Keep one request in
// flight and one timer at most, even if the window is uncovered repeatedly.
export function pollWhileVisible(
  intervalMs: number,
  refresh: (current: () => boolean) => Promise<void>,
  reset?: () => void
): () => void {
  let hidden = isMacDesktop && document.hidden
  let stopped = false
  let busy = false
  let epoch = 0
  let timer: ReturnType<typeof setTimeout> | undefined

  const pause = () => {
    epoch++
    if (timer !== undefined) clearTimeout(timer)
    timer = undefined
    reset?.()
  }
  const poll = async () => {
    if (stopped || hidden || busy) return
    busy = true
    const id = epoch
    const current = () => id === epoch
    try {
      await refresh(current)
    } catch {
      // Retry at the usual interval while the core is restarting.
    }
    busy = false
    if (stopped || hidden) return
    if (!current()) void poll() // The window was restored during this request.
    else timer = setTimeout(poll, intervalMs)
  }
  const visibilityChanged = () => {
    if (stopped || hidden === document.hidden) return
    hidden = document.hidden
    if (hidden) pause()
    else void poll()
  }

  if (isMacDesktop) document.addEventListener('visibilitychange', visibilityChanged)
  void poll()
  return () => {
    stopped = true
    if (isMacDesktop) document.removeEventListener('visibilitychange', visibilityChanged)
    pause()
  }
}
