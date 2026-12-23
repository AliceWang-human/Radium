import type { HacBoxBridge } from './index'

declare global {
  interface Window {
    hacbox: HacBoxBridge
  }
}

export {}
