import { macText } from '@/utils/macAccess'
import type { AppLanguage } from '@shared/types'
import currentRelease from '../../../../../docs/releases/v1.0.2.md?raw'

// Keep the original body in update state. Changing the UI language must not
// require another network request or reuse the previous language's text.
export function radiumNotes(language: AppLanguage, body?: string, installed?: string) {
  const source = body ?? (installed === '1.0.2' ? currentRelease : '')
  const wanted = macText(language)('简体中文', '繁體中文', 'English')
  const blocks = source.replace(/\r\n?/g, '\n').split(/^##[ \t]+/m).slice(1)
  const matches = blocks.filter(block => block.split('\n', 1)[0].trim() === wanted)
  // Ambiguous or missing translations use the translated empty state.
  return matches.length === 1 ? matches[0].split('\n').slice(1).join('\n').trim() : ''
}
