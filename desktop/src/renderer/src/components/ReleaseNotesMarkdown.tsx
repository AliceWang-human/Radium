import React, { useMemo } from 'react'

// Release bodies are untrusted. Build React elements from the Markdown used in
// our releases. HTML stays text and images only contribute their alt text.
function documentationLink(target: string): string | null {
  try {
    const url = new URL(target)
    if (url.protocol !== 'https:' || url.username || url.password || url.port) return null
    if (url.hostname !== 'github.com' && url.hostname !== 'support.apple.com') return null
    return url.href
  } catch {
    return null
  }
}

const token = /`[^`]+`|!?\[[^\[\]]{1,256}\]\([^\s)]{1,2048}\)|\*\*[^*]+\*\*|__[^_]+__|~~[^~]+~~|\*[^*]+\*|(?<!\w)_[^_]+_(?!\w)/g

function inline(text: string, nested = false): React.ReactNode[] {
  const parts: React.ReactNode[] = []
  let offset = 0
  for (const { 0: part, index } of text.matchAll(token)) {
    parts.push(text.slice(offset, index))
    offset = index + part.length
    if (part.startsWith('`')) {
      parts.push(
        <code key={index} className="hb-mono rounded-md px-1 py-0.5 text-[0.94em] bg-[var(--hb-block)] text-[var(--hb-primary)]">
          {part.slice(1, -1)}
        </code>
      )
    } else if (part.startsWith('[') || part.startsWith('!')) {
      const split = part.indexOf('](')
      const label = part.slice(part.indexOf('[') + 1, split)
      const url = part.startsWith('!') ? null : documentationLink(part.slice(split + 2, -1))
      parts.push(url ? (
        <button
          key={index} type="button" role="link" title={url}
          className="inline text-left text-[var(--hb-primary)] underline underline-offset-2"
          onClick={() => void window.hacbox.openExternal(url).catch(() => undefined)}
        >
          {label}
        </button>
      ) : label)
    } else {
      const strong = part.startsWith('**') || part.startsWith('__')
      const Tag = strong ? 'strong' : part.startsWith('~~') ? 'del' : 'em'
      const width = Tag === 'em' ? 1 : 2
      const body = part.slice(width, -width)
      parts.push(
        <Tag key={index} className={strong ? 'font-semibold text-[var(--hb-text)]' : undefined}>
          {nested ? body : inline(body, true)}
        </Tag>
      )
    }
  }
  parts.push(text.slice(offset))
  return parts
}

const listItem = /^(?:[-+*•]|(\d{1,9})[.)])\s+(.+)$/

function cells(line: string) {
  return line.replace(/^\||\|$/g, '').split(/(?<!\\)\|/).map(cell => cell.trim().replace(/\\\|/g, '|'))
}

function blocks(text: string) {
  const lines = text.trim().split(/\r\n?|\n/)
  const result: React.ReactNode[] = []
  let cursor = 0
  while (cursor < lines.length) {
    const key = cursor
    const line = lines[cursor++].trim()
    if (!line) continue
    const heading = /^(#{1,6})\s+(.+)$/.exec(line)
    const item = listItem.exec(line)
    if (heading) {
      const Heading = `h${heading[1].length}` as 'h1' | 'h2' | 'h3' | 'h4' | 'h5' | 'h6'
      result.push(
        <Heading key={key} className="pt-1.5 first:pt-0 text-[13.5px] font-semibold text-[var(--hb-text)]">
          {inline(heading[2].replace(/(?<!\s)\s+#+$/, ''))}
        </Heading>
      )
    } else if (item) {
      const ordered = !!item[1]
      const children = [<li key={key}>{inline(item[2])}</li>]
      while (cursor < lines.length) {
        const next = listItem.exec(lines[cursor].trim())
        if (!next || !!next[1] !== ordered) break
        children.push(<li key={cursor}>{inline(next[2])}</li>)
        cursor++
      }
      result.push(ordered
        ? <ol key={key} start={Number(item[1])} className="list-decimal pl-5 space-y-1">{children}</ol>
        : <ul key={key} className="list-disc pl-5 space-y-1 marker:text-[var(--hb-primary)]">{children}</ul>)
    } else if (/^(?:```|~~~)/.test(line)) {
      const start = cursor
      while (cursor < lines.length && lines[cursor].trim() !== line.slice(0, 3)) cursor++
      result.push(
        <pre key={key} className="overflow-x-auto rounded-lg p-2 bg-[var(--hb-block)] text-[12px]">
          <code>{lines.slice(start, cursor).join('\n')}</code>
        </pre>
      )
      cursor++
    } else if (line.includes('|') && lines[cursor]?.includes('|') &&
      cells(lines[cursor].trim()).every(cell => /^:?-{3,}:?$/.test(cell))) {
      const headers = cells(line)
      cursor++
      const rows = []
      while (cursor < lines.length && lines[cursor].includes('|')) {
        const values = cells(lines[cursor].trim())
        rows.push(<tr key={cursor}>{values.map((v, i) => <td key={i} className="px-2 py-1">{inline(v)}</td>)}</tr>)
        cursor++
      }
      result.push(
        <div key={key} className="overflow-x-auto">
          <table className="w-full text-left text-[12px]">
            <thead className="bg-[var(--hb-block)] text-[var(--hb-text)]">
              <tr>{headers.map((h, i) => <th key={i} className="px-2 py-1">{inline(h)}</th>)}</tr>
            </thead>
            <tbody>{rows}</tbody>
          </table>
        </div>
      )
    } else if (/^(-{3,}|\*{3,}|_{3,})$/.test(line)) {
      result.push(<hr key={key} className="opacity-30" />)
    } else if (line.startsWith('> ')) {
      result.push(<blockquote key={key} className="border-l-2 pl-2">{inline(line.slice(2))}</blockquote>)
    } else {
      result.push(<p key={key}>{inline(line)}</p>)
    }
  }
  return result
}

export const ReleaseNotesMarkdown: React.FC<{ text: string }> = ({ text }) => {
  const content = useMemo(() => blocks(text), [text])
  return (
    <div className="min-w-0 w-full space-y-2 leading-relaxed hb-select-text [overflow-wrap:anywhere] text-[var(--hb-text-muted)]">
      {content}
    </div>
  )
}
