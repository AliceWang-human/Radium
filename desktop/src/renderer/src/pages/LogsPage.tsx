import { macText } from '@/utils/macAccess'
import { isRadium } from '@/utils/identity'
import React, { useEffect, useMemo, useState } from 'react'
import { resolveStrings } from '@/i18n/strings'
import { HacIcon } from '@/prism/HacIcon'
import { PrismPageShell, PrismToolbar } from '@/prism/PrismLayout'
import {
  PrismCard,
  PrismPillButton,
  PrismSearchBar,
  PrismSegmentedControl,
  TinyTagPill
} from '@/prism/PrismKit'
import { useAppStore } from '@/store/useAppStore'

const LEVEL_NAMES: Record<number, { tag: string; color: string }> = {
  0: { tag: 'FATAL', color: 'var(--hb-red)' },
  1: { tag: 'FATAL', color: 'var(--hb-red)' },
  2: { tag: 'ERROR', color: 'var(--hb-red)' },
  3: { tag: 'WARN', color: 'var(--hb-amber)' },
  4: { tag: 'INFO', color: 'var(--hb-primary)' },
  5: { tag: 'DEBUG', color: 'var(--hb-text-muted)' }
}

export const LogsPage: React.FC<{ embedded?: boolean }> = ({ embedded = false }) => {
  const settings = useAppStore((s) => s.settings)
  const logs = useAppStore((s) => s.logs)
  const subscribeLogs = useAppStore((s) => s.subscribeLogs)
  const clearLogs = useAppStore((s) => s.clearLogs)
  const goBack = useAppStore((s) => s.goBack)
  const toast = useAppStore((s) => s.toast)

  useEffect(() => subscribeLogs(), [subscribeLogs])

  const strings = resolveStrings(settings?.language || 'ZH_CN')
  const [levelFilter, setLevelFilter] = useState<'ALL' | 'ERROR' | 'WARN' | 'INFO'>('ALL')
  const [query, setQuery] = useState('')
  const [paused, setPaused] = useState(false)
  const [frozenLogs, setFrozenLogs] = useState(logs)

  const activeLogs = paused ? frozenLogs : logs

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase()
    return activeLogs
      .filter((entry) => {
        if (levelFilter === 'ERROR' && entry.level > 2) return false
        if (levelFilter === 'WARN' && entry.level !== 3) return false
        if (levelFilter === 'INFO' && entry.level !== 4) return false
        if (q && !entry.message.toLowerCase().includes(q)) return false
        return true
      })
      .slice(-500)
      .reverse()
  }, [activeLogs, levelFilter, query])

  const handleCopy = async () => {
    const txt = filtered
      .map((e) => {
        const meta = LEVEL_NAMES[e.level] || { tag: 'INFO' }
        return `[${new Date(e.timestampMs).toLocaleTimeString()}] [${meta.tag}] ${e.message}`
      })
      .join('\n')
    await window.hacbox.writeClipboard(txt)
    toast(strings.copied, 'success')
  }

  return (
    <PrismPageShell
      title={isRadium ? macText(settings?.language)('日志', '日誌', 'Logs') : strings.navLogs}
      subtitle={strings.logsBuffered(logs.length)}
      showBack={!embedded}
      onBack={goBack}
      embedded={embedded}
      stackActions
      actions={
        <div className="flex flex-wrap items-center gap-2">
          <PrismPillButton
            size="sm"
            glyph={paused ? 'Play' : 'Pause'}
            variant={paused ? 'primary' : 'secondary'}
            onClick={() => {
              if (!paused) setFrozenLogs(logs)
              setPaused((p) => !p)
            }}
          >
            {paused ? strings.resumeLogs : strings.pauseLogs}
          </PrismPillButton>
          <PrismPillButton size="sm" glyph="Copy" onClick={() => void handleCopy()}>
            {strings.copyLogs}
          </PrismPillButton>
          <PrismPillButton size="sm" variant="danger" glyph="Delete" onClick={async () => {
            try {
              await clearLogs()
              setFrozenLogs([])
            } catch {
              toast(macText(settings?.language)('未能清空日志。','無法清除日誌。','Could not clear logs.'), 'error')
            }
          }}>
            {strings.clearLogs}
          </PrismPillButton>
        </div>
      }
      toolbar={
        <PrismToolbar
          left={
            <PrismSegmentedControl
              value={levelFilter}
              options={[
                { value: 'ALL', label: strings.levelAll },
                { value: 'INFO', label: 'INFO' },
                { value: 'WARN', label: 'WARN' },
                { value: 'ERROR', label: 'ERROR' }
              ]}
              onChange={(v) => setLevelFilter(v as 'ALL' | 'ERROR' | 'WARN' | 'INFO')}
            />
          }
          right={
            <PrismSearchBar
              value={query}
              onChange={setQuery}
              placeholder={strings.searchPlaceholder}
              className="w-56 sm:w-64"
            />
          }
        />
      }
    >
      <PrismCard padding="p-3" radius={22} className="hb-select-text">
        {filtered.length === 0 ? (
          <div className="py-14 flex flex-col items-center gap-2.5 text-center">
            <div
              className="h-12 w-12 rounded-2xl flex items-center justify-center"
              style={{ backgroundColor: 'var(--hb-block)', color: 'var(--hb-text-muted)' }}
            >
              <HacIcon glyph="Logs" size={22} />
            </div>
            <div className="text-[13px]" style={{ color: 'var(--hb-text-muted)' }}>
              {strings.noLogOutput}
            </div>
          </div>
        ) : (
          <div className="space-y-1 hb-mono text-[11.5px]">
            {filtered.map((entry) => {
              const meta = LEVEL_NAMES[entry.level] || { tag: 'INFO', color: 'var(--hb-text-muted)' }
              return (
                <div
                  key={entry.id}
                  className="flex items-start gap-2.5 px-3 py-1.5 rounded-[12px] hover:bg-black/[0.03] dark:hover:bg-white/[0.04] transition-colors"
                >
                  <span className="shrink-0 pt-0.5" style={{ color: 'var(--hb-text-faint)' }}>
                    {new Date(entry.timestampMs).toLocaleTimeString()}
                  </span>
                  <span className="shrink-0">
                    <TinyTagPill text={meta.tag} accentColor={meta.color} />
                  </span>
                  <span className="break-all leading-relaxed pt-0.5">{entry.message}</span>
                </div>
              )
            })}
          </div>
        )}
      </PrismCard>
    </PrismPageShell>
  )
}
