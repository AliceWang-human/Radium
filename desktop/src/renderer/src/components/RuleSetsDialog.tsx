import React, { useEffect, useMemo, useState } from 'react'
import type { CatalogRuleSet, RuleSetEntry } from '@shared/types'
import { resolveStrings } from '@/i18n/strings'
import { PrismPageShell } from '@/prism/PrismLayout'
import { HacIcon } from '@/prism/HacIcon'
import {
  PrismConfirmDialog,
  PrismDialog,
  PrismGroupedCard,
  PrismHairlineDivider,
  PrismPillButton,
  PrismSearchBar,
  PrismSegmentedControl,
  PrismTextField,
  TinyTagPill
} from '@/prism/PrismKit'
import { useAppStore } from '@/store/useAppStore'
import { formatBytes } from '@/utils/format'
import { isMacDesktop } from '@/utils/identity'
import { macText } from '@/utils/macAccess'

const VALID_TAG_RE = /^[a-zA-Z0-9][a-zA-Z0-9._!-]{0,63}$/

// Labels only. Keep the actual rule identifiers and catalog metadata for RPCs.
function serviceLabel(rule: RuleSetEntry | CatalogRuleSet, language: string) {
  if (!isMacDesktop || ('sourceType' in rule && rule.sourceType === 'REMOTE_URL')) return
  switch (rule.tag) {
    case 'geosite-category-ai-!cn':
      return macText(language)('对话服务 · 境外', '對話服務 · 境外', 'Chat services · Outside China')
    case 'geosite-openai': return 'ChatGPT'
    case 'geosite-anthropic': return 'Claude'
  }
}

export function RuleSetsPage({ embedded = false }: { embedded?: boolean }) {
  const goBack = useAppStore(s => s.goBack)
  const language = useAppStore(s => s.settings?.language)
  return (
    <PrismPageShell title={macText(language)('规则集', '規則集', 'Rule Sets')}
      embedded={embedded} showBack={!embedded} onBack={goBack}>
      <RuleSetsDialog open inline onClose={goBack} />
    </PrismPageShell>
  )
}

// The navigation page and the shortcut in the route editor share one manager.
export const RuleSetsDialog: React.FC<{ open: boolean; onClose: () => void; inline?: boolean }> = ({ open, onClose, inline }) => {
  const settings = useAppStore((s) => s.settings)
  const entries = useAppStore((s) => s.ruleSetEntries)
  const catalog = useAppStore((s) => s.ruleSetCatalog)
  const loadRuleSets = useAppStore((s) => s.loadRuleSets)
  const saveCustomRuleSet = useAppStore((s) => s.saveCustomRuleSet)
  const updateSingleRuleSet = useAppStore((s) => s.updateSingleRuleSet)
  const deleteCustomRuleSet = useAppStore((s) => s.deleteCustomRuleSet)
  const updateRuleSets = useAppStore((s) => s.updateRuleSets)
  const updating = useAppStore(s => s.ruleSetUpdating)
  const stale = useAppStore(s => s.ruleSetListStale)
  const failed = useAppStore(s => s.ruleSetFailedTags)
  const skipped = useAppStore(s => s.ruleSetSkippedTags)
  const toast = useAppStore((s) => s.toast)

  const language = settings?.language || 'ZH_CN'
  const strings = resolveStrings(language)
  const t = macText(language)
  const serviceDomains = macText(language)('对话服务域名', '對話服務網域', 'Chat service domains')

  const [catalogQuery, setCatalogQuery] = useState('')
  const [busyTags, setBusyTags] = useState<Record<string, boolean>>({})
  const [updatingAll, setUpdatingAll] = useState(false)
  const [addOpen, setAddOpen] = useState(false)
  const [tagInput, setTagInput] = useState('')
  const [nameInput, setNameInput] = useState('')
  const [urlInput, setUrlInput] = useState('')
  const [format, setFormat] = useState<'binary' | 'source'>('binary')
  const [formatTouched, setFormatTouched] = useState(false)
  const [addError, setAddError] = useState<string | null>(null)
  const [submitting, setSubmitting] = useState(false)
  const [pendingDelete, setPendingDelete] = useState<RuleSetEntry | null>(null)
  const writeBusy = updatingAll || !!updating || submitting || Object.keys(busyTags).length > 0
  const deleteLabel = pendingDelete && serviceLabel(pendingDelete, language)

  useEffect(() => {
    if (open) {
      void loadRuleSets()
    }
  }, [open, loadRuleSets])

  const installedTags = useMemo(() => new Set(entries.map((e) => e.tag)), [entries])

  const filteredCatalog = useMemo(() => {
    const q = catalogQuery.trim().toLowerCase()
    if (!q) return catalog
    return catalog.filter((rule) => {
      const fields = [rule.tag, rule.name, rule.category]
      const label = serviceLabel(rule, language)
      if (label) fields.push(label, serviceDomains)
      return fields.some((field) => field.toLowerCase().includes(q))
    })
  }, [catalog, catalogQuery, language, serviceDomains])

  const setBusy = (tag: string, on: boolean) => {
    setBusyTags((prev) => {
      if (on) return { ...prev, [tag]: true }
      const next = { ...prev }
      delete next[tag]
      return next
    })
  }

  const handleInstallCatalog = async (rule: CatalogRuleSet) => {
    const { tag, name } = rule
    if (writeBusy) return
    setBusy(tag, true)
    try {
      await saveCustomRuleSet({
        tag,
        name,
        sourceType: 'CATALOG',
        format: 'binary',
        mirrorAware: true
      })
      toast(strings.ruleSetsDownloaded(serviceLabel(rule, language) ?? tag), 'success')
    } catch (err) {
      toast((err as Error).message, 'error')
    } finally {
      setBusy(tag, false)
    }
  }

  const handleUpdateOne = async (entry: RuleSetEntry) => {
    const { tag } = entry
    if (writeBusy) return
    setBusy(tag, true)
    try {
      await updateSingleRuleSet(tag)
      toast(strings.ruleSetsDownloaded(serviceLabel(entry, language) ?? tag), 'success')
    } catch (err) {
      toast((err as Error).message, 'error')
    } finally {
      setBusy(tag, false)
    }
  }

  const openAddModal = () => {
    setTagInput('')
    setNameInput('')
    setUrlInput('')
    setFormat('binary')
    setFormatTouched(false)
    setAddError(null)
    setAddOpen(true)
  }

  const trimmedTag = tagInput.trim().toLowerCase()
  const trimmedUrl = urlInput.trim()
  const canAdd =
    !writeBusy &&
    VALID_TAG_RE.test(trimmedTag) &&
    !trimmedTag.includes('..') &&
    !entries.some((e) => e.tag.toLowerCase() === trimmedTag && e.sourceType === 'BUNDLED') &&
    /^https?:\/\//i.test(trimmedUrl)

  const handleAddSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!canAdd) return
    setSubmitting(true)
    setAddError(null)
    try {
      await saveCustomRuleSet({
        tag: trimmedTag,
        name: nameInput.trim() || trimmedTag,
        sourceType: 'REMOTE_URL',
        format,
        url: trimmedUrl,
        mirrorAware: false
      })
      setAddOpen(false)
      toast(strings.ruleSetsDownloaded(trimmedTag), 'success')
    } catch (err) {
      setAddError((err as Error).message)
    } finally {
      setSubmitting(false)
    }
  }

  const content = (
    <div className={inline ? 'space-y-4' : 'space-y-4 max-h-[72vh] overflow-y-auto pr-1'}>
      <div className="flex flex-wrap items-center justify-end gap-2">
        {stale && <PrismPillButton size="sm" glyph="Sync" disabled={writeBusy} onClick={() => void loadRuleSets()}>
          {t('列表待刷新，重试', '清單待重新整理，重試', 'List out of date. Retry')}
        </PrismPillButton>}
        <PrismPillButton
          size="sm"
          glyph="Sync"
          disabled={writeBusy || !!pendingDelete}
          onClick={async () => {
            if (writeBusy || pendingDelete) return
            setUpdatingAll(true)
            try { await updateRuleSets() } finally { setUpdatingAll(false) }
          }}
        >
          {updatingAll || updating ? strings.updatingRulesets : strings.updateRulesets}
        </PrismPillButton>
        <PrismPillButton size="sm" variant="primary" glyph="Add" disabled={writeBusy} onClick={openAddModal}>
          {strings.ruleSetsAddCustom}
        </PrismPillButton>
      </div>

      {/* Installed section */}
      <div>
        <div className="text-[12px] font-medium px-2 pb-1.5" style={{ color: 'var(--hb-text-muted)' }}>
          {strings.ruleSetsInstalledSection}
        </div>
        <PrismGroupedCard>
          {entries.map((entry, idx) => {
            const label = serviceLabel(entry, language)
            const title = label || entry.name || entry.tag
            const isBundled = entry.sourceType === 'BUNDLED'
            const wasSkipped = skipped?.includes(entry.tag)
            const failedUpdate = failed?.includes(entry.tag) || entry.lastError
            const busy = writeBusy
            return (
              <React.Fragment key={entry.tag}>
                {idx > 0 && <PrismHairlineDivider startIndent={16} endIndent={16} />}
                <div className="px-4 py-3 flex items-center justify-between gap-3">
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-2 flex-wrap">
                      <span className="text-[13.5px] font-medium truncate">
                        {title}
                      </span>
                      {isBundled ? (
                        <TinyTagPill text={strings.ruleSetsBundledTag} />
                      ) : (
                        <TinyTagPill
                          text={entry.format === 'source' ? 'JSON' : 'SRS'}
                          accentColor="var(--hb-primary)"
                        />
                      )}
                      {(wasSkipped || failedUpdate) && (
                        <span role="status" className="text-red-500">
                          {wasSkipped ? t('未尝试', '未嘗試', 'Not attempted') : t('更新失败', '更新失敗', 'Update failed')}
                          {entry.ready && t('，沿用旧版', '，沿用舊版', ', using previous file')}
                        </span>
                      )}
                      {entry.ready ? (
                        <span
                          title={strings.ruleSetsReadyTag}
                          aria-label={strings.ruleSetsReadyTag}
                          className="h-[18px] w-[18px] rounded-full inline-flex items-center justify-center shrink-0"
                          style={{
                            backgroundColor: 'var(--hb-primary)',
                            color: 'var(--hb-on-primary)'
                          }}
                        >
                          <HacIcon glyph="Check" size={10} color="var(--hb-on-primary)" />
                        </span>
                      ) : (
                        <TinyTagPill text={strings.ruleSetsMissingTag} />
                      )}
                    </div>
                    <div
                      className="text-[11.5px] hb-mono mt-0.5 flex items-center gap-3 truncate"
                      style={{ color: 'var(--hb-text-muted)' }}
                    >
                      {(label || title !== entry.tag) && (
                        <span className="truncate">{label ? serviceDomains : entry.tag}</span>
                      )}
                      {entry.ready && entry.fileSizeBytes > 0 && (
                        <span className="shrink-0">{formatBytes(entry.fileSizeBytes)}</span>
                      )}
                    </div>
                  </div>
                  <div className="flex items-center gap-1.5 shrink-0">
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => void handleUpdateOne(entry)}
                      className="h-7 w-7 rounded-full flex items-center justify-center cursor-pointer transition-opacity hover:opacity-80 disabled:opacity-40"
                      style={{ backgroundColor: 'var(--hb-block)', color: 'var(--hb-primary)' }}
                      title={wasSkipped || failedUpdate ? t('重试此项','重試這一項','Retry this item') : strings.updateRulesets}
                    >
                      <HacIcon glyph="Sync" size={14} />
                    </button>
                    {!isBundled && (
                      <button
                        type="button"
                        disabled={busy}
                        onClick={() => setPendingDelete(entry)}
                        className="h-7 w-7 rounded-full flex items-center justify-center cursor-pointer transition-opacity hover:opacity-80 disabled:opacity-40"
                        style={{ backgroundColor: 'var(--hb-block)', color: 'var(--hb-text-muted)' }}
                        title={strings.delete}
                      >
                        <HacIcon glyph="Delete" size={14} />
                      </button>
                    )}
                  </div>
                </div>
              </React.Fragment>
            )
          })}
        </PrismGroupedCard>
      </div>

      {/* Recommended catalog section */}
      <div className="space-y-2">
        <div className="flex flex-wrap items-center justify-between gap-3 px-2">
          <span className="text-[12px] font-medium" style={{ color: 'var(--hb-text-muted)' }}>
            {strings.ruleSetsCatalogSection}
          </span>
          <PrismSearchBar
            value={catalogQuery}
            onChange={setCatalogQuery}
            placeholder={strings.searchPlaceholder}
            surface="block"
            className="w-52 max-w-full"
          />
        </div>
        <PrismGroupedCard>
          {filteredCatalog.map((cat, idx) => {
            const label = serviceLabel(cat, language)
            const installed = installedTags.has(cat.tag)
            const busy = writeBusy
            return (
              <React.Fragment key={cat.tag}>
                {idx > 0 && <PrismHairlineDivider startIndent={16} endIndent={16} />}
                <div className="px-4 py-2.5 flex items-center justify-between gap-3">
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-2">
                      <span className="text-[13px] font-medium truncate">{label || cat.name}</span>
                      <TinyTagPill text={cat.category} />
                    </div>
                    <div className="text-[11px] hb-mono truncate mt-0.5" style={{ color: 'var(--hb-text-muted)' }}>
                      {label ? serviceDomains : cat.tag}
                    </div>
                  </div>
                  {installed ? (
                    <span
                      title={strings.ruleSetsReadyTag}
                      aria-label={strings.ruleSetsReadyTag}
                      className="h-[22px] w-[22px] rounded-full inline-flex items-center justify-center shrink-0"
                      style={{
                        backgroundColor: 'var(--hb-primary)',
                        color: 'var(--hb-on-primary)'
                      }}
                    >
                      <HacIcon glyph="Check" size={12} color="var(--hb-on-primary)" />
                    </span>
                  ) : (
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => void handleInstallCatalog(cat)}
                      className="h-7 px-3 rounded-full text-[11.5px] font-semibold cursor-pointer transition-opacity hover:opacity-85 disabled:opacity-45"
                      style={{
                        backgroundColor: 'rgba(var(--hb-primary-rgb), 0.13)',
                        color: 'var(--hb-primary)'
                      }}
                    >
                      {busy ? '…' : strings.ruleSetsDownloadBtn}
                    </button>
                  )}
                </div>
              </React.Fragment>
            )
          })}
        </PrismGroupedCard>
      </div>
    </div>
  )

  return (
    <>
      {inline ? content : (
        <PrismDialog open={open} title={strings.ruleSetsManagerTitle} onClose={onClose} widthClass="max-w-2xl">
          {content}
        </PrismDialog>
      )}

      <PrismDialog
        open={addOpen}
        title={strings.ruleSetsAddCustom}
        onClose={() => !submitting && setAddOpen(false)}
        widthClass="max-w-md"
      >
        <form onSubmit={(e) => void handleAddSubmit(e)} className="space-y-3.5">
          <PrismTextField
            label={strings.ruleSetsCustomTagLabel}
            mono
            value={tagInput}
            onChange={(v) => {
              setTagInput(v)
              setAddError(null)
            }}
            placeholder="my-custom-rules"
          />
          <PrismTextField
            label={strings.ruleSetsCustomNameLabel}
            value={nameInput}
            onChange={setNameInput}
            placeholder="My Custom Rules"
          />
          <PrismTextField
            label={strings.ruleSetsCustomUrlLabel}
            mono
            value={urlInput}
            onChange={(v) => {
              setUrlInput(v)
              setAddError(null)
              if (!formatTouched) {
                const clean = v.trim().toLowerCase().split(/[?#]/)[0]
                setFormat(clean.endsWith('.json') ? 'source' : 'binary')
              }
            }}
            placeholder="https://.../rules.srs"
          />
          <div>
            <label className="block text-[12px] font-medium mb-1.5 pl-1" style={{ color: 'var(--hb-text-muted)' }}>
              {strings.ruleSetsCustomFormatLabel}
            </label>
            <PrismSegmentedControl
              fullWidth
              value={format}
              options={[
                { value: 'binary', label: 'SRS (.srs)' },
                { value: 'source', label: 'JSON (.json)' }
              ]}
              onChange={(v) => {
                setFormat(v as 'binary' | 'source')
                setFormatTouched(true)
              }}
            />
          </div>
          {addError && (
            <div className="text-[12px]" style={{ color: 'var(--hb-red)' }}>
              {addError}
            </div>
          )}
          <div className="flex justify-end gap-2 pt-1">
            <PrismPillButton
              size="sm"
              variant="ghost"
              disabled={submitting}
              onClick={() => setAddOpen(false)}
            >
              {strings.cancel}
            </PrismPillButton>
            <PrismPillButton size="sm" type="submit" variant="primary" disabled={!canAdd}>
              {submitting ? '…' : strings.ruleSetsDownloadBtn}
            </PrismPillButton>
          </div>
        </form>
      </PrismDialog>

      <PrismConfirmDialog
        open={Boolean(pendingDelete)}
        title={strings.ruleSetsDeleteTitle}
        confirmText={strings.delete}
        cancelText={strings.cancel}
        hint={strings.ruleSetsDeleteHint}
        onClose={() => setPendingDelete(null)}
        onConfirm={() => {
          if (!pendingDelete || writeBusy) return
          const targetTag = pendingDelete.tag
          setPendingDelete(null)
          setBusy(targetTag, true)
          void deleteCustomRuleSet(targetTag)
            .then(() => toast(strings.ruleSetsDeleted(deleteLabel || targetTag), 'success'))
            .catch((err) => toast((err as Error).message, 'error'))
            .finally(() => setBusy(targetTag, false))
        }}
      >
        {pendingDelete && (
          <div className="rounded-[14px] px-3.5 py-2.5" style={{ backgroundColor: 'var(--hb-block)' }}>
            <div className="text-[13.5px] font-semibold truncate">
              {deleteLabel || pendingDelete.name || pendingDelete.tag}
            </div>
            <div className="text-[11.5px] hb-mono mt-0.5 truncate" style={{ color: 'var(--hb-text-muted)' }}>
              {deleteLabel ? serviceDomains : pendingDelete.tag}
            </div>
          </div>
        )}
      </PrismConfirmDialog>
    </>
  )
}
