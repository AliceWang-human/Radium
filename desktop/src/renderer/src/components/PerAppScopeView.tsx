import React, { useEffect, useMemo, useState } from 'react'
import { resolveStrings } from '@/i18n/strings'
import { AppBundleIcon } from '@/prism/AppBrandIcons'
import { HacIcon } from '@/prism/HacIcon'
import { PrismFluidGrid, PrismPageShell, PrismToolbar, usePrismViewport } from '@/prism/PrismLayout'
import {
  PrismCard,
  PrismCheckbox,
  PrismDialog,
  PrismGroupLabel,
  PrismPillButton,
  PrismSearchBar,
  PrismSegmentedControl,
  PrismSelect,
  PrismSwitch,
  PrismTextField,
  PrismTooltip,
  PrismTopIconButton,
  TinyTagPill
} from '@/prism/PrismKit'
import { useAppStore } from '@/store/useAppStore'
import { isMacDesktop, isRustNetworkLab } from '@/utils/identity'
import { macNetworkError, macText } from '@/utils/macAccess'
import type {
  AppBundleCategory,
  AppBundleInfo,
  InstalledAppInfo,
  PerAppEntry,
  PerAppMatchMode,
  RunningProcessInfo
} from '@shared/types'

export type PerAppScope = 'winbridge' | 'tun'

type SubTab = 'bundles' | 'installed' | 'running' | 'selected'

const BUNDLE_CATEGORIES: AppBundleCategory[] = ['ai_ide', 'dev_tools', 'chat_media', 'browser', 'gaming']

function parentDirOf(filePath: string): string {
  const normalized = filePath.replace(/[\\/]+$/, '')
  const idx = Math.max(normalized.lastIndexOf('\\'), normalized.lastIndexOf('/'))
  return idx > 0 ? normalized.slice(0, idx) : normalized
}

const macExamples: Record<PerAppMatchMode, string> = {
  bundle_prefix: '/Applications/Example.app',
  dir_prefix: '/Applications/Example.app/Contents/MacOS',
  exact_path: '/Applications/Example.app/Contents/MacOS/Example',
  process_name: 'Example',
  regex: '^/Applications/Example\\.app/'
}

// A picked .app is a directory. Never invent its executable from the display name.
function macMatcher(entry: PerAppEntry, mode: PerAppMatchMode, apps: InstalledAppInfo[]) {
  let file = entry.execPath
  if (!file.startsWith('/') || (entry.matchMode === 'regex' && file === entry.pattern)) return null
  const bundle = file.match(/^\/.*?\.app(?=\/|$)/)?.[0]
  if (file === bundle) {
    file = apps.find(app => app.installDir === bundle)?.execPath || ''
  } else if (entry.matchMode === 'dir_prefix' && file === entry.pattern) {
    file = ''
  }
  const pattern = mode === 'bundle_prefix' ? bundle
    : mode === 'dir_prefix' ? parentDirOf(file)
    : mode === 'process_name' ? file.split('/').pop()
    : mode === 'exact_path' ? file
    : undefined
  return pattern ? { pattern, execPath: file || pattern } : null
}

export const PerAppScopeView: React.FC<{ scope: PerAppScope; embedded?: boolean }> = ({
  scope,
  embedded = false
}) => {
  const settings = useAppStore((s) => s.settings)
  const privilege = useAppStore((s) => s.privilege)
  const meta = useAppStore((s) => s.meta)
  const appBundles = useAppStore((s) => s.appBundles)
  const bundlesLoading = useAppStore((s) => s.bundlesLoading)
  const syncingBundleIds = useAppStore((s) => s.syncingBundleIds)
  const installedApps = useAppStore((s) => s.installedApps)
  const runningProcesses = useAppStore((s) => s.runningProcesses)
  const appsLoading = useAppStore((s) => s.appsLoading)
  const processesLoading = useAppStore((s) => s.processesLoading)
  const macBusy = useAppStore((s) => isMacDesktop && (s.coreDisconnected || !!s.macNetworkAction ||
    s.status?.state === 'STARTING' || s.status?.state === 'STOPPING'))
  const tunActive = useAppStore((s) => s.status?.state === 'RUNNING' && s.status.tunActive)

  const updateSettings = useAppStore((s) => s.updateSettings)
  const loadAppBundles = useAppStore((s) => s.loadAppBundles)
  const toggleAppBundle = useAppStore((s) => s.toggleAppBundle)
  const syncLocalTool = useAppStore((s) => s.syncLocalTool)
  const loadInstalledApps = useAppStore((s) => s.loadInstalledApps)
  const loadRunningProcesses = useAppStore((s) => s.loadRunningProcesses)
  const installPrivilege = useAppStore((s) => s.installPrivilege)
  const goBack = useAppStore((s) => s.goBack)
  const toast = useAppStore((s) => s.toast)

  const { railCollapsed, stageTier } = usePrismViewport()
  const isWinBridge = scope === 'winbridge'
  const isMac = isMacDesktop || (privilege?.platform || meta?.platform) === 'darwin'
  const strings = resolveStrings(settings?.language || 'ZH_CN')
  const t = macText(settings?.language)

  const [subTab, setSubTab] = useState<SubTab>(() => (isWinBridge || isMac ? 'bundles' : 'installed'))
  const [query, setQuery] = useState('')
  const [onlySelected, setOnlySelected] = useState(false)
  const [privBusy, setPrivBusy] = useState(false)
  const [showManual, setShowManual] = useState(false)
  const [manualName, setManualName] = useState('')
  const [manualMode, setManualMode] = useState<PerAppMatchMode>('process_name')
  const [manualPattern, setManualPattern] = useState('')
  const [editingRule, setEditingRule] = useState<PerAppEntry | null>(null)
  const [manualError, setManualError] = useState('')

  useEffect(() => {
    let cancelled = false
    const hadApps = installedApps.length > 0
    const hadBundles = appBundles.length > 0
    // Refresh installed apps first, then re-evaluate App Bundles from the exact same Go snapshot
    // (refresh: false hits the freshly populated cache with zero extra system scan).
    void loadInstalledApps({ silent: hadApps, force: true }).finally(() => {
      if (!cancelled) {
        void loadAppBundles(false, { silent: hadBundles })
      }
    })
    // Only enumerate processes on macOS after the user opens Running.
    if (!isMacDesktop) void loadRunningProcesses()
    return () => {
      cancelled = true
    }
  }, [])

  const entries: PerAppEntry[] = isWinBridge
    ? settings?.winBridgeEntries || []
    : settings?.perAppEntries || []
  const enabledBundleIds: string[] = isWinBridge
    ? settings?.winBridgeBundles || []
    : settings?.tunAppBundles || []

  const listDisabled = !isMacDesktop && !isWinBridge && !settings?.perAppEnabled
  const applyListLive = Boolean(settings?.tunEnabled && (!isMacDesktop || settings.perAppEnabled))
  const saveEntries = (next: PerAppEntry[]) => isWinBridge
    ? updateSettings({ winBridgeEntries: next }, Boolean(settings?.winBridgeEnabled))
    : updateSettings({ perAppEntries: next }, applyListLive)

  const enabledEntryCount = entries.filter((e) => e.enabled).length
  const totalSelectedCount = enabledBundleIds.length + enabledEntryCount
  const allSelectedTabCount = enabledBundleIds.length + entries.length

  const matchModeOptions: { value: PerAppMatchMode; label: string }[] = [
    { value: 'dir_prefix', label: strings.matchModeDirPrefix },
    { value: 'bundle_prefix', label: strings.matchModeBundlePrefix },
    { value: 'exact_path', label: strings.matchModeExactPath },
    { value: 'process_name', label: strings.matchModeProcessName },
    { value: 'regex', label: strings.matchModeRegex }
  ]

  const entryKeyMatch = (target: string, e: PerAppEntry) => {
    if (isMac) {
      const pattern = e.pattern
      if (e.matchMode === 'process_name') return target.split('/').pop() === pattern
      if (e.matchMode === 'bundle_prefix' || e.matchMode === 'dir_prefix') {
        return target === pattern || target.startsWith(pattern + '/')
      }
      return e.matchMode === 'exact_path' && target === pattern
    }
    const t = target.toLowerCase()
    const pattern = e.pattern.toLowerCase()
    return e.id.toLowerCase() === t || e.execPath.toLowerCase() === t || pattern === t
  }

  const findEntry = (path: string, dir?: string) => {
    const matches = (e: PerAppEntry) => entryKeyMatch(path, e) || Boolean(dir && entryKeyMatch(dir, e))
    return (isMac && entries.find(e => e.enabled && matches(e))) || entries.find(matches)
  }

  const toggleInstalledApp = async (app: InstalledAppInfo) => {
    const existing = findEntry(app.execPath, app.installDir)
    let next: PerAppEntry[]
    if (isMac && existing && !existing.enabled) {
      next = entries.map((e) => e === existing ? { ...e, enabled: true } : e)
    } else if (existing) {
      next = entries.filter((e) => e.id !== existing.id)
    } else {
      const mode: PerAppMatchMode = app.platform === 'darwin' ? 'bundle_prefix' : 'dir_prefix'
      const pattern = app.installDir
      next = [
        {
          id: `${mode}:${pattern.toLowerCase()}`,
          name: app.name,
          execPath: app.execPath,
          matchMode: mode,
          pattern,
          enabled: true
        },
        ...entries
      ]
    }
    await saveEntries(next)
  }

  const toggleRunningProc = async (proc: RunningProcessInfo) => {
    const existing = findEntry(proc.execPath)
    let next: PerAppEntry[]
    if (isMac && existing && !existing.enabled) {
      next = entries.map((e) => e === existing ? { ...e, enabled: true } : e)
    } else if (existing) {
      next = entries.filter((e) => e.id !== existing.id)
    } else {
      const isBundle = proc.execPath.includes('.app/')
      const mode: PerAppMatchMode = isBundle ? 'bundle_prefix' : 'exact_path'
      const pattern = isBundle ? proc.dir : proc.execPath
      next = [
        {
          id: `${mode}:${pattern.toLowerCase()}`,
          name: proc.name,
          execPath: proc.execPath,
          matchMode: mode,
          pattern,
          enabled: true
        },
        ...entries
      ]
    }
    await saveEntries(next)
  }

  const handlePickPath = async (kind: 'file' | 'directory') => {
    const picked = await window.hacbox.pickPath(kind, kind === 'file' ? strings.addByFile : strings.addByDir)
    if (!picked) return
    const latest = useAppStore.getState().settings
    if (isMac && (latest?.perAppBypassMode !== settings?.perAppBypassMode ||
        latest?.perAppEntries !== settings?.perAppEntries)) {
      toast(t('设置已变化，请重新选择。', '設定已變更，請重新選取。', 'Settings changed. Select the app again.'), 'info')
      return
    }
    const isBundle = picked.endsWith('.app')
    const mode: PerAppMatchMode =
      isBundle ? 'bundle_prefix' : kind === 'directory' ? 'dir_prefix' : 'exact_path'
    const baseName = picked.split(/[\\/]/).filter(Boolean).pop() || picked
    const id = `${mode}:${picked.toLowerCase()}`
    const existing = entries.find((e) => e.id === id)
    if (existing && (!isMac || existing.enabled)) {
      toast(strings.alreadyInList, 'info')
      return
    }
    const next: PerAppEntry[] = existing ? entries.map(e => e === existing ? { ...e, enabled: true } : e) : [
      { id, name: baseName, execPath: picked, matchMode: mode, pattern: picked, enabled: true },
      ...entries
    ]
    const result = await saveEntries(next)
    if (result.ok) toast(strings.addedToAppProxy(baseName), 'success')
  }

  const closeManual = () => {
    setShowManual(false)
    setEditingRule(null)
    setManualName('')
    setManualPattern('')
    setManualError('')
  }

  const handleAddManual = async (e: React.FormEvent) => {
    e.preventDefault()
    if (macBusy || !manualPattern.trim()) return
    const pat = manualPattern.trim()
    const id = `${manualMode}:${isMac && manualMode === 'regex' ? pat : pat.toLowerCase()}`
    const name = manualName.trim() || pat
    if (editingRule && !entries.some(entry => entry.id === editingRule.id &&
        entry.pattern === editingRule.pattern && entry.matchMode === editingRule.matchMode)) {
      setManualError(t('设置已变化，请重新选择。', '設定已變更，請重新選取。', 'Settings changed. Select the app again.'))
      return
    }
    if (editingRule && entries.some(entry => entry.id === id && id !== editingRule.id)) {
      setManualError(strings.alreadyInList)
      return
    }
    const next: PerAppEntry[] = [
      {
        id,
        name,
        execPath: pat,
        matchMode: manualMode,
        pattern: pat,
        enabled: editingRule?.enabled ?? true
      },
      ...entries.filter((x) => x.id !== id && x.id !== editingRule?.id)
    ]
    const result = await saveEntries(next)
    if (!result.ok) {
      setManualError(result.error?.includes('mac_per_app_invalid_match')
        ? macNetworkError('mac_per_app_invalid_match', settings?.language)
        : t('未能保存规则，请重试。', '未能儲存規則，請重試。', 'Could not save the rule. Please retry.'))
      return
    }
    closeManual()
    if (!editingRule) toast(strings.addedToAppProxy(name), 'success')
  }

  const handleEntryModeChange = (entry: PerAppEntry, nextMode: PerAppMatchMode) => {
    if (isMac) {
      if (entry.matchMode === nextMode) return
      const next = macMatcher(entry, nextMode, installedApps)
      if (!next) {
        // Regexes and rules without a known executable require explicit input.
        setManualMode(nextMode)
        setManualPattern('')
        setManualName(entry.name)
        setEditingRule(entry)
        setShowManual(true)
        return
      }
      const id = `${nextMode}:${next.pattern.toLowerCase()}`
      if (entries.some(e => e !== entry && (e.id === id || (e.matchMode === nextMode && e.pattern === next.pattern)))) {
        toast(strings.alreadyInList, 'info')
        return
      }
      void saveEntries(entries.map(e => e === entry ? { ...e, ...next, id, matchMode: nextMode } : e))
      return
    }
    let nextPattern = entry.pattern
    if (nextMode === 'exact_path' && entry.execPath) {
      nextPattern = entry.execPath
    } else if (nextMode === 'dir_prefix' && entry.execPath) {
      nextPattern = entry.execPath.toLowerCase().endsWith('.exe') ? parentDirOf(entry.execPath) : entry.execPath
    } else if (nextMode === 'process_name' && entry.execPath) {
      nextPattern = entry.execPath.split(/[\\/]/).filter(Boolean).pop() || entry.pattern
    }
    const next = entries.map((e) =>
      e.id === entry.id ? { ...e, matchMode: nextMode, pattern: nextPattern } : e
    )
    void saveEntries(next)
  }

  const filteredInstalled = useMemo(() => {
    const q = query.trim().toLowerCase()
    return installedApps.filter((a) => {
      if (onlySelected) {
        const selected = entries.some((e) => (!isMac || e.enabled) && (entryKeyMatch(a.execPath, e) || entryKeyMatch(a.installDir, e)))
        if (!selected) return false
      }
      if (!q) return true
      return (
        a.name.toLowerCase().includes(q) ||
        a.execPath.toLowerCase().includes(q) ||
        (a.bundleId || '').toLowerCase().includes(q)
      )
    })
  }, [installedApps, entries, query, onlySelected, isMac])

  const filteredProcs = useMemo(() => {
    const q = query.trim().toLowerCase()
    return runningProcesses.filter((p) => {
      if (onlySelected && !entries.some((e) => (!isMac || e.enabled) && entryKeyMatch(p.execPath, e))) return false
      if (!q) return true
      return p.name.toLowerCase().includes(q) || p.execPath.toLowerCase().includes(q)
    })
  }, [runningProcesses, entries, query, onlySelected, isMac])

  const bundleCatLabel = (cat: AppBundleCategory) => {
    switch (cat) {
      case 'ai_ide':
        return strings.bundleCatAiIde
      case 'dev_tools':
        return strings.bundleCatDevTools
      case 'chat_media':
        return strings.bundleCatChatMedia
      case 'browser':
        return strings.bundleCatBrowser
      case 'gaming':
        return strings.bundleCatGaming
    }
  }

  const groupedBundles = useMemo(() => {
    const q = query.trim().toLowerCase()
    const enabledSet = new Set(enabledBundleIds)
    const groups: { category: AppBundleCategory; items: AppBundleInfo[] }[] = []
    for (const cat of BUNDLE_CATEGORIES) {
      const items = appBundles
        .filter((b) => b.category === cat)
        .filter((b) => {
          const isOn = enabledSet.has(b.id)
          if (onlySelected && !isOn && !(isWinBridge && b.syncActive)) return false
          if (!q) return true
          return (
            b.name.toLowerCase().includes(q) ||
            b.id.toLowerCase().includes(q) ||
            (b.processHints || []).some((p) => p.toLowerCase().includes(q)) ||
            (b.detectedPaths || []).some((p) => p.toLowerCase().includes(q))
          )
        })
        .sort((a, b) => Number(b.installed) - Number(a.installed))
      if (items.length > 0) {
        groups.push({ category: cat, items })
      }
    }
    return groups
  }, [appBundles, enabledBundleIds, query, onlySelected, isWinBridge])

  const selectedBundles = useMemo(() => {
    const q = query.trim().toLowerCase()
    const enabledSet = new Set(enabledBundleIds)
    return appBundles.filter((b) => {
      if (!enabledSet.has(b.id)) return false
      if (!q) return true
      return (
        b.name.toLowerCase().includes(q) ||
        b.id.toLowerCase().includes(q) ||
        (b.processHints || []).some((p) => p.toLowerCase().includes(q))
      )
    })
  }, [appBundles, enabledBundleIds, query])

  const filteredCustom = useMemo(() => {
    const q = query.trim().toLowerCase()
    if (!q) return entries
    return entries.filter(
      (e) => e.name.toLowerCase().includes(q) || e.pattern.toLowerCase().includes(q)
    )
  }, [entries, query])

  const tabOptions: { value: SubTab; label: string }[] =
    isWinBridge || isMac
      ? [
          { value: 'bundles', label: `${strings.tabCommonApps} (${appBundles.length})` },
          { value: 'installed', label: `${strings.tabInstalledApps} (${installedApps.length})` },
          { value: 'running', label: `${strings.tabRunningProcs} (${runningProcesses.length})` },
          { value: 'selected', label: `${strings.tabSelectedAll} (${allSelectedTabCount})` }
        ]
      : [
          { value: 'installed', label: `${strings.tabInstalledApps} (${installedApps.length})` },
          { value: 'bundles', label: `${strings.tabCommonApps} (${appBundles.length})` },
          { value: 'running', label: `${strings.tabRunningProcs} (${runningProcesses.length})` },
          { value: 'selected', label: `${strings.tabSelectedAll} (${allSelectedTabCount})` }
        ]

  const separateToolbar = isMacDesktop && (railCollapsed || stageTier === 'narrow' ||
    (embedded && stageTier === 'medium'))
  const actions = (
    <div className="flex items-center flex-wrap gap-2" inert={macBusy}>
      <PrismPillButton size="sm" glyph="Code" onClick={() => void handlePickPath('file')}>
        {strings.addByFile}
      </PrismPillButton>
      <PrismPillButton size="sm" glyph="Folder" onClick={() => void handlePickPath('directory')}>
        {strings.addByDir}
      </PrismPillButton>
      <PrismPillButton size="sm" variant="primary" glyph="Add" onClick={() => setShowManual(true)}>
        {strings.addManualRule}
      </PrismPillButton>
    </div>
  )

  return (
    <PrismPageShell
      title={isWinBridge ? strings.winBridgePageTitle : isRustNetworkLab ? macText(settings?.language)('分应用代理', '分應用程式代理', 'Per-App Proxy') : strings.tunAppProxyTitle}
      subtitle={strings.appProxySelectedCount(totalSelectedCount)}
      showBack={!embedded}
      onBack={goBack}
      embedded={embedded}
      actions={separateToolbar ? undefined : actions}
      toolbar={separateToolbar ? actions : undefined}
    >
      <div className="space-y-4">
        {/* TUN Page Only: Enable TUN Per-App + Bypass/Allowlist Direction */}
        {!isWinBridge && (
          <PrismCard padding="px-4 py-3.5" radius={22}>
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-3 min-w-0">
                <PrismSwitch
                  label={strings.tunPerAppEnabled}
                  disabled={macBusy}
                  checked={Boolean(settings?.perAppEnabled)}
                  onChange={(v) => void updateSettings({ perAppEnabled: v }, Boolean(settings?.tunEnabled))}
                />
                <span className="text-[14px] font-semibold truncate">{strings.tunPerAppEnabled}</span>
              </div>

              <div
                inert={macBusy || listDisabled}
                className={listDisabled ? 'opacity-45 pointer-events-none select-none transition-opacity' : 'transition-opacity'}
              >
                <PrismSegmentedControl
                  value={settings?.perAppBypassMode ? 'bypass' : 'allowlist'}
                  options={[
                    { value: 'bypass', label: strings.appProxyBypass },
                    { value: 'allowlist', label: strings.appProxyAllowlist }
                  ]}
                  onChange={(v) =>
                    void updateSettings({ perAppBypassMode: v === 'bypass' }, applyListLive)
                  }
                />
              </div>
            </div>
            {isMac && (
              <p className="mt-2 text-[12px] leading-relaxed" style={{ color: 'var(--hb-text-muted)' }}>
                {t('名单只影响经 TUN 接入的流量。遵循 macOS 代理设置的应用仍可通过系统代理连接。',
                  '名單只影響經 TUN 接入的流量。遵循 macOS 代理設定的應用程式仍可透過系統代理連線。',
                  'Lists apply only to TUN traffic. Apps that follow macOS proxy settings can still use System Proxy.')}
                {' '}
                {!settings?.perAppEnabled
                  ? t('可先编辑名单。启用分应用并连接 TUN 后生效。', '可先編輯名單。啟用分應用並連線 TUN 後生效。',
                      'You can edit these lists now. To apply them, enable per-app routing and connect with TUN.')
                  : !tunActive
                  ? t('仅在 TUN 连接后生效。编辑名单不会开启 TUN 或更改系统代理。',
                      '僅在 TUN 連線後生效。編輯名單不會開啟 TUN 或變更系統代理。',
                      'Lists apply only while TUN is connected. Editing them does not start TUN or change System Proxy.')
                  : settings.outboundMode === 'DIRECT'
                    ? t('当前为直连模式，分应用名单暂不生效。', '目前為直連模式，分應用名單暫不生效。',
                        'Direct mode is active. Per-app lists do not apply.')
                    : totalSelectedCount === 0 ? strings.appProxyAllowlistDesc
                    : settings.perAppBypassMode
                      ? t('已选应用直连，其他应用按当前出站规则处理。', '已選應用程式直連，其他應用程式依目前的出站規則處理。',
                          'Selected apps connect directly. Other apps follow the current routing rules.')
                      : t('已选应用按当前出站规则处理，其他应用直连。', '已選應用程式依目前的出站規則處理，其他應用程式直連。',
                          'Selected apps follow the current routing rules. Other apps connect directly.')}
              </p>
            )}
            {!isMac && settings?.perAppEnabled && !settings.perAppBypassMode &&
              !enabledBundleIds.length && !entries.some((entry) => entry.enabled) && (
                <p className="mt-2 text-[12px]" style={{ color: 'var(--hb-text-muted)' }}>
                  {strings.appProxyAllowlistDesc}
                </p>
              )}
          </PrismCard>
        )}

        {/* Contextual Auth Strip: shown ONLY when system privilege/service is not ready */}
        {!isMacDesktop && privilege && !privilege.tunReady && (
          <PrismCard padding="px-4 py-3" radius={20}>
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-2.5 min-w-0">
                <div
                  className="h-8 w-8 rounded-[10px] flex items-center justify-center shrink-0"
                  style={{ backgroundColor: 'rgba(235, 124, 22, 0.14)', color: 'var(--hb-amber)' }}
                >
                  <HacIcon glyph="Key" size={16} />
                </div>
                <span className="text-[13px] font-semibold truncate">
                  {isMac
                    ? strings.privNeedMac
                    : privilege.serviceInstalled
                      ? strings.privNeedUpdateWin
                      : strings.privNeedWin}
                </span>
              </div>
              <PrismPillButton
                size="sm"
                variant="primary"
                glyph="Key"
                disabled={privBusy}
                onClick={async () => {
                  setPrivBusy(true)
                  await installPrivilege()
                  setPrivBusy(false)
                }}
              >
                {privBusy
                  ? strings.authorizing
                  : isMac
                    ? strings.privInstallMac
                    : privilege.serviceInstalled
                      ? strings.privUpdateWin
                      : strings.privInstallWin}
              </PrismPillButton>
            </div>
          </PrismCard>
        )}

        {/* Mac lists can be prepared without enabling routing or installing a service. */}
        <div
          inert={macBusy || listDisabled}
          className={
            listDisabled
              ? 'space-y-4 opacity-45 pointer-events-none select-none transition-opacity'
              : 'space-y-4 transition-opacity'
          }
        >
        <PrismToolbar
          left={
            <PrismSegmentedControl
              value={subTab}
              options={tabOptions}
              onChange={(v) => {
                setSubTab(v as SubTab)
                if (isMacDesktop && v === 'running' && subTab !== 'running') void loadRunningProcesses()
              }}
            />
          }
          right={
            <>
              {subTab !== 'selected' && (
                <button
                  type="button"
                  onClick={() => setOnlySelected((v) => !v)}
                  className="h-[36px] px-3.5 rounded-full text-[12.5px] font-medium inline-flex items-center gap-1.5 hb-interactive hover:opacity-88 cursor-pointer active:scale-96"
                  style={{
                    backgroundColor: onlySelected ? 'rgba(var(--hb-primary-rgb), 0.14)' : 'var(--hb-card)',
                    color: onlySelected ? 'var(--hb-primary)' : 'var(--hb-text-muted)',
                    border: onlySelected
                      ? '1px solid rgba(var(--hb-primary-rgb), 0.22)'
                      : '1px solid var(--hb-card-border)'
                  }}
                >
                  {onlySelected && <HacIcon glyph="Check" size={13} color="var(--hb-primary)" />}
                  {strings.onlySelectedFilter}
                </button>
              )}
              <PrismSearchBar
                value={query}
                onChange={setQuery}
                placeholder={strings.searchPlaceholder}
                className="w-52 sm:w-60"
              />
              <PrismTopIconButton
                glyph="Sync"
                title={strings.refresh}
                spinning={
                  subTab === 'bundles'
                    ? bundlesLoading || appsLoading
                    : subTab === 'running'
                      ? processesLoading
                      : appsLoading
                }
                onClick={() => {
                  if (subTab === 'bundles') {
                    // Refresh bundles (1 system scan on Go), then pull the freshly cached installed list (0 extra scan).
                    void loadAppBundles(true).finally(() => {
                      void loadInstalledApps({ silent: true, force: false })
                    })
                  } else if (subTab === 'running') {
                    void loadRunningProcesses()
                  } else {
                    void loadInstalledApps({ force: true }).finally(() => {
                      void loadAppBundles(false, { silent: true })
                    })
                  }
                }}
              />
            </>
          }
        />

        {/* Sub-tab: Common App Bundles */}
        {subTab === 'bundles' && (
          <div className="space-y-4">
            {groupedBundles.map(({ category, items }) => (
              <section key={category}>
                <PrismGroupLabel text={bundleCatLabel(category)} />
                <PrismFluidGrid minItemWidth={270} maxCols={3} gap={12}>
                  {items.map((bundle) => {
                    const checked = enabledBundleIds.includes(bundle.id)
                    const hints = bundle.processHints || []
                    const hintPreview =
                      hints.length <= 2
                        ? hints.join(' · ')
                        : `${hints.slice(0, 2).join(' · ')} +${hints.length - 2}`
                    const detectedPaths = bundle.detectedPaths || []
                    const syncing = Boolean(syncingBundleIds[bundle.id])

                    const richTooltip = (
                      <div className="space-y-2">
                        <div className="flex items-center justify-between gap-2">
                          <span className="text-[12.5px] font-semibold truncate">{bundle.name}</span>
                          {bundle.installed && (
                            <span
                              className="inline-flex items-center gap-1 px-1.5 py-[1.5px] rounded-[6px] text-[10.5px] font-semibold shrink-0"
                              style={{ backgroundColor: 'rgba(40, 184, 78, 0.14)', color: 'var(--hb-green)' }}
                            >
                              <span className="h-1.5 w-1.5 rounded-full" style={{ backgroundColor: 'var(--hb-green)' }} />
                              {strings.installedBadge}
                            </span>
                          )}
                        </div>
                        {hints.length > 0 && (
                          <div>
                            <div className="text-[10.5px] font-medium mb-1" style={{ color: 'var(--hb-text-faint)' }}>
                              {strings.bundleProcessesLabel}
                            </div>
                            <div className="flex flex-wrap gap-1">
                              {hints.map((proc) => (
                                <span
                                  key={proc}
                                  className="px-1.5 py-[2px] rounded-[6px] text-[10.5px] hb-mono"
                                  style={{ backgroundColor: 'var(--hb-block)', color: 'var(--hb-text)' }}
                                >
                                  {proc}
                                </span>
                              ))}
                            </div>
                          </div>
                        )}
                        {detectedPaths.length > 0 && (
                          <div>
                            <div className="text-[10.5px] font-medium mb-0.5" style={{ color: 'var(--hb-text-faint)' }}>
                              {strings.bundleInstallDirLabel}
                            </div>
                            <div className="space-y-0.5">
                              {detectedPaths.map((p) => (
                                <div
                                  key={p}
                                  className="text-[11px] hb-mono break-all leading-snug"
                                  style={{ color: 'var(--hb-text-muted)' }}
                                >
                                  {p}
                                </div>
                              ))}
                            </div>
                          </div>
                        )}
                        {bundle.syncTarget && (
                          <div
                            className="pt-1.5 flex items-center justify-between gap-2"
                            style={{ borderTop: '1px solid var(--hb-divider)' }}
                          >
                            <span className="text-[10.5px] shrink-0" style={{ color: 'var(--hb-text-faint)' }}>
                              {strings.bundleSyncedProxyLabel}
                            </span>
                            <span className="text-[11px] hb-mono font-medium truncate" style={{ color: 'var(--hb-green)' }}>
                              {bundle.syncTarget}
                            </span>
                          </div>
                        )}
                      </div>
                    )

                    return (
                      <PrismTooltip key={bundle.id} content={richTooltip} rich block placement="bottom" delay={260}>
                        <div
                          onClick={() => void toggleAppBundle(scope, bundle.id)}
                          className="hb-card p-3.5 flex items-center gap-3 cursor-pointer active:scale-[0.988]"
                          style={{
                            borderRadius: 20,
                            backgroundColor: checked ? 'rgba(var(--hb-primary-rgb), 0.10)' : 'var(--hb-card)',
                            borderColor: checked ? 'rgba(var(--hb-primary-rgb), 0.22)' : undefined
                          }}
                        >
                          <AppBundleIcon id={bundle.id} iconData={bundle.iconData} size={36} />

                          <div className="min-w-0 flex-1">
                            <div className="flex items-center gap-1.5 min-w-0">
                              <span
                                className="text-[13px] font-semibold truncate"
                                style={{ color: checked ? 'var(--hb-primary)' : 'var(--hb-text)' }}
                              >
                                {bundle.name}
                              </span>
                              {bundle.installed && (
                                <span
                                  className="h-1.5 w-1.5 rounded-full shrink-0"
                                  style={{ backgroundColor: 'var(--hb-green)' }}
                                />
                              )}
                            </div>
                            <div className="text-[11px] hb-mono truncate mt-0.5" style={{ color: 'var(--hb-text-muted)' }}>
                              {hintPreview}
                            </div>
                          </div>

                          <div className="flex items-center gap-2 shrink-0">
                            {isWinBridge && !isMac && bundle.supportsSync && (
                              <button
                                type="button"
                                disabled={syncing}
                                onClick={(e) => {
                                  e.stopPropagation()
                                  void syncLocalTool(bundle.id, bundle.name, !bundle.syncActive)
                                }}
                                className="h-7 px-2.5 rounded-full text-[11px] font-semibold inline-flex items-center gap-1 hb-interactive hover:opacity-88 cursor-pointer active:scale-95 disabled:opacity-50"
                                style={{
                                  backgroundColor: bundle.syncActive
                                    ? 'rgba(40, 184, 78, 0.14)'
                                    : 'var(--hb-block)',
                                  color: bundle.syncActive ? 'var(--hb-green)' : 'var(--hb-text-muted)'
                                }}
                              >
                                {bundle.syncActive && <HacIcon glyph="Check" size={11} color="var(--hb-green)" />}
                                {bundle.syncActive ? strings.syncConfigActive : strings.syncConfigBtn}
                              </button>
                            )}
                            <PrismCheckbox checked={checked} />
                          </div>
                        </div>
                      </PrismTooltip>
                    )
                  })}
                </PrismFluidGrid>
              </section>
            ))}
          </div>
        )}

        {/* Sub-tab: Installed Apps Fluid Grid */}
        {subTab === 'installed' && (
          <PrismFluidGrid minItemWidth={240} maxCols={4} gap={12}>
            {filteredInstalled.map((app) => {
              const checked = entries.some(
                (e) => (!isMac || e.enabled) && (entryKeyMatch(app.execPath, e) || entryKeyMatch(app.installDir, e))
              )
              return (
                <div
                  key={app.id}
                  onClick={() => void toggleInstalledApp(app)}
                  className="hb-card p-3.5 flex items-center gap-3 cursor-pointer active:scale-[0.988]"
                  style={{
                    borderRadius: 20,
                    backgroundColor: checked ? 'rgba(var(--hb-primary-rgb), 0.10)' : 'var(--hb-card)'
                  }}
                >
                  {app.iconData ? (
                    <img src={app.iconData} alt="" className="h-9 w-9 rounded-[11px] object-contain shrink-0" />
                  ) : (
                    <div
                      className="h-9 w-9 rounded-[11px] flex items-center justify-center shrink-0"
                      style={{ backgroundColor: 'var(--hb-block)', color: 'var(--hb-text-muted)' }}
                    >
                      <HacIcon glyph="Apps" size={18} />
                    </div>
                  )}
                  <div className="min-w-0 flex-1">
                    <div
                      className="text-[13px] font-semibold truncate"
                      style={{ color: checked ? 'var(--hb-primary)' : 'var(--hb-text)' }}
                    >
                      {app.name}
                    </div>
                    <div className="text-[11px] hb-mono truncate mt-0.5" style={{ color: 'var(--hb-text-muted)' }}>
                      {app.installDir}
                    </div>
                  </div>
                  <PrismCheckbox checked={checked} />
                </div>
              )
            })}
          </PrismFluidGrid>
        )}

        {/* Sub-tab: Running Processes Fluid Grid */}
        {subTab === 'running' && (
          <PrismFluidGrid minItemWidth={290} maxCols={3} gap={12}>
            {filteredProcs.map((proc) => {
              const checked = entries.some((e) => (!isMac || e.enabled) && entryKeyMatch(proc.execPath, e))
              return (
                <div
                  key={`${proc.pid}-${proc.execPath}`}
                  onClick={() => void toggleRunningProc(proc)}
                  className="hb-card p-3.5 flex items-center gap-3 cursor-pointer active:scale-[0.99]"
                  style={{
                    borderRadius: 20,
                    backgroundColor: checked ? 'rgba(var(--hb-primary-rgb), 0.10)' : 'var(--hb-card)'
                  }}
                >
                  {proc.iconData ? (
                    <img src={proc.iconData} alt="" className="h-8 w-8 rounded-[10px] object-contain shrink-0" />
                  ) : (
                    <div
                      className="h-8 w-8 rounded-[10px] flex items-center justify-center shrink-0"
                      style={{ backgroundColor: 'var(--hb-block)', color: 'var(--hb-text-muted)' }}
                    >
                      <HacIcon glyph="Memory" size={16} />
                    </div>
                  )}
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-2">
                      <span
                        className="text-[13px] font-semibold truncate"
                        style={{ color: checked ? 'var(--hb-primary)' : 'var(--hb-text)' }}
                      >
                        {proc.name}
                      </span>
                      <TinyTagPill text={`PID ${proc.pid}`} />
                    </div>
                    <div className="text-[11px] hb-mono truncate mt-0.5" style={{ color: 'var(--hb-text-muted)' }}>
                      {proc.execPath}
                    </div>
                  </div>
                  <PrismCheckbox checked={checked} />
                </div>
              )
            })}
          </PrismFluidGrid>
        )}

        {/* Sub-tab: Unified Selected Overview (Checked Bundles + Custom Rules — count always matches header!) */}
        {subTab === 'selected' && (
          <>
            {selectedBundles.length === 0 && filteredCustom.length === 0 ? (
              <PrismCard padding="py-12 px-6" radius={24}>
                <div className="flex flex-col items-center text-center gap-2.5">
                  <div
                    className="h-12 w-12 rounded-2xl flex items-center justify-center"
                    style={{ backgroundColor: 'var(--hb-block)', color: 'var(--hb-text-muted)' }}
                  >
                    <HacIcon glyph="Apps" size={22} />
                  </div>
                  <p className="text-[13px]" style={{ color: 'var(--hb-text-muted)' }}>
                    {strings.noPerAppRulesHint}
                  </p>
                </div>
              </PrismCard>
            ) : (
              <div className="space-y-4">
                {selectedBundles.length > 0 && (
                  <PrismFluidGrid minItemWidth={300} maxCols={3} gap={12}>
                    {selectedBundles.map((bundle) => (
                      <PrismCard key={`b-${bundle.id}`} padding="px-4 py-3" radius={20}>
                        <div className="flex items-center justify-between gap-3">
                          <div className="flex items-center gap-3 min-w-0 flex-1">
                            <AppBundleIcon id={bundle.id} iconData={bundle.iconData} size={34} />
                            <div className="min-w-0 flex-1">
                              <div className="flex items-center gap-1.5 min-w-0">
                                <span className="text-[13.5px] font-semibold truncate">{bundle.name}</span>
                                <TinyTagPill text={strings.bundleTag} accentColor="var(--hb-primary)" />
                              </div>
                              <div className="text-[11px] hb-mono truncate mt-0.5" style={{ color: 'var(--hb-text-muted)' }}>
                                {(bundle.processHints || []).join(' · ')}
                              </div>
                            </div>
                          </div>
                          <PrismTooltip content={strings.delete}>
                            <button
                              type="button"
                              aria-label={strings.delete}
                              onClick={() => void toggleAppBundle(scope, bundle.id)}
                              className="h-8 w-8 rounded-full flex items-center justify-center shrink-0 cursor-pointer hb-interactive hover:opacity-85 active:scale-90"
                              style={{ backgroundColor: 'rgba(255,59,48,0.12)', color: 'var(--hb-red)' }}
                            >
                              <HacIcon glyph="Delete" size={14} />
                            </button>
                          </PrismTooltip>
                        </div>
                      </PrismCard>
                    ))}
                  </PrismFluidGrid>
                )}

                {filteredCustom.length > 0 && (
                  <PrismFluidGrid minItemWidth={440} maxCols={2} gap={12}>
                    {filteredCustom.map((entry) => (
                      <PrismCard
                        key={entry.id}
                        padding="px-4 py-3.5"
                        radius={20}
                        className={entry.enabled ? '' : 'opacity-60'}
                      >
                        <div className="flex flex-wrap items-center justify-between gap-3">
                          <div className="min-w-0 flex-1">
                            <div className="text-[13.5px] font-semibold truncate">{entry.name}</div>
                            <div className="text-[11.5px] hb-mono truncate mt-0.5" style={{ color: 'var(--hb-text-muted)' }}>
                              {entry.pattern}
                            </div>
                          </div>
                          <div className="flex items-center gap-2.5 shrink-0">
                            <PrismSelect
                              value={entry.matchMode}
                              options={matchModeOptions}
                              align="right"
                              onChange={(m) => handleEntryModeChange(entry, m as PerAppMatchMode)}
                              className="w-[120px]"
                            />
                            <PrismSwitch
                              label={entry.name}
                              checked={entry.enabled}
                              onChange={(checked) => {
                                const next = entries.map((e) => (e.id === entry.id ? { ...e, enabled: checked } : e))
                                void saveEntries(next)
                              }}
                            />
                            <PrismTooltip content={strings.delete}>
                              <button
                                type="button"
                                aria-label={strings.delete}
                                onClick={() => {
                                  const next = entries.filter((e) => e.id !== entry.id)
                                  void saveEntries(next)
                                }}
                                className="h-8 w-8 rounded-full flex items-center justify-center cursor-pointer hb-interactive hover:opacity-85 active:scale-90"
                                style={{ backgroundColor: 'rgba(255,59,48,0.12)', color: 'var(--hb-red)' }}
                              >
                                <HacIcon glyph="Delete" size={14} />
                              </button>
                            </PrismTooltip>
                          </div>
                        </div>
                      </PrismCard>
                    ))}
                  </PrismFluidGrid>
                )}
              </div>
            )}
          </>
        )}
        </div>
      </div>

      <PrismDialog open={showManual} title={editingRule ? t('编辑匹配规则', '編輯比對規則', 'Edit match rule') : strings.addManualRule} onClose={closeManual}>
        <form onSubmit={handleAddManual} className="space-y-3.5">
          <PrismTextField
            label={strings.manualNameLabel}
            value={manualName}
            onChange={setManualName}
            placeholder="Git CLI / Steam / Safari"
          />
          <div>
            <label className="block text-[12px] font-medium mb-1.5 pl-1" style={{ color: 'var(--hb-text-muted)' }}>
              {strings.manualModeLabel}
            </label>
            <PrismSelect
              value={manualMode}
              options={matchModeOptions}
              onChange={(v) => { setManualMode(v as PerAppMatchMode); setManualError('') }}
              className="w-full"
            />
          </div>
          <PrismTextField
            label={strings.manualPatternLabel}
            required
            mono
            value={manualPattern}
            onChange={v => { setManualPattern(v); setManualError('') }}
            placeholder={
              isMac ? macExamples[manualMode] : manualMode === 'process_name'
                ? 'language_server.exe'
                : manualMode === 'bundle_prefix'
                  ? '/Applications/Telegram.app'
                  : 'C:\\Program Files\\...'
            }
          />
          {manualError && <p role="alert" className="text-[13px]" style={{ color: 'var(--hb-red)' }}>{manualError}</p>}
          <div className="flex justify-end gap-2 pt-2">
            <PrismPillButton variant="ghost" onClick={closeManual}>
              {strings.cancel}
            </PrismPillButton>
            <PrismPillButton type="submit" variant="primary" disabled={macBusy || !manualPattern.trim()}>
              {strings.save}
            </PrismPillButton>
          </div>
        </form>
      </PrismDialog>
    </PrismPageShell>
  )
}
