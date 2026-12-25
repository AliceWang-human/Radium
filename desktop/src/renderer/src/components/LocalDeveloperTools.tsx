import { appName, isRustNetworkLab } from '@/utils/identity'
import React, { useEffect, useRef, useState } from 'react'
import { PrismPageShell } from '@/prism/PrismLayout'
import {
  PrismCard, PrismConfirmDialog, PrismGroupedCard, PrismHairlineDivider, PrismPillButton,
  PrismTopIconButton, TinyTagPill
} from '@/prism/PrismKit'
import { useAppStore } from '@/store/useAppStore'

const tools = [
  { id: 'git', name: 'Git', path: '~/.gitconfig' },
  { id: 'npm_pnpm', name: 'npm / pnpm', path: '~/.npmrc' },
  { id: 'python_uv', name: 'pip', path: '~/.config/pip/pip.conf' },
  { id: 'cargo_go', name: 'Cargo', path: '~/.cargo/config.toml' }
] as const

type Tool = (typeof tools)[number]
type ToolStatus = { id: Tool['id']; state: 'off' | 'managed' | 'stale' | 'changed' | 'paused'; target?: string }
type Action = 'link' | 'retry' | 'unlink' | 'forget'
type Request = { tool: Tool; action: Action; port: number; previous?: string }

const availableActions: Record<ToolStatus['state'], Action[]> = {
  off: ['link'],
  managed: ['unlink'],
  stale: ['retry', 'unlink'],
  changed: ['forget'],
  paused: []
}
const needsProxy = (action: Action) => action === 'link' || action === 'retry'

function labels(language: string) {
  const locale = language === 'SYSTEM' ? navigator.language : language
  const chinese = /^zh/i.test(locale)
  const traditional = /^zh[-_](tw|hk|hant|mo)/i.test(locale)
  return (cn: string, tw: string, en: string) => !chinese ? en : traditional ? tw : cn
}

export const developerToolsTitle = (language: string) =>
  labels(language)('开发工具', '開發工具', 'Developer Tools')

export const LocalDeveloperTools: React.FC<{ embedded?: boolean }> = ({ embedded }) => {
  const language = useAppStore((s) => s.settings?.language || 'ZH_CN')
  const goBack = useAppStore((s) => s.goBack)
  const toast = useAppStore((s) => s.toast)
  const disconnected = useAppStore((s) => s.coreDisconnected)
  const running = useAppStore((s) => s.status?.state === 'RUNNING')
  const port = useAppStore((s) => s.status?.state === 'RUNNING' ? s.status.mixedPort : s.settings?.mixedPort || 0)
  const [items, setItems] = useState<ToolStatus[] | null>(null)
  const [failed, setFailed] = useState(false)
  const [refresh, setRefresh] = useState(0)
  const [pending, setPending] = useState<Request | null>(null)
  const consent = useRef<Request | null>(null)
  const [saving, setSaving] = useState(false)
  const writing = useRef(false)
  const text = labels(language)
  const isolated = window.hacbox.isolatedToolHome === true
  const privateDir = isRustNetworkLab ? 'Radium/Private' : 'Lab/Private'
  const toolPath = (tool: Tool) => isolated ? privateDir + tool.path.slice(1) : tool.path
  const isolatedNotice = isRustNetworkLab ? text(
    '关联仅修改 Radium 私有目录，不会更改终端配置。可复制下方命令到当前终端，关闭该终端后失效。',
    '連結只修改 Radium 私有目錄，不會變更終端機設定。可複製下方指令至目前終端機，關閉後失效。',
    'Links affect only Radium’s private directory. Paste the command below in your terminal to use the proxy for that session.'
  ) : text(
    '这里只修改 Lab 私有目录里的配置。你在终端中使用的开发工具仍沿用原设置。',
    '這裡只修改 Lab 私有目錄內的設定。你在終端機使用的開發工具仍沿用原設定。',
    'Changes apply only to the private Lab directory. Tools in your terminal keep their existing settings.'
  )
  const endpoint = port >= 1024 && port <= 65535 && Number.isInteger(port) ? `127.0.0.1:${port}` : ''
  const canLink = !disconnected && running && Boolean(endpoint)
  const sessionCommand = 'export http_proxy=http://' + endpoint + ' https_proxy=http://' + endpoint
  const actions = {
    link: text('关联', '連結', 'Link'),
    retry: text('重新同步', '重新同步', 'Resync'),
    unlink: text('解除关联', '解除連結', 'Unlink'),
    forget: text('忘记关联', '忘記連結', 'Forget link')
  }
  const statusLabels = {
    off: text('未关联', '未連結', 'Not linked'),
    managed: (isolated ? privateDir + ' · ' : '') + text('已关联', '已連結', 'Linked'),
    stale: text('待同步', '待同步', 'Sync needed'),
    changed: text('外部变更', '外部變更', 'Changed externally'),
    paused: text('已暂停', '已暫停', 'Paused')
  }
  const confirmations = {
    link: text(
      '将修改当前用户的全局配置。请核对以下代理地址。已有代理不会被覆盖。',
      '將修改目前使用者的全域設定。請核對以下代理位址。已有代理不會被覆寫。',
      'Check the proxy address below. Linking changes your user-wide configuration. Existing proxy entries are protected.'
    ),
    retry: text(
      '将更新当前用户全局配置中的代理地址。若文件已被其他程序修改，将停止写入。',
      '將更新目前使用者全域設定中的代理位址。若檔案已被其他程式修改，將停止寫入。',
      'This updates the proxy address in your user-wide configuration. Files edited elsewhere are left untouched.'
    ),
    unlink: text(
      '将从用户全局配置中移除本次关联。若文件已被其他程序修改，将停止写入。',
      '將從使用者全域設定中移除此連結。若檔案已被其他程式修改，將停止寫入。',
      'This removes the link from your user-wide configuration. Files edited elsewhere are left untouched.'
    ),
    forget: text(
      `只删除 ${appName} 的关联记录，不会修改或恢复配置文件。`,
      `只刪除 ${appName} 的連結記錄，不會修改或還原設定檔。`,
      `Only the ${appName} link record will be deleted. The configuration file will not be edited or restored.`
    )
  }
  const manualCheck = text(
    '请手动检查文件中是否仍有旧的代理设置。',
    '請手動檢查檔案中是否仍有舊的代理設定。',
    'Manually check the file for any remaining proxy settings.'
  )
  const startFirst = text(
    '请先启动本地代理并核对端口，再关联开发工具。',
    '請先啟動本機代理並核對連接埠，再連結開發工具。',
    'Start the local proxy and check the port before linking a tool.'
  )
  const preferTemporary = text(
    '同时使用其他代理客户端时，建议只为当前终端命令指定代理。',
    '同時使用其他代理用戶端時，建議只為目前的終端機指令指定代理。',
    'If another proxy client is running, use a temporary proxy for the current terminal command.'
  )

  const request = (next: Request | null) => {
    consent.current = next
    setPending(next)
  }

  useEffect(() => {
    let current = true
    request(null)
    setItems(null)
    setFailed(false)
    if (disconnected) return
    // Inspect only records owned by this profile. Never enumerate installed apps.
    void window.hacbox.rpc<ToolStatus[]>('localPort/tools').then(rows => {
      if (!current) return
      if (!Array.isArray(rows) || rows.length !== tools.length || !tools.every(tool =>
        rows.some(row => row.id === tool.id && Object.hasOwn(availableActions, row.state))
      )) {
        setFailed(true)
        return
      }
      setItems(rows)
    }).catch(() => {
      if (current) setFailed(true)
    })
    return () => {
      current = false
      consent.current = null
    }
  }, [port, running, disconnected, refresh])

  const confirm = async () => {
    if (!pending || consent.current !== pending || writing.current) return
    request(null)
    const { tool, action } = pending
    const enable = needsProxy(action)
    const live = useAppStore.getState()
    if (live.coreDisconnected) return
    if (enable && (!canLink || live.status?.state !== 'RUNNING' || live.status.mixedPort !== pending.port)) {
      toast(startFirst, 'error')
      return
    }
    writing.current = true
    setSaving(true)
    try {
      if (action === 'forget') {
        await window.hacbox.rpc('localPort/forgetTool', { id: tool.id, confirm: true })
        toast(tool.name + ' · ' + text('已忘记关联。', '已忘記連結。', 'Link forgotten. ') + manualCheck, 'success')
      } else {
        // The legacy response may be a bundle list. Always refresh the compact status instead.
        await window.hacbox.rpc('apps/syncLocalTool', {
          id: tool.id, enable,
          ...(enable ? { expectedPort: pending.port } : {}),
          ...(action === 'retry' ? { retry: true } : {})
        })
        const result = action === 'retry' ? text('已重新同步', '已重新同步', 'Resynced')
          : enable ? text('已关联', '已連結', 'Linked') : text('已解除关联', '已解除連結', 'Unlinked')
        toast(tool.name + ' · ' + (isolated ? privateDir + ' · ' : '') + result, 'success')
      }
    } catch (error) {
      const reason = action === 'forget'
        ? text('未能忘记关联，请刷新后核对状态。', '無法忘記連結，請重新整理後核對狀態。', 'Could not forget the link. Refresh and check its status.')
        : /local_port_not_ready/i.test(String(error)) ? startFirst
        : /existing proxy/i.test(String(error))
          ? text('已有代理配置，已保留原设置。', '已有代理設定，已保留原設定。', 'Existing proxy settings were preserved.')
          : text('同步失败，请检查配置文件和权限。', '同步失敗，請檢查設定檔與權限。', 'Sync failed. Check the file and its permissions.')
      toast(tool.name + ' · ' + reason, 'error')
    } finally {
      writing.current = false
      setSaving(false)
      setItems(null)
      setRefresh(n => n + 1)
    }
  }

  const error = disconnected || failed
  const loading = !error && !items
  return (
    <PrismPageShell
      title={developerToolsTitle(language)}
      subtitle={endpoint && !disconnected ? `${endpoint} · ${running ? text('运行中', '執行中', 'Running') : text('已停止', '已停止', 'Stopped')}` : undefined}
      embedded={embedded}
      showBack={!embedded}
      onBack={goBack}
      actions={
        <PrismTopIconButton glyph="Sync" title={text('刷新', '重新整理', 'Refresh')}
          spinning={loading} disabled={loading || saving || disconnected}
          onClick={() => setRefresh(n => n + 1)} />
      }
    >
      <div className="space-y-3">
        <PrismCard padding="p-4" radius={18}>
          <p className="text-[13px] leading-relaxed">{preferTemporary}</p>
          {canLink && (
            <code className="block mt-2 text-[12px] hb-mono hb-select-text break-all" style={{ color: 'var(--hb-primary)' }}>
              {`git -c http.proxy=http://${endpoint} config --get http.proxy`}
            </code>
          )}
          <p className="mt-2 text-[12px] leading-relaxed" style={{ color: 'var(--hb-text-muted)' }}>
            {isolated ? isolatedNotice : text(
              '关联会修改当前用户的全局配置，退出应用后设置仍保留。端口变化后，请检查是否有工具待同步。',
              '連結會修改目前使用者的全域設定，結束程式後仍會保留。連接埠變更後，請檢查是否有工具待同步。',
              'Linking edits your user-wide settings. They persist after you quit. After a port change, check for tools that need to be resynced.'
            )}
          </p>
          {isRustNetworkLab && isolated && canLink && <>
            <code className="block mt-2 text-xs hb-select-text break-all">{sessionCommand}</code>
            <PrismPillButton size="sm" onClick={async () => {
              try {
                await window.hacbox.writeClipboard(sessionCommand)
                toast(text('已复制', '已複製', 'Copied'), 'success')
              } catch { toast(text('复制失败', '複製失敗', 'Copy failed'), 'error') }
            }}>{text('复制当前终端命令','複製目前終端機指令','Copy for current terminal')}</PrismPillButton>
          </>}
        </PrismCard>
        {!canLink && !error && (
          <p role="status" className="px-2 text-[13px]" style={{ color: 'var(--hb-amber)' }}>
            {startFirst}{' '}{text('仍可解除已核实的关联。', '仍可解除已核實的連結。', 'You can still unlink verified tools.')}
          </p>
        )}
        {error && (
          <p role="alert" className="px-2 text-[13px]" style={{ color: 'var(--hb-red)' }}>
            {disconnected
              ? text('核心已断开，请等待重连后再管理关联。', '核心已斷線，請等待重新連線後再管理連結。', 'Core offline. Wait for reconnection before managing tool links.')
              : text('无法读取关联状态，请检查核心连接后刷新。', '無法讀取連結狀態，請檢查核心連線後重新整理。', 'Unable to read tool status. Check the core connection and refresh.')}
          </p>
        )}
        <PrismGroupedCard>
          {tools.map((tool, index) => {
            const row = items?.find(item => item.id === tool.id)
            const managed = row?.state === 'managed'
            const stale = row?.state === 'stale'
            const changed = row?.state === 'changed'
            const paused = row?.state === 'paused'
            const available = row ? availableActions[row.state] : []
            const status = row ? statusLabels[row.state]
              : loading ? text('读取中', '讀取中', 'Loading') : text('未知', '未知', 'Unknown')
            return (
              <React.Fragment key={tool.id}>
                {index > 0 && <PrismHairlineDivider />}
                <div className="px-[18px] py-3 flex flex-wrap items-center justify-between gap-3">
                  <div className="min-w-0 flex-[1_1_185px] space-y-1">
                    <div className="flex items-center gap-2 flex-wrap">
                      <span className="text-[14px] font-semibold">{tool.name}</span>
                      <TinyTagPill text={status} accentColor={managed ? 'var(--hb-green)' : paused || stale || changed ? 'var(--hb-amber)' : undefined} />
                    </div>
                    <code className="block text-[12px] break-all hb-mono hb-select-text" style={{ color: 'var(--hb-text-muted)' }}>{toolPath(tool)}</code>
                    {managed && row.target && (
                      <p className="text-[12px] break-all">{text('上次同步', '上次同步', 'Last synced')} · {row.target}</p>
                    )}
                    {stale && (
                      <p className="text-[12px] break-all" style={{ color: 'var(--hb-amber)' }}>
                        {text('旧地址', '舊位址', 'Previous address')} · {row.target || text('未知', '未知', 'Unknown')}
                      </p>
                    )}
                    {changed && (
                      <p className="text-[12px] leading-relaxed" style={{ color: 'var(--hb-amber)' }}>
                        {text('配置已被修改或删除，已停止写入。', '設定已被修改或刪除，已停止寫入。', 'Configuration changed or removed. Writes are paused. ')}{manualCheck}
                      </p>
                    )}
                    {paused && (
                      <p className="text-[12px] leading-relaxed" style={{ color: 'var(--hb-amber)' }}>
                        {text('无法核实原配置，已停止写入。请检查文件后刷新。', '無法核對原設定，已停止寫入。請檢查檔案後重新整理。', 'Could not verify the file. Writes are paused. Check it and refresh.')}
                      </p>
                    )}
                  </div>
                  {available.length > 0 && (
                    <div className="flex flex-wrap gap-2">
                      {available.map(action => {
                        const disabled = error || saving || !row || (needsProxy(action) && !canLink)
                          || (action === 'retry' && (!row.target || row.target === 'http://' + endpoint))
                        return (
                          <PrismPillButton key={action} size="sm" variant={action === 'unlink' ? 'ghost' : 'secondary'}
                            disabled={disabled} onClick={() => {
                              if (!disabled) request({ tool, action, port, previous: row?.target })
                            }}>
                            {actions[action]}
                          </PrismPillButton>
                        )
                      })}
                    </div>
                  )}
                </div>
              </React.Fragment>
            )
          })}
        </PrismGroupedCard>
      </div>
      {pending && !error && (!needsProxy(pending.action) || (canLink && pending.port === port)) && (
        <PrismConfirmDialog
          open
          title={`${actions[pending.action]} ${pending.tool.name}`}
          confirmText={actions[pending.action]}
          cancelText={text('取消', '取消', 'Cancel')}
          hint={pending.action === 'forget' ? manualCheck : needsProxy(pending.action) ? preferTemporary : undefined}
          onClose={() => request(null)}
          onConfirm={() => void confirm()}
        >
          <p className="text-[13px] leading-relaxed">{isolated && pending.action !== 'forget' ? isolatedNotice : confirmations[pending.action]}</p>
          <div className="mt-3 p-3 rounded-xl hb-mono text-[12px] break-all" style={{ backgroundColor: 'var(--hb-block)' }}>
            <div>{toolPath(pending.tool)}</div>
            {pending.action === 'retry' && <div>{text('旧地址', '舊位址', 'Previous address')} · {pending.previous}</div>}
            {pending.action === 'unlink' && <div>{pending.previous}</div>}
            {needsProxy(pending.action) && <div>{text('新地址', '新位址', 'New address')} · {'http://' + endpoint}</div>}
          </div>
        </PrismConfirmDialog>
      )}
    </PrismPageShell>
  )
}
