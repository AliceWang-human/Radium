import { resolvedLanguage } from '@/i18n/locale'
import { desktopNetwork, macNetworkAuthorized, type AppSettings, type CoreStatus, type DesktopUpdateState, type PrivilegeStatus } from '@shared/types'
import { appName, isMacDesktop, isRadium, macEdition } from '@/utils/identity'

export function macText(language = 'ZH_CN') {
  const locale = resolvedLanguage(language)
  return (cn: string, tw: string, en: string) => locale === 'EN' ? en : locale === 'ZH_TW' ? tw : cn
}

// A missing result by itself is not an error. Only display known codes.
export function macEgressLabel(
  t: ReturnType<typeof macText>, offline: boolean, changing: boolean,
  error: string | null, fallback: string
) {
  if (offline) return t('暂无出口 IP', '暫無出口 IP', 'Exit IP unavailable')
  if (changing) return t('正在读取网络状态…', '正在讀取網路狀態…', 'Reading network status…')
  if (!error) return t('点击检测出口 IP', '按一下檢測出口 IP', 'Check exit IP')
  switch (error) {
    case 'mac_egress_timeout':
      return t('直连查询超时，点击重试', '直連查詢逾時，按一下重試', 'Direct lookup timed out. Retry')
    case 'mac_egress_limited':
      return t('查询次数受限，请稍后重试', '查詢次數受限，請稍後重試', 'Lookup limit reached. Try again later')
    case 'mac_egress_unavailable':
      return t('暂时无法查询直连 IP，点击重试', '暫時無法查詢直連 IP，按一下重試', 'Direct IP unavailable. Retry')
    default:
      return fallback
  }
}

// During a cold start the language preference is still encrypted. Match only
// fixed codes, including Electron's invoke prefix, and never echo the input.
export function macStateError(message: string | undefined, language = 'SYSTEM'): string | null {
  if (!isMacDesktop || typeof message !== 'string') return null
  const t = macText(language)
  // Runtime write errors may have an additional ": original file preserved".
  const code = message.match(/(?:^|:\s*)(mac_(?:keychain|state)_\w+)(?=:|$)/)?.[1]
  switch (code) {
    case 'mac_keychain_unavailable': return t(
      '迁移旧版加密数据需要读取原登录钥匙串。请解锁后重试。原数据已保留，迁移成功后无需再访问钥匙串。',
      '移轉舊版加密資料需要讀取原登入鑰匙圈。請解鎖後再試。原始資料已保留，移轉成功後無須再存取鑰匙圈。',
      'Migration requires the original login keychain. Unlock it and retry. Your old data is intact. After migration, the app no longer needs the keychain for local data.'
    )
    case 'mac_keychain_missing': return t(
      '迁移旧版数据所需的密钥不在登录钥匙串中。请保留原数据，确认使用原来的 macOS 账户和应用版本。',
      '移轉舊版資料所需的金鑰不在登入鑰匙圈中。請保留原始資料，確認使用原來的 macOS 帳號和應用程式版本。',
      'The key for migrating your old data is missing from the login keychain. Keep the original files and verify your Mac account and app edition.'
    )
    case 'mac_state_invalid': return t(
      '无法验证本机数据。数据文件可能已损坏，或本地密钥缺失、不匹配。请保留原文件和密钥，检查是否有可用备份。',
      '無法驗證本機資料。資料檔案可能已損毀，或本機金鑰遺失、不符。請保留原始檔案和金鑰，檢查是否有可用備份。',
      'The data may be damaged or the local key may be missing or incorrect. Keep the original files and key and check for backups.'
    )
    case 'mac_state_busy': return t(
      '本机数据正在使用中。请等待其他实例退出后重试。', '本機資料正在使用中。請等待其他執行個體結束後再試。',
      'Local data is in use. Wait for the other instance to exit, then retry.'
    )
    case 'mac_state_write_failed': return t(
      '无法保存加密数据。请检查磁盘空间和文件写入权限后重试。', '無法儲存加密資料。請檢查磁碟空間和檔案寫入權限後再試。',
      'Could not save encrypted data. Check disk space and file permissions, then retry.'
    )
    default: return null
  }
}

// Never echo installer output, which can include system paths and diagnostics.
export function macInstallError(message: string, language?: string): string {
  const t = macText(language)
  if (message.includes('mac_network_recovery_pending')) return macNetworkError('mac_network_recovery_pending', language)
  if (message.includes('mac_network_admin_required')) return t(
    '当前账户不属于 Mac 管理员组。请使用管理员账户授权。',
    '目前帳號不屬於 Mac 管理員群組。請使用管理員帳號授權。',
    'Sign in with a Mac administrator account to grant access.'
  )
  if (isRadium && message.includes('mac_network_install_location')) return t(
    `请从 /Applications/${appName}.app 打开应用后再授权。`,
    `請從 /Applications/${appName}.app 開啟應用程式後再授權。`,
    `Open /Applications/${appName}.app before granting network access.`
  )
  if (message.includes('mac_network_install_location')) return t(
    `请将正式版 ${appName} 移到 /Applications/${appName}.app，从该位置打开后再授权。`,
    `請將正式版 ${appName} 移到 /Applications/${appName}.app，從該位置開啟後再授權。`,
    `Move ${appName} to /Applications/${appName}.app and open it there to authorize network access.`
  )
  if (message.includes('mac_network_busy')) return t(
    `网络辅助程序正在使用中。请在 ${appName} 断开并恢复网络设置后重试。`,
    `網路輔助程式正在使用中。請等 ${appName} 中斷連線並復原網路設定後再試。`,
    `The network helper is in use. Retry after ${appName} disconnects and restores network settings.`
  )
  return t(
    '未完成网络授权。请重新检查权限，或重试并在 macOS 提示时授权。',
    '未完成網路授權。請重新檢查權限，或再試一次並在 macOS 提示時授權。',
    'Authorization did not finish. Check permissions or try again and approve the macOS prompt.'
  )
}

export function problemText(code: string, language?: string): string | null {
  const t = macText(language)
  switch (code.replace(/^Error:\s*/, '')) {
    case 'import_empty': return t('没有可导入的内容。', '沒有可匯入的內容。', 'There is no content to import.')
    case 'import_json_invalid': return t('JSON 格式有误，请检查括号和引号。', 'JSON 格式有誤，請檢查括號和引號。', 'Invalid JSON. Check the brackets and quotation marks.')
    case 'import_wireguard_incomplete': return t('WireGuard 配置不完整，请检查接口和对端参数。', 'WireGuard 設定不完整，請檢查介面和對端參數。', 'Incomplete WireGuard configuration. Check the interface and peer settings.')
    case 'import_config_invalid': return t('无法解析配置，请检查格式和必填参数。', '無法解析設定，請檢查格式和必填參數。', 'Could not parse the configuration. Check the format and required fields.')
    case 'import_full_required': return t('请提供完整的 Clash 或 sing-box 配置，或改用仅导入节点。', '請提供完整的 Clash 或 sing-box 設定，或改用僅匯入節點。', 'Provide a complete Clash or sing-box configuration or choose nodes only.')
    case 'import_skipped_lines': return t('已略过无法识别的行。', '已略過無法辨識的行。', 'Unrecognized lines were skipped.')
    case 'subscription_empty': return t('未找到有效节点，请检查订阅内容。', '未找到有效節點，請檢查訂閱內容。', 'No valid nodes found. Check the subscription.')
    case 'group_changed': return t('订阅已变更，请重新打开编辑窗口。', '訂閱已變更，請重新開啟編輯視窗。', 'The subscription changed. Reopen the editor.')
    case 'rule_set_stale': return t('规则集或配置已变更，请刷新后重试。', '規則集或設定已變更，請重新整理後重試。', 'The configuration or rule sets changed. Refresh before retrying.')
    case 'tailscale_exit_restore_failed': return t('出口切换后保存和恢复均失败，请核对当前出口。', '出口切換後儲存和還原均失敗，請核對目前出口。', 'Could not save or restore the exit node. Verify the active exit.')
    case 'operation_outcome_unknown': return t('操作结果尚未确认，请先刷新状态，避免重复提交。', '操作結果尚未確認，請先重新整理狀態，避免重複提交。', 'Outcome unknown. Refresh the state before trying again.')
    case 'configuration_changed': return t('配置已变更，请刷新后重试。','設定已變更，請重新整理後重試。','Configuration changed. Refresh and try again.')
    case 'configuration_referenced': return t('请先解除相关引用。','請先解除相關參照。','Remove or reassign dependent references first.')
    case 'profile_no_timeouts': return t('这次测速没有可删除的超时节点。','這次測速沒有可刪除的逾時節點。','No timed-out nodes to remove from this run.')
    case 'dashboard_unavailable': return t('请先启动内核并启用本机面板。','請先啟動核心並啟用本機面板。','Start the core and enable the local dashboard first.')
    case 'operation_timeout': return t('操作超时，请先核对当前状态。','操作逾時，請先核對目前狀態。','Operation timed out. Check the current state before retrying.')
    case 'local_tool_changed': return t('工具配置已变更，请检查原文件。','工具設定已變更，請檢查原檔。','The tool configuration changed. Check the original file.')
    case 'local_tool_failed': return t('无法同步工具配置，请检查文件格式和访问权限。','無法同步工具設定，請檢查檔案格式和存取權限。','Check the tool configuration format and file permissions.')
    case 'operation_cancelled': return t('操作已取消。', '操作已取消。', 'Operation cancelled.')
    case 'mac_local_resource': return t(
    '配置引用了本机文件或额外服务。请使用内嵌证书，在工具页管理规则集和服务。',
    '設定引用了本機檔案或額外服務。請使用內嵌憑證，在工具頁管理規則集和服務。',
    'This profile uses local files or extra services. Use inline certificates and manage rule sets and services in Tools.'
  )
    case 'tailscale_control_changed': return t('请重新输入或清除已保存的密钥。', '請重新輸入或清除已儲存的金鑰。', 'Re-enter or clear the saved key.')
    case 'core_queue_full':
    case 'operation_busy': return t('已有任务正在进行，请稍后再试。', '已有工作正在進行，請稍後再試。', 'Another task is running. Try again later.')
    case 'operation_failed': return t('操作未完成，请检查配置及核心状态。', '操作未完成，請檢查設定及核心狀態。', 'The operation did not finish. Check the configuration and core status.')
    default: return null
  }
}

export function macNetworkError(message: string, language?: string): string {
  const known = problemText(message, language)
  if (known) return known
  const t = macText(language)
  if (message.includes('policy_selection_reconcile_required')) return t(
    '切换与恢复均未完成，请断开连接并核对节点后重新连接。','切換與還原均未完成，請中斷連線並核對節點後重新連線。',
    'Could not restore the previous selection. Disconnect, check the selected node and reconnect.'
  )
  if (isMacDesktop && /core_(?:stop_timeout|restart_required|cleanup_pending)/.test(message)) return t(
    '核心仍在清理网络资源。请等待清理完成后再连接或更新。',
    '核心仍在清理網路資源。請等待清理完成後再連線或更新。',
    'The core is still releasing network resources. Wait for cleanup before connecting or updating.'
  )
  if (isMacDesktop && message.includes('core_start_timeout')) return t(
    '核心启动超时，请在清理结束后重试。', '核心啟動逾時，請在清理結束後重試。',
    'Core startup timed out. Retry after cleanup finishes.'
  )
  const exit = isMacDesktop && message.match(/mac_core_exit \((code \d+|SIG[A-Z0-9]+|EOF)\)/)
  if (exit) {
    const status = exit[1]
    return t(
      `内核异常退出（${status.replace('code ', '退出码 ')}）。请在「工具」中查看内核日志。`,
      `核心異常結束（${status.replace('code ', '結束碼 ')}）。請在「工具」中查看核心日誌。`,
      `Core exited unexpectedly (${status}). See the core logs in Tools.`
    )
  }
  if (isMacDesktop && message.includes('mac_start_cancelled')) return t(
    '已取消本次连接。', '已取消本次連線。', 'Connection attempt cancelled.'
  )
  if (macEdition !== 'release') return message
  if (message.includes('mac_per_app_invalid_match')) return t(
    '分应用规则无效。请检查应用包路径、进程名或正则表达式。',
    '分應用規則無效。請檢查應用程式套件路徑、程序名稱或正規表示式。',
    'Invalid per-app rule. Check the app path, process name or regular expression.'
  )
  if (message.includes('mac_proxy_restore_failed')) return t(
    '系统代理尚未恢复。请检查 macOS 网络代理设置后重试。',
    '系統代理尚未復原。請檢查 macOS 網路代理設定後再試。',
    'System proxy settings have not been restored. Check macOS proxy settings and retry.'
  )
  if (message.includes('mac_proxy_conflict')) return t(
    `其他程序已启用系统代理。请在原代理停止使用后再连接 ${appName}。`,
    `其他程式已啟用系統代理。請在原代理停止使用後再連線 ${appName}。`,
    `Another app has enabled a system proxy. Connect ${appName} once the other proxy is no longer in use.`
  )
  if (message.includes('mac_network_install_') || message.includes('mac_network_busy')) return macInstallError(message, language)
  if (message.includes('mac_network_update_required')) return t(
    '请重新授权以更新网络辅助程序。更新后，辅助程序仅在使用系统代理或 TUN 时启动。',
    '請重新授權以更新網路輔助程式。更新後，輔助程式只在使用系統代理或 TUN 時啟動。',
    'Reauthorize to update the network helper. It will start only when you use System Proxy or TUN.'
  )
  if (message.includes('mac_tun_authorization_required') || message.includes('mac_network_service_required')) return t(
    '请在设置中授予网络权限后重试。',
    '請在設定中授予網路權限後再試。',
    'Grant network access in Settings and retry.'
  )
  if (message.includes('mac_tun_start_failed')) return t(
    '无法启动 TUN。请检查网络权限以及网卡、路由和 DNS 设置。',
    '無法啟動 TUN。請檢查網路權限以及網路介面、路由和 DNS 設定。',
    'Could not start TUN. Check network permissions, interface, routes and DNS settings.'
  )
  if (message.includes('mac_network_disconnected')) return t(
    '已与网络辅助程序断开连接。请检查网络设置后重试。',
    '已與網路輔助程式中斷連線。請檢查網路設定後再試。',
    'Lost contact with the network helper. Check network settings and retry.'
  )
  if (message.includes('mac_network_recovery_pending')) return t(
    '网络设置尚未恢复。请检查 macOS 网络设置后重试。',
    '網路設定尚未復原。請檢查 macOS 網路設定後再試。',
    'Network recovery is incomplete. Check macOS network settings before retrying.'
  )
  if (message.includes('mac_network_mode_conflict')) return t(
    '当前核心不支持此网络模式，请检查应用与核心版本。', '目前核心不支援此網路模式，請檢查應用程式與核心版本。',
    'This core does not support the requested network mode. Check the app and core versions.'
  )
  if (message.includes('mac_proxy_recovery_pending')) return t(
    '系统代理恢复尚未完成，已保留恢复记录。请检查 macOS 网络代理设置后重试。',
    '系統代理復原尚未完成，已保留復原記錄。請檢查 macOS 網路代理設定後重試。',
    'Proxy recovery is incomplete. The recovery record was kept. Check macOS network proxy settings before retrying.'
  )
  if (message.includes('mac_proxy_listener_required')) return t(
    '系统代理需要可用的本地 HTTP 和 SOCKS5 端口。请检查当前配置。',
    '系統代理需要可用的本機 HTTP 和 SOCKS5 連接埠。請檢查目前設定。',
    'System Proxy needs a local HTTP and SOCKS5 listener. Check the active configuration.'
  )
  if (message.includes('mac_proxy_apply_failed')) return t(
    '未能确认系统代理生效。请检查其他代理客户端或 macOS 网络设置，避免同时接管。',
    '無法確認系統代理生效。請檢查其他代理用戶端或 macOS 網路設定，避免同時接管。',
    'Could not confirm that System Proxy took effect. Check for another proxy client and review macOS proxy settings.'
  )
  if (message.includes('existing proxy, automatic configuration or authentication')) return t(
    'macOS 已有代理、自动配置或认证设置。请核对网络设置，避免覆盖其他应用的代理。',
    'macOS 已有代理、自動設定或認證設定。請核對網路設定，避免覆蓋其他應用程式的代理。',
    'macOS already has a proxy, automatic configuration or authentication settings. Check the existing network settings.'
  )
  if (message.includes('cannot lock macOS network preferences') || message.includes('authorize macOS proxy settings')) return t(
    '无法更改 macOS 代理设置。请检查授权，或在网络设置空闲时重试。',
    '無法變更 macOS 代理設定。請檢查授權，或在網路設定閒置時重試。',
    'Could not change macOS proxies. Check permission or retry when network settings are available.'
  )
  if (message.includes('mac_tun_disabled')) return t(
    '当前配置包含 TUN 入站。请检查 TUN 开关和配置。', '目前設定包含 TUN 入站。請檢查 TUN 開關及設定。',
    'The profile contains a TUN inbound. Review the TUN switch and the profile.'
  )
  if (message.includes('mac_tun_config')) return t(
    '当前配置与 macOS TUN 不兼容，请检查网卡、路由和 DNS。', '目前設定與 macOS TUN 不相容，請檢查網卡、路由和 DNS。',
    'This profile is incompatible with macOS TUN. Check the interface, routes and DNS.'
  )
  return message
}

export type MacMode = 'systemProxy' | 'tun'
export type MacNetworkAction = 'start' | 'stop' | 'mode' | null

export function macUpdateResult(result: DesktopUpdateState['macResult'], language?: string) {
  const t = macText(language)
  if (result === 'installed') return t('更新已安装，新版本启动成功。', '更新已安裝，新版本啟動成功。',
    'The update installed and started successfully.')
  if (result === 'rolled-back') return t('更新未完成，已自动恢复到原版本。', '更新未完成，已自動復原至原版本。',
    'The update failed. The previous version was restored automatically.')
  return ''
}

// Keep the startup prompt, update page and store in sync. The main process
// checks the package and live connection again before it starts installation.
export function macUpdateActions(state: DesktopUpdateState | null) {
  const enabled = macEdition === 'release' && state?.macAutomatic !== undefined
  const available = enabled && !state.macPackageReplaced && !state.macChecking && state.hasUpdate && !!state.release?.installerAsset
  const paused = enabled && isRadium && state.phase === 'PAUSED'
  return {
    download: available && (state.phase === 'IDLE' || paused || (state.phase === 'FAILED' &&
      state.error !== 'mac_update_unavailable' && state.error !== 'mac_update_no_asset')),
    ready: available && state.phase === 'READY' && state.sha256Verified === true &&
      !!state.targetVersion && state.targetVersion === state.release?.latestVersion,
    pause: available && isRadium && state.phase === 'DOWNLOADING',
    cancel: enabled && (state.phase === 'DOWNLOADING' || state.phase === 'READY' || paused)
  }
}

export function canPrepareMacUpdate({ status, coreDisconnected, macNetworkAction, macServiceAction }: {
  status: CoreStatus | null
  coreDisconnected: boolean
  macNetworkAction: MacNetworkAction
  macServiceAction: string | null
}) {
  if (coreDisconnected || macNetworkAction || macServiceAction || !status || status.coreCleanupPending) return false
  if (isRadium) {
    if (!status.serverInstanceId || status.macNetwork?.edition !== 'release' ||
        status.runningAsService || status.lastError?.includes('core_restart_required')) return false
    // Radium verifies the package first, then drains the live session natively.
    if (status.state === 'RUNNING') return true
  }
  return status.state === 'STOPPED' && !status.systemProxyActive && !status.systemProxyWaiting &&
    !status.tunActive && !status.proxyRecoveryPending && !status.macStopDeferred
}

// A pending Start may still have a STOPPED snapshot. Its button must issue
// Stop, never a second Start. A live mode change is also interruptible.
export function macPowerState(status: CoreStatus | null, action: MacNetworkAction) {
  const stopping = !!status?.coreCleanupPending || action === 'stop' || status?.state === 'STOPPING'
  const cancel = isMacDesktop && !stopping && (action === 'start' || status?.state === 'STARTING')
  const disabled = !cancel && (stopping || status?.state === 'STARTING' ||
    (action === 'mode' && status?.state !== 'RUNNING'))
  return { cancel, disabled }
}

// RUNNING describes the local core. A retained listener does not prove
// that macOS is routing requests through it.
export function macProxyWarning(status: CoreStatus | null, settings: AppSettings | null) {
  if (macEdition !== 'release' || !status || status.macNetwork?.edition !== 'release') return null
  const recovery = Boolean(status.proxyRecoveryPending || status.macStopDeferred)
  const running = status.state === 'RUNNING'
  // A failed live enable rolls back the saved preference.
  const failed = status.lastError?.includes('mac_proxy_conflict') || status.lastError?.includes('mac_proxy_apply_failed')
  const unconfirmed = running && status.macNetwork.systemProxy && (settings?.systemProxyEnabled || failed) &&
    (!status.systemProxyActive || status.systemProxyWaiting)
  if (!recovery && !unconfirmed) return null
  const t = macText(settings?.language)
  const port = status.mixedPort
  const endpoint = running && Number.isInteger(port) && port >= 1024 && port <= 65535 ? `127.0.0.1:${port}` : ''
  return {
    recovery,
    label: status.systemProxyChange === 'external'
      ? t('其他代理正在使用，请先停用后再重新接管', '其他代理正在使用，請先停用後再重新接管', 'Another proxy is active. Disable it before reclaiming.')
      : status.systemProxyChange === 'disabled'
      ? t('系统代理已在外部关闭', '系統代理已在外部關閉', 'System proxy turned off outside Radium')
      : recovery ? t('系统代理待恢复', '系統代理待復原', 'Proxy recovery pending')
      : t('系统代理未确认', '系統代理未確認', 'System proxy unconfirmed'),
    local: running ? t('本地核心仍在运行', '本機核心仍在執行', 'Local core still running') + (endpoint ? ` · ${endpoint}` : '')
      : status.state === 'STOPPED' ? t('本地核心已停止', '本機核心已停止', 'Local core stopped') : '',
    retry: recovery
      ? running ? t('重试停止', '重試停止', 'Retry stop') : t('重试恢复', '重試復原', 'Retry restore')
      : undefined
  }
}

export function macServiceRecovering(privilege: PrivilegeStatus | null) {
  return privilege?.message === 'mac_network_recovery_pending'
}

// A local listener can keep running during a grant. Never replace or remove
// the helper while a mode transition or network recovery is in progress.
function macHelperIdle(status: CoreStatus | null, privilege: PrivilegeStatus | null, action: MacNetworkAction) {
  return macEdition === 'release' && status?.macNetwork?.edition === 'release' &&
    (status.state === 'STOPPED' || status.state === 'RUNNING') &&
    !status.coreCleanupPending && !status.proxyRecoveryPending && !status.macStopDeferred && !status.systemProxyActive &&
    !status.systemProxyWaiting && !status.tunActive && !action && privilege?.platform === 'darwin' &&
    privilege.serviceRunning === false && !macServiceRecovering(privilege)
}

export function canInstallMacService(status: CoreStatus | null, privilege: PrivilegeStatus | null, action: MacNetworkAction) {
  return macHelperIdle(status, privilege, action) && !macNetworkAuthorized(privilege)
}

export function canRevokeMacService(status: CoreStatus | null, privilege: PrivilegeStatus | null, action: MacNetworkAction) {
  return status?.state === 'STOPPED' && macHelperIdle(status, privilege, action) && macNetworkAuthorized(privilege)
}

export function macRevokeError(message: string, language?: string) {
  const t = macText(language)
  if (message.includes('mac_network_busy')) return t(
    `网络辅助程序正在使用中。请先断开 ${appName}，再撤销权限。`,
    `網路輔助程式正在使用中。請先中斷 ${appName}，再撤銷權限。`,
    `The network helper is in use. Disconnect ${appName} before revoking access.`)
  if (message.includes('mac_network_revoked_preferences_failed')) return t(
    `${appName} 权限已撤销，但未能保存模式。请在重新连接前检查系统网络权限。`,
    `${appName} 權限已撤銷，但無法儲存模式。請在重新連線前檢查系統網路權限。`,
    `${appName} access was revoked, but the mode could not be saved. Check network permissions before reconnecting.`)
  if (/mac_(?:network|proxy)_recovery_pending|mac_network_install_location/.test(message)) return macNetworkError(message, language)
  return t('未能确认权限已撤销。请检查网络权限后重试。', '無法確認權限已撤銷。請檢查網路權限後再試。',
    'Could not verify that access was revoked. Check network permissions and retry.')
}

interface AccessState {
  macCommandId?: number
  settings: AppSettings | null
  status: CoreStatus | null
  privilege: PrivilegeStatus | null
  coreDisconnected: boolean
  connectionEpoch: number
}

// Persisted settings describe a request. Only the running core can confirm
// which of the two network paths is actually in use.
export function macActiveModes(status: CoreStatus | null) {
  const running = status?.state === 'RUNNING'
  return {
    proxyActive: running && !!status.systemProxyActive && !status.systemProxyWaiting,
    tunActive: running && !!status.tunActive
  }
}

// Bind each switch to the connection and mode it was rendered for.
export function modeRequest(state: AccessState, mode: MacMode) {
  const { settings, status, privilege, coreDisconnected, connectionEpoch } = state
  if (macEdition !== 'release' || !settings || !status || status.coreCleanupPending || coreDisconnected ||
    (status.state !== 'STOPPED' && status.state !== 'RUNNING') ||
    !desktopNetwork(macEdition, status.macNetwork)[mode]) return null
  return {
    mode,
    ...macActiveModes(status),
    proxyAvailable: status.macNetwork?.systemProxy,
    proxyWaiting: !!status.systemProxyWaiting,
    macCommandId: state.macCommandId,
    ready: macNetworkAuthorized(privilege),
    recovery: Boolean(status.proxyRecoveryPending || status.macStopDeferred),
    stopping: Boolean(status.macStopDeferred),
    running: status.state === 'RUNNING',
    port: settings.mixedPort,
    profile: settings.selectedProfileId,
    stack: settings.tunStack,
    mtu: settings.tunMtu,
    session: status.connectedSinceMs,
    instance: status.serverInstanceId,
    connectionEpoch,
    proxy: settings.systemProxyEnabled,
    tun: settings.tunEnabled
  }
}

export type ModeRequest = NonNullable<ReturnType<typeof modeRequest>>

export function isCurrentRequest(request: ModeRequest, state: AccessState) {
  const next = modeRequest(state, request.mode)
  return next !== null && (Object.keys(request) as (keyof ModeRequest)[]).every(key => next[key] === request[key])
}
