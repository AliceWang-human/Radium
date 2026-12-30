// Bump only when the terms change. A language change or routine app update
// should not interrupt a subsequent launch.
export const MAC_NOTICE_REVISION = 1
export const MAC_NETWORK_NOTICE_REVISION = 3
export const MAC_COPYRIGHT = 'Barium © 2026 Barium contributors\nHacBox © 2026 hacrubin'

// The main process has only the system locale before the core opens settings.
// Settings supplies the selected app language when the user reads this again.
export function macNotice(language: string, lab: boolean, networkLab = false, updates = false) {
  const locale = language.replace(/_/g, '-').toLowerCase()
  const name = networkLab ? 'Radium' : lab ? 'Barium Lab' : 'Barium'
  if (/^zh-(hant|tw|hk|mo)(-|$)/.test(locale)) {
    return {
      title: '免責聲明',
      agree: '同意並繼續',
      exit: '結束',
      exitFailed: '尚未確認網路復原，已取消結束',
      exitHint: '請等待目前的操作完成，檢查網路狀態，手動中斷連線後再結束。',
      close: '關閉',
      temporary: '本次同意僅在此次使用期間有效。無法儲存確認記錄，下次開啟時將再次詢問。',
      paragraphs: [
        `${name} 是以 HacBox 為基礎的獨立修改版，採用 sing-box 核心。本專案不提供節點、訂閱或網路接取服務，也不為第三方服務背書。`,
        '請遵守所在地法律及網路使用規範。請自行核實設定來源，代理營運者可能取得連線資訊。',
        ...(networkLab ? ['啟動時若未連線，或中斷連線後，Radium 會向 IPQuery 查詢一次 IP 和組織。該服務會看到直連 IP，可在設定中關閉自動重新整理。'] : []),
        networkLab ? '系統代理和 TUN 會影響其他應用程式。授權僅用於Radium 的網路輔助程式。結束介面並保留代理後，重新開啟 Radium即可中斷連線。' +
          (updates ? '自動檢查更新預設開啟，可在設定中關閉。手動或自動檢查時會向 GitHub 查詢版本。驗收版預設關閉自動檢查，僅查詢測試來源。' : '此版本已停用軟體更新。') : lab
          ? '此版本僅提供本機連接埠。請確認哪些應用程式會將流量轉送至此連接埠。'
          : '系統代理或 TUN 可能改變其他應用程式的網路連線。自動檢查更新預設會向 GitHub 查詢版本，可在設定中關閉。',
        '軟體依現況提供。在適用法律允許的範圍內，開發者不保證服務不中斷，也不對使用所致的損失承擔責任。法定權利及 GPL-3.0-or-later 授予的權利不受影響。'
      ]
    }
  }
  if (/^zh(-|$)/.test(locale)) {
    return {
      title: '免责声明',
      agree: '同意并继续',
      exit: '退出',
      exitFailed: '尚未确认网络恢复，已取消退出',
      exitHint: '请等待当前操作完成，检查网络状态，手动断开后再退出。',
      close: '关闭',
      temporary: '本次同意仅在当前会话有效。无法保存确认记录，下次启动时将再次询问。',
      paragraphs: [
        `${name} 是基于 HacBox 的独立修改版，使用 sing-box 内核。本项目不提供节点、订阅或网络接入服务，也不为第三方服务背书。`,
        '请遵守所在地法律和网络使用规定。请自行核实配置来源，代理运营者可能获取连接信息。',
        ...(networkLab ? ['启动时若未连接，或断开连接后，Radium 会向 IPQuery 查询一次 IP 和组织。该服务会看到直连 IP，可在设置中关闭自动刷新。'] : []),
        networkLab ? '系统代理和 TUN 会影响其他应用。授权仅用于Radium 的网络辅助程序。退出界面并保留代理后，重新打开 Radium即可断开。' +
          (updates ? '自动检查更新默认开启，可在设置中关闭。手动或自动检查时会向 GitHub 查询版本。验收版默认关闭自动检查，仅查询测试源。' : '此版本已停用软件更新。') : lab
          ? '此版本仅提供本地端口。请确认哪些应用会将流量转发到此端口。'
          : '系统代理或 TUN 可能改变其他应用的网络连接。自动检查更新默认会向 GitHub 查询版本，可在设置中关闭。',
        '软件按现状提供。在适用法律允许的范围内，开发者不保证服务不中断，也不对使用造成的损失承担责任。法定权利和 GPL-3.0-or-later 授予的权利不受影响。'
      ]
    }
  }
  return {
    title: 'Disclaimer',
    agree: 'Agree and continue',
    exit: 'Quit',
    exitFailed: 'Network recovery is unconfirmed. Radium is still open.',
    exitHint: 'Wait for the current operation to finish, check your network and disconnect before quitting.',
    close: 'Close',
    temporary: 'Your choice applies to this session. It could not be saved, so you will be asked again next time.',
    paragraphs: [
      `${name} is an independent modification of HacBox using sing-box. The project supplies no proxy nodes, subscriptions or network access and does not endorse third-party providers.`,
      'Follow local laws and network policies. Verify configuration sources. Proxy operators may see connection information.',
      ...(networkLab ? ['When starting without a proxy or after disconnecting, Radium checks your IP and organization once with IPQuery. This reveals your direct IP to IPQuery. You can turn off automatic refresh in Settings.'] : []),
      networkLab ? 'System Proxy and TUN affect other apps. Authorization is specific to Radium’s network helper. If you close the interface and keep the proxy running, reopen Radium to disconnect. ' +
        (updates ? 'Automatic checks are on by default. You can turn them off in Settings. Manual and automatic checks contact GitHub. In QA builds, automatic checks are off by default and checks use only the test source.' : 'Software updates are disabled.') : lab
        ? 'This edition provides a local port only. Review which apps send traffic to it.'
        : 'System Proxy and TUN can affect other apps. Automatic update checks contact GitHub by default. You can turn them off in Settings.',
      'The software is provided as is. To the extent permitted by law, the developers do not guarantee uninterrupted operation or accept liability for losses from use. Your statutory rights and GPL-3.0-or-later rights remain unchanged.'
    ]
  }
}
