import React from 'react'
import { resolveStrings } from '@/i18n/strings'
import { HacIcon, type HacGlyph } from '@/prism/HacIcon'
import { PrismDialog, PrismPillButton, TinyTagPill } from '@/prism/PrismKit'
import { useAppStore } from '@/store/useAppStore'
import { appName, isMacDesktop, macEdition } from '@/utils/identity'
import { desktopNetwork } from '@shared/types'

interface GuideModeItem {
  glyph: HacGlyph
  title: string
  badge: string
  badgeColor?: string
  summary: string
  detail: string
}

interface GuideCopy {
  modes: GuideModeItem[]
  comboLabel: string
  comboBody: string
  tipLabel: string
  tipBody: string
}

function macGuide(isEn: boolean, isTw: boolean): GuideCopy {
  const text = (cn: string, tw: string, en: string) => isEn ? en : isTw ? tw : cn
  return {
    modes: [
      {
        glyph: 'LocalProxy',
        title: text('为单个应用设置代理', '為單一應用程式設定代理', 'Set up one app'),
        badge: 'HTTP / SOCKS5',
        summary: text(
          '选择节点并启动代理。在首页复制目标应用支持的 HTTP 或 SOCKS5 地址，粘贴到该应用的代理设置中。',
          '選擇節點並啟動代理。在首頁複製目標應用程式支援的 HTTP 或 SOCKS5 位址，貼到該程式的代理設定中。',
          'Choose a node and start the proxy. Copy the HTTP or SOCKS5 address from the dashboard and paste it into the app’s proxy settings.'
        ),
        detail: text(
          '如果地址和端口分开填写，主机填 127.0.0.1，端口填首页显示的数字。',
          '若位址與連接埠分開填寫，主機請填 127.0.0.1，連接埠請填首頁顯示的數字。',
          'For separate fields, enter 127.0.0.1 as the host and the port number shown on the dashboard.'
        )
      },
      {
        glyph: 'Code',
        title: text('在终端临时使用', '在終端機暫時使用', 'Use a terminal session'),
        badge: 'export',
        summary: text(
          '在首页复制终端命令，粘贴到新的终端窗口并执行，然后在同一窗口运行支持代理环境变量的工具。',
          '在首頁複製終端機指令，貼到新的終端機視窗並執行，再於同一視窗執行支援代理環境變數的工具。',
          'Copy the terminal command from the dashboard and run it in a new terminal. Run tools that support proxy environment variables in that session.'
        ),
        detail: text('结束该终端会话即可清除临时设置。', '結束該終端機工作階段即可清除暫時設定。', 'End the session to clear the temporary settings.')
      }
    ],
    comboLabel: text('使用范围', '使用範圍', 'Scope'),
    comboBody: text(
      '只有手动配置的应用会使用本机端口，macOS 网络设置保持不变。',
      '只有手動設定的應用程式會使用本機連接埠，macOS 網路設定維持不變。',
      'Only apps you configure use the local port. Your macOS network settings stay unchanged.'
    ),
    tipLabel: text('连接失败时', '連線失敗時', 'If the connection fails'),
    tipBody: text(
      '检查代理是否正在运行。更改端口后，请重新复制地址或终端命令。',
      '檢查代理是否正在執行。變更連接埠後，請重新複製位址或終端機指令。',
      'Check that the proxy is running. If the port changed, copy the address or terminal command again.'
    )
  }
}

function windowsGuide(isEn: boolean, isTw: boolean): GuideCopy {
  if (isEn) {
    const modes: GuideModeItem[] = [
      {
        glyph: 'LocalProxy',
        title: 'System Proxy',
        badge: 'Browsers & Apps',
        badgeColor: 'var(--hb-primary)',
        summary: 'Routes Chrome, Edge, and proxy-aware desktop apps through the local HTTP/SOCKS5 port.',
        detail: 'Zero driver overhead. Best kept on for daily browsing.'
      },
      {
        glyph: 'Apps',
        title: 'App Bridge',
        badge: 'Recommended Pair',
        badgeColor: 'var(--hb-green)',
        summary: 'Transparently captures only the apps you check (Antigravity, Git, CLI tools, games) without creating a virtual NIC.',
        detail: 'Works alongside System Proxy. Supports 1-click CLI config sync for Git, npm, pip, and Cargo/Go.'
      },
      {
        glyph: 'Bolt',
        title: 'TUN Mode',
        badge: 'Full-Device NIC',
        summary: 'Creates a virtual network interface to capture all system traffic, including hidden child processes and UDP.',
        detail: 'Mutually exclusive with App Bridge. Configure Bypass / Proxy-Only lists independently in TUN Per-App.'
      }
    ]
    return {
      modes,
      comboLabel: 'Recommended Setup',
      comboBody: 'Each mode works independently (System Proxy is not required by the others). For daily use, keep System Proxy + App Bridge together; switch to TUN Mode alone when you need whole-machine capture or UDP games.',
      tipLabel: 'Quick Discovery',
      tipBody: 'If an app fails to route, open Tools → Connections to inspect its active process and click "+ Add to Bridge / TUN".'
    }
  }

  if (isTw) {
    const modes: GuideModeItem[] = [
      {
        glyph: 'LocalProxy',
        title: '系統代理',
        badge: '瀏覽器與常規軟體',
        badgeColor: 'var(--hb-primary)',
        summary: '設定系統 HTTP / SOCKS5 代理連接埠，瀏覽器及支援系統代理的桌面軟體會自動套用。',
        detail: '無需驅動、零額外開銷，建議日常常駐開啟。'
      },
      {
        glyph: 'Apps',
        title: '透明代理',
        badge: 'Windows 推薦搭配',
        badgeColor: 'var(--hb-green)',
        summary: '針對不走系統代理的軟體（如 Antigravity、Git、終端 CLI、遊戲客戶端）按處理程序精準接管並嗅探網域。',
        detail: '不建立虛擬網卡，可與「系統代理」同時開啟；支援一鍵「同步設定」寫入本地工具。'
      },
      {
        glyph: 'Bolt',
        title: 'TUN 模式',
        badge: '全機虛擬網卡',
        summary: '建立虛擬網卡接管整機流量（含未知子處理程序與 UDP），適合需要全局兜底的場景。',
        detail: '與「透明代理」互斥；可在「TUN 分應用」中單獨設定略過或僅代理名單。'
      }
    ]
    return {
      modes,
      comboLabel: '日常推薦組合',
      comboBody: '三個開關可獨立啟用（系統代理並非透明代理或 TUN 的前提）。日常推薦「系統代理 + 透明代理」同開；若需整機接管或 UDP 遊戲，可單開「TUN 模式」。',
      tipLabel: '排障小技巧',
      tipBody: '若某軟體仍走不通，前往「工具 → 活躍連線」檢視實際連網的處理程序，點擊「+ 加入透明代理 / TUN 分應用」即可一鍵收錄。'
    }
  }

  const modes: GuideModeItem[] = [
    {
      glyph: 'LocalProxy',
      title: '系统代理',
      badge: '浏览器与常规软件',
      badgeColor: 'var(--hb-primary)',
      summary: '设置系统 HTTP / SOCKS5 代理端口，Chrome、Edge 及支持系统代理的常规桌面软件会自动生效。',
      detail: '无需驱动、零额外开销，适合日常常驻开启。'
    },
    {
      glyph: 'Apps',
      title: '透明代理',
      badge: 'Windows 推荐搭配',
      badgeColor: 'var(--hb-green)',
      summary: '针对不服从系统代理的程序（如 Antigravity、Git、终端 CLI、游戏客户端），按进程精准接管并自动嗅探域名。',
      detail: '不创建虚拟网卡，可与「系统代理」同时开启；支持一键「同步配置」写入 Git / npm / pip 等本地工具。'
    },
    {
      glyph: 'Bolt',
      title: 'TUN 模式',
      badge: '全机虚拟网卡',
      summary: '创建虚拟网卡接管整机流量（含隐藏子进程与 UDP），适合需要全机兜底或外服游戏的场景。',
      detail: '与「透明代理」互斥；可在「TUN 分应用」单独设置绕过或仅代理白名单。'
    }
  ]
  return {
    modes,
    comboLabel: '日常推荐组合',
    comboBody: '三个开关互相独立（系统代理并非另外两种的前提）。日常推荐「系统代理 + 透明代理」同开；若需整机兜底或 UDP 游戏，直接单开「TUN 模式」即可。',
    tipLabel: '排障小技巧',
    tipBody: '若某软件走不通，去「工具 → 活跃连接」找到实际连网进程，点击「+ 加入透明代理 / 加入 TUN 分应用」即可一键收录。'
  }
}

function releaseGuide(isEn: boolean, isTw: boolean, caps: ReturnType<typeof desktopNetwork>): GuideCopy {
  const t = (cn: string, tw: string, en: string) => isEn ? en : isTw ? tw : cn
  const modes: GuideModeItem[] = []
  if (caps.systemProxy) modes.push({
    glyph: 'LocalProxy', title: t('系统代理', '系統代理', 'System Proxy'),
    badge: 'macOS',
    summary: t('让遵循 macOS 代理设置的应用通过本地端口连接。', '讓遵循 macOS 代理設定的應用程式透過本機連接埠連線。',
      'Routes apps that follow macOS proxy settings through the local port.'),
    detail: t('点击连接或打开系统代理即可连接。关闭系统代理或点击断开都会结束本次连接。',
      '按下連線或開啟系統代理即可連線。關閉系統代理或按下中斷連線都會結束本次連線。',
      'Click Connect or turn on System Proxy to connect. Turning off System Proxy ends the session, just like Disconnect.')
  })
  if (caps.tun) modes.push({
    glyph: 'Bolt', title: t('TUN 模式', 'TUN 模式', 'TUN Mode'),
    badge: t('虚拟网卡', '虛擬網卡', 'Virtual interface'),
    summary: t('通过系统路由处理流量，适用于不读取代理设置的应用和 UDP 连接。',
      '透過系統路由處理流量，適用於不讀取代理設定的應用程式和 UDP 連線。',
      'Uses system routes for traffic such as UDP and apps that ignore proxy settings.'),
    detail: t('开启 TUN 时系统代理也会开启。关闭 TUN 会保留系统代理。TUN 会创建虚拟网卡并调整路由和 DNS，可能影响其他应用和 VPN。',
      '開啟 TUN 時系統代理也會開啟。關閉 TUN 會保留系統代理。TUN 會建立虛擬網路介面並調整路由和 DNS，可能影響其他應用程式和 VPN。',
      'Turning on TUN also enables System Proxy. Turning off TUN leaves System Proxy on. TUN creates a virtual interface and changes routes and DNS. Other apps and VPNs may be affected.')
  })
  return {
    modes,
    comboLabel: t('本地端口', '本機連接埠', 'Local port'),
    comboBody: t('连接后，可在菜单栏复制 HTTP 或 SOCKS5 地址，粘贴到目标应用的代理设置中。请避免与其他代理客户端同时接管网络。',
      '連線後，可在選單列複製 HTTP 或 SOCKS5 位址，貼到目標應用程式的代理設定中。請避免與其他代理用戶端同時接管網路。',
      'After connecting, copy the HTTP or SOCKS5 address from the menu bar into the target app’s proxy settings. Avoid having two proxy apps control the network at once.'),
    tipLabel: t('切换方式', '切換方式', 'Switching modes'),
    tipBody: modes.length ? t(`每次点击连接都默认使用系统代理。全局只影响进入 ${appName} 的流量。切换 TUN 或重载配置时，已有连接可能中断。`,
      `每次按下連線都預設使用系統代理。全域只影響進入 ${appName} 的流量。切換 TUN 或重新載入設定時，現有連線可能中斷。`,
      `Connect always starts System Proxy. Global applies only to traffic that reaches ${appName}. Switching TUN or reloading settings can interrupt open connections.`)
      : t('当前仅支持本地端口。', '目前僅支援本機連接埠。', 'Only the local port is available.')
  }
}

export const ModeGuideDialog: React.FC = () => {
  const open = useAppStore((s) => s.guideOpen)
  const closeGuide = useAppStore((s) => s.closeGuide)
  const openOnboarding = useAppStore((s) => s.openOnboarding)
  const settings = useAppStore((s) => s.settings)
  const lang = settings?.language || 'ZH_CN'
  const locale = lang === 'SYSTEM' && typeof navigator !== 'undefined' ? navigator.language : lang
  const isEn = !/^zh/i.test(locale)
  const isTw = /^zh[-_](tw|hk|hant|mo)/i.test(locale)
  const network = useAppStore((s) => s.coreDisconnected ? undefined : s.status?.macNetwork)
  const strings = resolveStrings(isMacDesktop && isTw ? 'ZH_TW' : lang)
  const copy = macEdition === 'release' ? releaseGuide(isEn, isTw, desktopNetwork(macEdition, network))
    : isMacDesktop ? macGuide(isEn, isTw) : windowsGuide(isEn, isTw)
  const rerunLabel = isEn ? 'Setup Wizard' : isTw ? '重新引導' : '重新配置引导'

  return (
    <PrismDialog open={open} title={strings.usageGuideTitle} onClose={closeGuide} widthClass="max-w-xl">
      <div className="space-y-3.5">
        <div className="space-y-2.5">
          {copy.modes.map((m) => (
            <div
              key={m.title}
              className="rounded-[18px] p-3.5 flex items-start gap-3.5"
              style={{
                backgroundColor: 'var(--hb-block)',
                border: '1px solid var(--hb-card-border)'
              }}
            >
              <div
                className="h-9 w-9 rounded-[11px] flex items-center justify-center shrink-0 mt-0.5"
                style={{
                  backgroundColor: 'rgba(var(--hb-primary-rgb), 0.12)',
                  color: 'var(--hb-primary)'
                }}
              >
                <HacIcon glyph={m.glyph} size={18} />
              </div>
              <div className="min-w-0 flex-1 space-y-1">
                <div className="flex items-center gap-2 flex-wrap">
                  <span className="text-[14px] font-semibold">{m.title}</span>
                  <TinyTagPill text={m.badge} accentColor={m.badgeColor} />
                </div>
                <p className="text-[12.5px] leading-relaxed" style={{ color: 'var(--hb-text)' }}>
                  {m.summary}
                </p>
                <p className="text-[11.5px] leading-relaxed" style={{ color: 'var(--hb-text-muted)' }}>
                  {m.detail}
                </p>
              </div>
            </div>
          ))}
        </div>

        <div
          className="rounded-[16px] px-4 py-3 space-y-2 text-[12px] leading-relaxed"
          style={{
            backgroundColor: 'rgba(var(--hb-primary-rgb), 0.07)',
            border: '1px solid rgba(var(--hb-primary-rgb), 0.14)'
          }}
        >
          <div>
            <span className="font-semibold" style={{ color: 'var(--hb-primary)' }}>
              {copy.comboLabel}{isMacDesktop ? ' ' : '：'}
            </span>
            <span style={{ color: 'var(--hb-text)' }}>{copy.comboBody}</span>
          </div>
          <div>
            <span className="font-semibold" style={{ color: 'var(--hb-primary)' }}>
              {copy.tipLabel}{isMacDesktop ? ' ' : '：'}
            </span>
            <span style={{ color: 'var(--hb-text-muted)' }}>{copy.tipBody}</span>
          </div>
        </div>

        <div className="flex items-center justify-between pt-1">
          <PrismPillButton
            variant="ghost"
            size="sm"
            onClick={() => {
              closeGuide()
              openOnboarding()
            }}
          >
            {rerunLabel}
          </PrismPillButton>
          <PrismPillButton variant="primary" size="sm" onClick={closeGuide}>
            {strings.done}
          </PrismPillButton>
        </div>
      </div>
    </PrismDialog>
  )
}
