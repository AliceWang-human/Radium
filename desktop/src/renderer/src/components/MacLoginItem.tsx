import { useEffect, useRef, useState } from 'react'
import type { LoginItemState } from '@shared/types'
import { PrismPillButton, PrismSettingRow, PrismSwitchRow } from '@/prism/PrismKit'
import { macText } from '@/utils/macAccess'

type Props = {
  title: string
  language: string
  service: (enabled?: boolean) => Promise<LoginItemState>
}

// Registration belongs to this app in macOS. A Go snapshot may be stale, or
// the user may have revoked approval in System Settings while the app was open.
export function MacLoginItem({ title, language, service }: Props) {
  const t = macText(language)
  const [status, setStatus] = useState<LoginItemState | 'readError' | null>(null)
  const [busy, setBusy] = useState(false)
  const [failed, setFailed] = useState(false)
  const writing = useRef(false)
  const sequence = useRef(0)

  async function refresh(enabled?: boolean) {
    if (writing.current) return
    writing.current = enabled !== undefined
    const request = ++sequence.current
    setBusy(true)
    setFailed(false)
    try {
      const result = await service(enabled)
      if (request !== sequence.current) return
      setStatus(result)
      if (enabled !== undefined && result !== 'unavailable' && result !== 'signature') {
        setFailed(enabled ? result === 'disabled' || result === 'missing' : result !== 'disabled')
      }
    } catch {
      if (request === sequence.current) setStatus('readError')
    } finally {
      if (request === sequence.current) {
        writing.current = false
        setBusy(false)
      }
    }
  }

  useEffect(() => {
    const read = () => {
      if (!document.hidden) void refresh()
    }
    read()
    window.addEventListener('focus', read)
    document.addEventListener('visibilitychange', read)
    return () => {
      sequence.current++
      writing.current = false
      window.removeEventListener('focus', read)
      document.removeEventListener('visibilitychange', read)
    }
  }, [service])

  const error = t('未能更改登录项，请检查系统设置。', '未能變更登入項目，請檢查系統設定。',
    'Could not change the login item. Check System Settings.')
  if (status !== null && status !== 'enabled' && status !== 'disabled') {
    const notices = {
      approval: t('请在系统设置中允许登录项', '請在系統設定中允許登入項目', 'Allow in System Settings'),
      missing: t('系统未找到登录项', '系統未找到登入項目', 'Login item not found'),
      signature: t('系统拒绝了应用签名', '系統拒絕了應用程式簽章', 'App signature rejected'),
      readError: t('无法读取登录项状态', '無法讀取登入項目狀態', 'Could not read login item'),
      unavailable: t('系统登录项服务不可用', '系統登入項目服務不可用', 'Login service unavailable')
    }
    const desired = status === 'approval' ? false : status === 'missing' ? true : undefined
    return <PrismSettingRow title={title} glyph="Play" subtitle={failed ? error : notices[status]}
      trailing={<PrismPillButton size="sm" disabled={busy} onClick={() => void refresh(desired)}>
        {status === 'approval' ? t('撤销申请', '撤銷申請', 'Remove')
          : status === 'missing' ? t('启用', '啟用', 'Enable') : t('重试', '重試', 'Retry')}
      </PrismPillButton>}
    />
  }
  return <PrismSwitchRow title={title} glyph="Play" checked={status === 'enabled'}
    disabled={busy || status === null} subtitle={failed ? error : undefined}
    onChange={enabled => void refresh(enabled)} />
}
