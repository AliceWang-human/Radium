import React, { useState } from 'react'
import { PrismPillButton, PrismTextField } from '@/prism/PrismKit'
import { HacIcon } from '@/prism/HacIcon'
import { useAppStore } from '@/store/useAppStore'
import { isMacDesktop } from '@/utils/identity'
import { macText } from '@/utils/macAccess'

// Keep a multiline secret out of the textarea until explicitly revealed. The
// masked placeholder is never sent to onChange or saved into a node.
export function SecretField(props: React.ComponentProps<typeof PrismTextField>) {
  const [visible, setVisible] = useState(false)
  const t = macText(useAppStore(s => s.settings?.language))
  if (!isMacDesktop) return <PrismTextField {...props} />
  const label = visible ? t('隐藏', '隱藏', 'Hide') : t('显示并编辑', '顯示並編輯', 'Show and edit')
  const toggle = (
    <button type="button" aria-label={label} title={label} aria-pressed={visible} disabled={props.disabled}
      className="p-1.5 rounded-lg hover:bg-black/5 cursor-pointer" onClick={() => setVisible(!visible)}>
      <HacIcon glyph={visible ? 'EyeOff' : 'Eye'} size={16} color="var(--hb-text-muted)" />
    </button>
  )
  if (!props.multiline) {
    return <PrismTextField {...props} type={visible ? 'text' : 'password'} trailing={toggle} sensitive />
  }
  const { label: title, className, ...field } = props
  return (
    <div className={className}>
      <div className="flex justify-between items-center pl-1 text-[12px]" style={{ color: 'var(--hb-text-muted)' }}>
        {title}{toggle}
      </div>
      {visible ? <PrismTextField {...field} sensitive /> : (
        <button type="button" className="w-full px-3.5 h-10 rounded-[14px] text-left text-[13px] cursor-pointer"
          style={{ backgroundColor: 'var(--hb-block)' }} disabled={props.disabled} onClick={() => setVisible(true)}>
          {props.value ? '••••••••' : label}
        </button>
      )}
    </div>
  )
}

// Mounted inside each dialog so closing it also resets the reveal decision.
export function ConfigDisclosure({ children }: { children: React.ReactNode }) {
  const [visible, setVisible] = useState(false)
  const t = macText(useAppStore(s => s.settings?.language))
  if (!isMacDesktop || visible) return <>{children}</>
  return (
    <div className="space-y-4">
      <p className="text-[13px] leading-relaxed">
        {t('完整配置可能包含节点密码、私钥或订阅地址。请勿分享截图或复制给他人。',
          '完整設定可能包含節點密碼、私密金鑰或訂閱位址。請勿分享截圖或複製給他人。',
          'The full configuration may contain passwords, private keys or subscription URLs. Avoid sharing screenshots or copies.')}
      </p>
      <div className="flex justify-end">
        <PrismPillButton glyph="Eye" onClick={() => setVisible(true)}>
          {t('显示完整配置', '顯示完整設定', 'Show full configuration')}
        </PrismPillButton>
      </div>
    </div>
  )
}
