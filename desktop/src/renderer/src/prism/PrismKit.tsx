import React, { useCallback, useEffect, useLayoutEffect, useRef, useState } from 'react'
import { createPortal } from 'react-dom'
import { HacIcon, type HacGlyph } from '@/prism/HacIcon'
import { protocolShortTag } from '@/utils/format'
import { useAppStore } from '@/store/useAppStore'
import type { ThemeMode } from '@shared/types'

/* ============================================================================
 * HacBox Desktop Prism UI Kit — custom-authored components mirroring
 * Android PrismUiKit.kt + CommonCards.kt visual language.
 * ========================================================================== */

// Portal-mounted Prism Tooltip — unified light/dark translucent styling, smart viewport clamping,
// zero overflow clipping, and smooth GPU motion (replaces harsh OS native title tooltips).
export const PrismTooltip: React.FC<{
  content?: React.ReactNode
  children: React.ReactNode
  rich?: boolean
  placement?: 'top' | 'bottom'
  delay?: number
  block?: boolean
  className?: string
}> = ({
  content,
  children,
  rich = false,
  placement = 'top',
  delay = 220,
  block = false,
  className = ''
}) => {
  const triggerRef = useRef<HTMLSpanElement>(null)
  const tipRef = useRef<HTMLDivElement>(null)
  const timerRef = useRef<number | null>(null)
  const [open, setOpen] = useState(false)
  const [pos, setPos] = useState<{ top: number; left: number; ready: boolean }>({
    top: -9999,
    left: -9999,
    ready: false
  })

  const clearTimer = () => {
    if (timerRef.current !== null) {
      window.clearTimeout(timerRef.current)
      timerRef.current = null
    }
  }

  const hide = () => {
    clearTimer()
    setOpen(false)
    setPos({ top: -9999, left: -9999, ready: false })
  }

  const show = () => {
    if (!content) return
    clearTimer()
    timerRef.current = window.setTimeout(() => {
      timerRef.current = null
      setOpen(true)
    }, delay)
  }

  useEffect(() => {
    return () => clearTimer()
  }, [])

  useEffect(() => {
    if (!open) return
    const dismiss = () => hide()
    window.addEventListener('scroll', dismiss, true)
    window.addEventListener('resize', dismiss)
    window.addEventListener('blur', dismiss)
    return () => {
      window.removeEventListener('scroll', dismiss, true)
      window.removeEventListener('resize', dismiss)
      window.removeEventListener('blur', dismiss)
    }
  }, [open])

  useLayoutEffect(() => {
    if (!open || !triggerRef.current || !tipRef.current) return
    const anchor = triggerRef.current.getBoundingClientRect()
    const tip = tipRef.current.getBoundingClientRect()
    const margin = 10
    const gap = 8

    let top = placement === 'top' ? anchor.top - tip.height - gap : anchor.bottom + gap
    if (placement === 'top' && top < margin) {
      top = anchor.bottom + gap
    } else if (placement === 'bottom' && top + tip.height > window.innerHeight - margin) {
      top = anchor.top - tip.height - gap
    }
    top = Math.max(margin, Math.min(window.innerHeight - tip.height - margin, top))

    const centerX = anchor.left + anchor.width / 2
    const left = Math.max(margin, Math.min(window.innerWidth - tip.width - margin, centerX - tip.width / 2))
    setPos({ top: Math.round(top), left: Math.round(left), ready: true })
  }, [open, placement, content])

  if (!content) {
    return <>{children}</>
  }

  return (
    <>
      <span
        ref={triggerRef}
        onMouseEnter={show}
        onMouseLeave={hide}
        onMouseDown={hide}
        className={`${block ? 'block w-full' : 'inline-flex'} ${className}`}
      >
        {children}
      </span>
      {open &&
        createPortal(
          <div
            ref={tipRef}
            role="tooltip"
            className={`fixed z-[120] pointer-events-none ${pos.ready ? 'hb-tooltip-enter' : 'opacity-0'} ${
              rich
                ? 'rounded-[16px] px-3.5 py-3 max-w-[320px] text-[12px]'
                : 'rounded-[11px] px-2.5 py-1.5 max-w-[280px] text-[12px] font-medium leading-snug'
            }`}
            style={{
              top: pos.top,
              left: pos.left,
              backgroundColor: 'var(--hb-tooltip-bg)',
              color: 'var(--hb-text)',
              border: '1px solid var(--hb-tooltip-border)',
              boxShadow: 'var(--hb-popover-shadow)',
              backdropFilter: 'blur(20px) saturate(1.4)',
              WebkitBackdropFilter: 'blur(20px) saturate(1.4)'
            }}
          >
            {content}
          </div>,
          document.body
        )}
    </>
  )
}

export const PrismCard: React.FC<{
  children: React.ReactNode
  className?: string
  onClick?: () => void
  padding?: string
  radius?: number
  style?: React.CSSProperties
}> = ({ children, className = '', onClick, padding = 'p-5', radius = 26, style }) => (
  <div
    onClick={onClick}
    className={`hb-card ${padding} ${onClick ? 'cursor-pointer active:scale-[0.994]' : ''} ${className}`}
    style={{ borderRadius: radius, ...style }}
  >
    {children}
  </div>
)

export const PrismGroupedCard: React.FC<{
  children: React.ReactNode
  className?: string
  padded?: boolean
}> = ({ children, className = '', padded = false }) => (
  <div
    className={`hb-card overflow-hidden ${padded ? 'p-[6px]' : ''} ${className}`}
    style={{ borderRadius: 24 }}
  >
    {children}
  </div>
)

export const PrismGroupLabel: React.FC<{ text: string; className?: string }> = ({ text, className = '' }) => (
  <div
    className={`text-[12px] font-medium px-3.5 pb-1.5 pt-1 ${className}`}
    style={{ color: 'var(--hb-text-muted)' }}
  >
    {text}
  </div>
)

export const PrismHairlineDivider: React.FC<{ startIndent?: number; endIndent?: number; hidden?: boolean }> = ({
  startIndent = 18,
  endIndent = 0,
  hidden = false
}) => (
  <div style={{ paddingLeft: startIndent, paddingRight: endIndent }}>
    <div
      className="transition-opacity duration-150"
      style={{ height: 1, backgroundColor: 'var(--hb-divider)', opacity: hidden ? 0 : 1 }}
    />
  </div>
)

export const PrismSettingRow: React.FC<{
  title: string
  subtitle?: string
  wrapSubtitle?: boolean
  glyph?: HacGlyph
  valueText?: string
  showChevron?: boolean
  selected?: boolean
  inset?: boolean
  detached?: boolean
  destructive?: boolean
  trailing?: React.ReactNode
  onClick?: () => void
}> = ({
  title,
  subtitle,
  wrapSubtitle = false,
  glyph,
  valueText,
  showChevron = true,
  selected = false,
  inset = false,
  detached = false,
  destructive = false,
  trailing,
  onClick
}) => (
  <div
    onClick={onClick}
    role={onClick && !trailing ? 'button' : undefined}
    tabIndex={onClick && !trailing ? 0 : undefined}
    aria-current={selected ? 'page' : undefined}
    onKeyDown={(event) => {
      if (onClick && !trailing && (event.key === 'Enter' || event.key === ' ')) {
        event.preventDefault()
        onClick()
      }
    }}
    className={`flex items-center justify-between gap-3.5 transition-colors ${
      inset
        ? 'min-h-[44px] px-[13px] py-[8px] rounded-[16px]'
        : detached
          ? `${subtitle ? 'min-h-[54px]' : 'min-h-[46px]'} mx-1.5 my-1 px-[12px] py-[8px] rounded-[14px]`
          : `${subtitle ? 'min-h-[58px]' : 'min-h-[54px]'} px-[18px] py-[10px]`
    } ${
      onClick && !selected
        ? 'cursor-pointer hover:bg-black/[0.028] dark:hover:bg-white/[0.035] active:bg-black/[0.05]'
        : onClick
          ? 'cursor-pointer'
          : ''
    }`}
    style={{
      backgroundColor: selected ? 'rgba(var(--hb-primary-rgb), 0.11)' : undefined
    }}
  >
    <div className="flex items-center gap-3.5 min-w-0 flex-1">
      {glyph && (
        <HacIcon
          glyph={glyph}
          size={19}
          filled={selected}
          color={destructive ? 'var(--hb-red)' : selected ? 'var(--hb-primary)' : 'var(--hb-text-muted)'}
        />
      )}
      <div className="min-w-0 flex-1">
        <div
          className="text-[14px] leading-snug truncate"
          style={{
            color: destructive ? 'var(--hb-red)' : selected ? 'var(--hb-primary)' : 'var(--hb-text)',
            fontWeight: selected ? 600 : 400
          }}
        >
          {title}
        </div>
        {subtitle && (
          <div className={wrapSubtitle ? "text-[11.5px] mt-0.5 leading-snug break-words" : "text-[11.5px] mt-0.5 leading-snug truncate"} style={{ color: 'var(--hb-text-muted)' }}>
            {subtitle}
          </div>
        )}
      </div>
    </div>

    {trailing ? (
      <div className="shrink-0 flex items-center">{trailing}</div>
    ) : (
      <div className="flex items-center gap-1.5 shrink-0">
        {valueText && (
          <span
            className="text-[13px] truncate max-w-[180px]"
            style={{ color: selected ? 'var(--hb-primary)' : 'var(--hb-text-muted)' }}
          >
            {valueText}
          </span>
        )}
        {showChevron && onClick && (
          <HacIcon
            glyph="ChevronRight"
            size={15}
            color={selected ? 'var(--hb-primary)' : 'var(--hb-text-faint)'}
          />
        )}
      </div>
    )}
  </div>
)

export const PrismSwitchRow: React.FC<{
  title: string
  subtitle?: string
  glyph?: HacGlyph
  checked: boolean
  disabled?: boolean
  detached?: boolean
  onChange: (checked: boolean) => void
}> = ({ title, subtitle, glyph, checked, disabled, detached = false, onChange }) => (
  <PrismSettingRow
    title={title}
    subtitle={subtitle}
    glyph={glyph}
    detached={detached}
    onClick={disabled ? undefined : () => onChange(!checked)}
    trailing={<PrismSwitch label={title} checked={checked} disabled={disabled} onChange={onChange} />}
  />
)

export const SectionHeader: React.FC<{
  glyph?: HacGlyph
  title: string
  trailing?: React.ReactNode
  className?: string
}> = ({ glyph, title, trailing, className = '' }) => (
  <div className={`flex items-center justify-between ${className}`}>
    <div className="flex items-center gap-2">
      {glyph && <HacIcon glyph={glyph} size={16} color="var(--hb-text-muted)" />}
      <span className="text-[13.5px] font-semibold" style={{ color: 'var(--hb-text-muted)' }}>
        {title}
      </span>
    </div>
    {trailing}
  </div>
)

// Custom jelly-bouncy switch mirroring PrismUiKit.kt PrismSwitch (GPU-composited transform)
export const PrismSwitch: React.FC<{
  label?: string
  checked: boolean
  disabled?: boolean
  onChange: (checked: boolean) => void
}> = ({ label, checked, disabled = false, onChange }) => {
  const [pressed, setPressed] = useState(false)
  const thumbW = pressed ? 26 : 22
  const trackW = 48
  const pad = 3
  const offsetX = checked ? trackW - pad * 2 - thumbW : 0

  return (
    <button
      type="button"
      role="switch"
      aria-label={label}
      aria-checked={checked}
      disabled={disabled}
      onMouseDown={() => setPressed(true)}
      onMouseUp={() => setPressed(false)}
      onMouseLeave={() => setPressed(false)}
      onClick={(e) => {
        e.stopPropagation()
        if (!disabled) onChange(!checked)
      }}
      className="relative block shrink-0 rounded-full focus-visible:outline-2 focus-visible:outline-offset-2 disabled:opacity-45 cursor-pointer"
      style={{
        width: trackW,
        height: 28,
        backgroundColor: checked ? 'var(--hb-primary)' : 'var(--hb-inset)',
        transition: 'background-color var(--hb-dur-base) var(--hb-ease)'
      }}
    >
      <span
        className="absolute top-[3px] left-[3px] rounded-full bg-white"
        style={{
          width: thumbW,
          height: 22,
          transform: `translateX(${offsetX}px)`,
          boxShadow: '0 1px 2px rgba(0, 0, 0, 0.14)',
          transition: 'transform 220ms var(--hb-ease-spring), width 140ms var(--hb-ease)'
        }}
      />
    </button>
  )
}

// Custom Q-bouncy circular checkbox mirroring PrismUiKit.kt PrismCheckbox
export const PrismCheckbox: React.FC<{
  checked: boolean
  onChange?: (checked: boolean) => void
}> = ({ checked, onChange }) => (
  <div
    onClick={(e) => {
      if (onChange) {
        e.stopPropagation()
        onChange(!checked)
      }
    }}
    className="h-[22px] w-[22px] rounded-full flex items-center justify-center shrink-0 cursor-pointer"
    style={{
      backgroundColor: checked ? 'var(--hb-primary)' : 'transparent',
      border: checked ? '1.8px solid var(--hb-primary)' : '1.8px solid var(--hb-text-faint)',
      transform: checked ? 'scale(1)' : 'scale(0.94)',
      transition:
        'background-color var(--hb-dur-fast) var(--hb-ease), border-color var(--hb-dur-fast) var(--hb-ease), transform 200ms var(--hb-ease-spring)'
    }}
  >
    {checked && <HacIcon glyph="Check" size={13} color="var(--hb-on-primary)" />}
  </div>
)

// True spring-sliding capsule segmented control mirroring Android PrismSegmentedControl
export const PrismSegmentedControl: React.FC<{
  options: { value: string; label: string; icon?: React.ReactNode; hint?: string }[]
  value: string
  onChange: (val: string) => void
  fullWidth?: boolean
  variant?: 'default' | 'glass' | 'inset'
  className?: string
}> = ({ options, value, onChange, fullWidth = false, variant = 'default', className = '' }) => {
  const activeIdx = options.findIndex((o) => o.value === value)
  const count = Math.max(1, options.length)
  const isGlass = variant === 'glass'

  return (
    <div
      className={`relative p-[3px] ${isGlass ? 'rounded-full' : 'rounded-[15px]'} ${
        fullWidth ? 'w-full' : 'inline-block'
      } ${className}`}
      style={
        isGlass
          ? {
              backgroundColor: 'rgba(255, 255, 255, 0.56)',
              border: '1px solid rgba(255, 255, 255, 0.78)',
              backdropFilter: 'blur(18px) saturate(1.35)',
              WebkitBackdropFilter: 'blur(18px) saturate(1.35)'
            }
          : { backgroundColor: variant === 'inset' ? 'var(--hb-inset)' : 'var(--hb-block)' }
      }
      data-glass-track={isGlass ? '1' : undefined}
    >
      <div className="relative grid" style={{ gridTemplateColumns: `repeat(${count}, minmax(0, 1fr))` }}>
        {/* Sliding capsule indicator */}
        <div
          hidden={activeIdx < 0}
          className={`absolute top-0 bottom-0 pointer-events-none ${isGlass ? 'rounded-full' : 'rounded-[12px]'}`}
          style={{
            width: `${100 / count}%`,
            transform: `translateX(${activeIdx * 100}%)`,
            backgroundColor: isGlass ? 'var(--hb-glass-indicator, rgba(255, 255, 255, 0.94))' : 'var(--hb-card)',
            border: isGlass ? 'none' : '1px solid var(--hb-card-border)',
            boxShadow: isGlass
              ? '0 2px 8px rgba(15, 23, 42, 0.06)'
              : '0 1px 2px rgba(15, 23, 42, 0.05)',
            transition: 'transform 260ms var(--hb-ease-spring)'
          }}
        />
        {options.map((opt) => {
          const active = opt.value === value
          const button = (
            <button
              key={opt.value}
              type="button"
              aria-description={opt.hint}
              aria-pressed={active}
              onClick={() => onChange(opt.value)}
              className={`relative z-10 ${opt.hint ? 'w-full' : ''} px-2.5 py-[7px] ${
                isGlass ? 'rounded-full' : 'rounded-[12px]'
              } text-[12.5px] text-center whitespace-nowrap truncate cursor-pointer outline-none focus:outline-none focus-visible:outline-none transition-colors duration-150 flex items-center justify-center gap-1.5`}
              style={{
                color: active ? 'var(--hb-primary)' : 'var(--hb-text-muted)',
                fontWeight: active ? 600 : 500
              }}
            >
              {opt.icon}
              <span>{opt.label}</span>
            </button>
          )
          return opt.hint ? (
            <PrismTooltip key={opt.value} content={opt.hint} block>
              {button}
            </PrismTooltip>
          ) : (
            button
          )
        })}
      </div>
    </div>
  )
}

// Apple Spotlight / FlClash crisp pill search bar (shadow-free surface + clean hairline border)
export const PrismSearchBar: React.FC<{
  value: string
  onChange: (v: string) => void
  placeholder: string
  surface?: 'card' | 'block'
  className?: string
}> = ({ value, onChange, placeholder, surface = 'card', className = '' }) => {
  const [focused, setFocused] = useState(false)
  return (
    <div
      className={`flex items-center gap-2.5 px-3.5 h-[38px] rounded-[16px] hb-interactive ${className}`}
      style={{
        backgroundColor: surface === 'block' ? 'var(--hb-block)' : 'var(--hb-card)',
        border: focused
          ? '1.35px solid var(--hb-primary)'
          : surface === 'block'
            ? '1px solid var(--hb-divider)'
            : '1px solid var(--hb-card-border)'
      }}
    >
      <HacIcon glyph="Search" size={16} color={focused ? 'var(--hb-primary)' : 'var(--hb-text-muted)'} />
      <input
        value={value}
        onFocus={() => setFocused(true)}
        onBlur={() => setFocused(false)}
        onChange={(e) => onChange(e.target.value)}
        placeholder={placeholder}
        className="flex-1 bg-transparent outline-none text-[13px] min-w-0"
        style={{ color: 'var(--hb-text)' }}
      />
      {value && (
        <button
          type="button"
          onClick={() => onChange('')}
          className="h-5 w-5 rounded-full flex items-center justify-center cursor-pointer hover:opacity-80"
          style={{ backgroundColor: 'var(--hb-block)' }}
        >
          <HacIcon glyph="Close" size={10} color="var(--hb-text-muted)" />
        </button>
      )}
    </div>
  )
}

// Custom PrismTextField (14px rounded soft block/card fill + animated primary focus ring)
export const PrismTextField: React.FC<{
  label?: string
  value: string
  onChange: (v: string) => void
  placeholder?: string
  keepPlaceholder?: boolean
  mono?: boolean
  type?: string
  sensitive?: boolean
  disabled?: boolean
  required?: boolean
  multiline?: boolean
  rows?: number
  surface?: 'block' | 'card'
  trailing?: React.ReactNode
  className?: string
}> = ({
  label,
  value,
  onChange,
  placeholder,
  keepPlaceholder = false,
  mono = false,
  type = 'text',
  sensitive = type === 'password',
  disabled = false,
  required = false,
  multiline = false,
  rows = 5,
  surface = 'block',
  trailing,
  className = ''
}) => {
  const [focused, setFocused] = useState(false)
  const effectivePlaceholder = !label || keepPlaceholder ? placeholder : undefined
  const containerStyle: React.CSSProperties = {
    backgroundColor: surface === 'card' ? 'var(--hb-card)' : 'var(--hb-block)',
    border: focused
      ? '1.3px solid var(--hb-primary)'
      : surface === 'card'
        ? '1.3px solid var(--hb-divider)'
        : '1.3px solid transparent',
    borderRadius: 14,
    transition: 'border-color 160ms ease'
  }
  return (
    <div className={className}>
      {label && (
        <label className="block text-[12px] font-medium mb-1.5 pl-1" style={{ color: 'var(--hb-text-muted)' }}>
          {label}
        </label>
      )}
      <div
        style={containerStyle}
        className={multiline ? 'px-3.5 py-2.5' : `h-[40px] flex items-center gap-2 ${trailing ? 'pl-3.5 pr-2' : 'px-3.5'}`}
      >
        {multiline ? (
          <textarea
            aria-label={label}
            autoComplete={sensitive ? 'off' : undefined}
            spellCheck={sensitive ? false : undefined}
            rows={rows}
            disabled={disabled}
            required={required}
            value={value}
            placeholder={effectivePlaceholder}
            onFocus={() => setFocused(true)}
            onBlur={() => setFocused(false)}
            onChange={(e) => onChange(e.target.value)}
            className={`w-full bg-transparent outline-none text-[13px] resize-y ${mono ? 'hb-mono' : ''}`}
            style={{ color: 'var(--hb-text)' }}
          />
        ) : (
          <>
            <input
              aria-label={label}
              autoComplete={sensitive ? 'off' : undefined}
              spellCheck={sensitive ? false : undefined}
              type={type}
              disabled={disabled}
              required={required}
              value={value}
              placeholder={effectivePlaceholder}
              onFocus={() => setFocused(true)}
              onBlur={() => setFocused(false)}
              onChange={(e) => onChange(e.target.value)}
              className={`min-w-0 flex-1 bg-transparent outline-none text-[13px] leading-none ${mono ? 'hb-mono' : ''}`}
              style={{ color: 'var(--hb-text)' }}
            />
            {trailing && <div className="shrink-0 flex items-center">{trailing}</div>}
          </>
        )}
      </div>
    </div>
  )
}

export const PrismTopIconButton: React.FC<{
  glyph: HacGlyph
  title?: string
  onClick: () => void
  active?: boolean
  spinning?: boolean
  disabled?: boolean
}> = ({ glyph, title, onClick, active = false, spinning = false, disabled = false }) => {
  const button = (
    <button
      type="button"
      disabled={disabled}
      aria-label={title}
      onClick={onClick}
      className="h-[34px] w-[34px] rounded-full flex items-center justify-center hb-interactive hover:opacity-85 active:scale-92 cursor-pointer disabled:opacity-45"
      style={{
        backgroundColor: active ? 'rgba(var(--hb-primary-rgb), 0.14)' : 'var(--hb-card)',
        color: active ? 'var(--hb-primary)' : 'var(--hb-text-muted)',
        border: active ? '1px solid rgba(var(--hb-primary-rgb), 0.22)' : '1px solid var(--hb-card-border)'
      }}
    >
      <HacIcon glyph={glyph} size={16} className={spinning ? 'animate-spin' : ''} />
    </button>
  )
  return title ? <PrismTooltip content={title} placement="bottom">{button}</PrismTooltip> : button
}

export const PrismPillButton: React.FC<{
  children: React.ReactNode
  glyph?: HacGlyph
  variant?: 'primary' | 'secondary' | 'danger' | 'ghost'
  size?: 'sm' | 'md' | 'lg'
  disabled?: boolean
  onClick?: () => void
  className?: string
  type?: 'button' | 'submit'
  dialogDefault?: boolean
}> = ({
  children,
  dialogDefault,
  glyph,
  variant = 'secondary',
  size = 'md',
  disabled = false,
  onClick,
  className = '',
  type = 'button'
}) => {
  const styles: Record<string, React.CSSProperties> = {
    primary: {
      backgroundColor: 'var(--hb-primary)',
      color: 'var(--hb-on-primary)'
    },
    secondary: {
      backgroundColor: 'var(--hb-card)',
      color: 'var(--hb-text)',
      border: '1px solid var(--hb-card-border)'
    },
    danger: {
      backgroundColor: 'rgba(255, 59, 48, 0.12)',
      color: 'var(--hb-red)'
    },
    ghost: {
      backgroundColor: 'var(--hb-block)',
      color: 'var(--hb-text-muted)'
    }
  }
  const pad =
    size === 'sm'
      ? 'h-[34px] px-3.5 text-[12.5px]'
      : size === 'lg'
        ? 'h-[44px] px-5 text-[14px] font-semibold'
        : 'h-[38px] px-4 text-[13px]'
  return (
    <button
      type={type}
      data-dialog-default={dialogDefault || undefined}
      disabled={disabled}
      onClick={onClick}
      style={styles[variant]}
      className={`inline-flex items-center justify-center gap-1.5 rounded-full font-medium hb-interactive hover:opacity-88 active:scale-[0.97] disabled:opacity-45 cursor-pointer whitespace-nowrap ${pad} ${className}`}
    >
      {glyph && <HacIcon glyph={glyph} size={15} />}
      {children}
    </button>
  )
}

// Shared ColorOS-inspired Portal-mounted fluid scrollable menu surface
const PrismFluidMenuPortal: React.FC<{
  anchorRef: React.RefObject<HTMLElement | null>
  open: boolean
  closing: boolean
  align?: 'left' | 'right'
  minWidth?: number
  maxWidth?: number
  maxHeight?: number
  onRequestClose: () => void
  children: React.ReactNode
}> = ({
  anchorRef,
  open,
  closing,
  align = 'left',
  minWidth = 152,
  maxWidth = 264,
  maxHeight = 304,
  onRequestClose,
  children
}) => {
  const menuRef = useRef<HTMLDivElement>(null)
  const scrollRef = useRef<HTMLDivElement>(null)
  const didAutoScrollRef = useRef(false)
  const [pos, setPos] = useState<{ top: number; left: number; width: number; flipUp: boolean; maxH: number } | null>(null)
  const [fadeState, setFadeState] = useState<{ top: boolean; bottom: boolean }>({ top: false, bottom: false })

  const updateFades = useCallback(() => {
    const el = scrollRef.current
    if (!el) return
    const top = el.scrollTop > 4
    const bottom = el.scrollTop + el.clientHeight < el.scrollHeight - 4
    setFadeState((prev) => (prev.top === top && prev.bottom === bottom ? prev : { top, bottom }))
  }, [])

  useLayoutEffect(() => {
    if (!open) {
      didAutoScrollRef.current = false
      setPos(null)
      return
    }
    if (!anchorRef.current) return
    const compute = () => {
      const el = anchorRef.current
      if (!el) return
      const rect = el.getBoundingClientRect()
      const vw = window.innerWidth
      const vh = window.innerHeight
      const margin = 12
      const gap = 6
      const spaceBelow = vh - rect.bottom - margin - gap
      const spaceAbove = rect.top - margin - gap
      const flipUp = spaceBelow < 210 && spaceAbove > spaceBelow
      const avail = Math.max(120, Math.min(maxHeight, flipUp ? spaceAbove : spaceBelow))
      const width = Math.max(minWidth, Math.min(maxWidth, rect.width))
      let left = align === 'right' ? rect.right - width : rect.left
      left = Math.max(margin, Math.min(vw - width - margin, left))
      const top = flipUp ? rect.top - gap : rect.bottom + gap
      setPos((prev) =>
        prev &&
        prev.top === top &&
        prev.left === left &&
        prev.width === width &&
        prev.flipUp === flipUp &&
        prev.maxH === avail
          ? prev
          : { top, left, width, flipUp, maxH: avail }
      )
    }
    const onScroll = (e: Event) => {
      // Ignore scrolling inside the dropdown menu itself so wheel/trackpad scrolling never recomputes pos
      // or retriggers auto-centering.
      if (menuRef.current && e.target instanceof Node && menuRef.current.contains(e.target)) return
      compute()
    }
    compute()
    window.addEventListener('resize', compute)
    window.addEventListener('scroll', onScroll, true)
    return () => {
      window.removeEventListener('resize', compute)
      window.removeEventListener('scroll', onScroll, true)
    }
  }, [open, anchorRef, align, minWidth, maxWidth, maxHeight])

  // Auto-center active item ONCE when opened and initialize edge fades without fighting manual scroll
  useLayoutEffect(() => {
    if (!open || !pos || didAutoScrollRef.current) return
    const sc = scrollRef.current
    if (!sc) return
    didAutoScrollRef.current = true
    const activeEl = sc.querySelector<HTMLElement>('[data-active="true"]')
    if (activeEl) {
      const targetTop = activeEl.offsetTop - sc.clientHeight * 0.36
      if (targetTop > 0) sc.scrollTop = targetTop
    }
    updateFades()
  }, [open, pos, updateFades])

  useEffect(() => {
    if (!open) return
    const onDocDown = (e: MouseEvent) => {
      const target = e.target as Node
      if (anchorRef.current?.contains(target)) return
      if (menuRef.current?.contains(target)) return
      onRequestClose()
    }
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onRequestClose()
    }
    document.addEventListener('mousedown', onDocDown)
    document.addEventListener('keydown', onKeyDown)
    return () => {
      document.removeEventListener('mousedown', onDocDown)
      document.removeEventListener('keydown', onKeyDown)
    }
  }, [open, anchorRef, onRequestClose])

  if (!open || !pos) return null

  const animClass = closing
    ? pos.flipUp
      ? 'hb-popover-exit-up'
      : 'hb-popover-exit'
    : pos.flipUp
      ? 'hb-popover-enter-up'
      : 'hb-popover-enter'

  return createPortal(
    <div
      ref={menuRef}
      className={`hb-popover-surface ${animClass} fixed z-[140] rounded-[18px] overflow-hidden`}
      style={{
        left: pos.left,
        top: pos.flipUp ? undefined : pos.top,
        bottom: pos.flipUp ? window.innerHeight - pos.top : undefined,
        minWidth: pos.width,
        maxWidth,
        transformOrigin: `${align === 'right' ? 'right' : 'left'} ${pos.flipUp ? 'bottom' : 'top'}`,
        boxShadow: 'var(--hb-popover-shadow)',
        border: '1px solid var(--hb-tooltip-border)'
      }}
      onClick={(e) => e.stopPropagation()}
    >
      <div className="relative">
        <div
          ref={scrollRef}
          onScroll={updateFades}
          className="hb-menu-scroll overflow-y-auto p-1.5 space-y-0.5"
          style={{ maxHeight: pos.maxH }}
        >
          {children}
        </div>
        <div
          className="pointer-events-none absolute inset-x-0 top-0 h-5 transition-opacity duration-150"
          style={{
            opacity: fadeState.top ? 1 : 0,
            background: 'linear-gradient(to bottom, var(--hb-popover-bg), transparent)'
          }}
        />
        <div
          className="pointer-events-none absolute inset-x-0 bottom-0 h-5 transition-opacity duration-150"
          style={{
            opacity: fadeState.bottom ? 1 : 0,
            background: 'linear-gradient(to top, var(--hb-popover-bg), transparent)'
          }}
        />
      </div>
    </div>,
    document.body
  )
}

// Custom frosted glass dropdown (zero native <select>, Portal-mounted with ColorOS fluid scroll)
export const PrismSelect: React.FC<{
  value: string
  options: { value: string; label: string }[]
  onChange: (value: string) => void
  className?: string
  align?: 'left' | 'right'
  surface?: 'block' | 'card'
  size?: 'compact' | 'field'
}> = ({ value, options, onChange, className = '', align = 'left', surface = 'block', size = 'compact' }) => {
  const [open, setOpen] = useState(false)
  const [closing, setClosing] = useState(false)
  const closeTimerRef = useRef<number | null>(null)
  const triggerRef = useRef<HTMLDivElement>(null)

  const requestClose = () => {
    if (!open || closing) return
    setClosing(true)
    closeTimerRef.current = window.setTimeout(() => {
      setOpen(false)
      setClosing(false)
    }, 145)
  }

  const toggleOpen = () => {
    if (closeTimerRef.current) {
      window.clearTimeout(closeTimerRef.current)
      closeTimerRef.current = null
    }
    if (open && !closing) {
      requestClose()
    } else {
      setClosing(false)
      setOpen(true)
    }
  }

  useEffect(
    () => () => {
      if (closeTimerRef.current) window.clearTimeout(closeTimerRef.current)
    },
    []
  )

  const current = options.find((o) => o.value === value)
  const heightCls = size === 'field' ? 'h-[40px] text-[13px]' : 'h-[36px] text-[12.5px]'

  return (
    <div ref={triggerRef} className={`relative inline-block ${className}`}>
      <button
        type="button"
        onClick={toggleOpen}
        className={`w-full ${heightCls} flex items-center justify-between gap-2.5 px-3.5 rounded-[14px] font-medium cursor-pointer hb-interactive hover:opacity-88 active:scale-[0.985]`}
        style={{
          backgroundColor: surface === 'card' ? 'var(--hb-card)' : 'var(--hb-block)',
          border:
            open && !closing
              ? '1.3px solid var(--hb-primary)'
              : surface === 'card'
                ? '1.3px solid var(--hb-divider)'
                : '1.3px solid transparent',
          color: 'var(--hb-text)'
        }}
      >
        <span className="truncate">{current?.label || value}</span>
        <HacIcon
          glyph="ChevronDown"
          size={13}
          color="var(--hb-text-muted)"
          style={{
            transform: open && !closing ? 'rotate(180deg)' : 'rotate(0deg)',
            transition: 'transform 220ms cubic-bezier(0.2, 1.12, 0.32, 1)'
          }}
        />
      </button>

      <PrismFluidMenuPortal
        anchorRef={triggerRef}
        open={open}
        closing={closing}
        align={align}
        minWidth={156}
        maxWidth={268}
        maxHeight={304}
        onRequestClose={requestClose}
      >
        {options.map((opt) => {
          const active = opt.value === value
          return (
            <button
              key={opt.value}
              type="button"
              data-active={active ? 'true' : undefined}
              onClick={() => {
                onChange(opt.value)
                requestClose()
              }}
              className="w-full flex items-center justify-between gap-3 px-3 py-2 rounded-[12px] text-[12.5px] text-left transition-all duration-150 cursor-pointer hover:bg-black/[0.045] dark:hover:bg-white/[0.065] active:scale-[0.985]"
              style={{
                backgroundColor: active ? 'rgba(var(--hb-primary-rgb), 0.13)' : undefined,
                color: active ? 'var(--hb-primary)' : 'var(--hb-text)',
                fontWeight: active ? 600 : 400
              }}
            >
              <span className="truncate">{opt.label}</span>
              {active && <HacIcon glyph="Check" size={13} color="var(--hb-primary)" />}
            </button>
          )
        })}
      </PrismFluidMenuPortal>
    </div>
  )
}

export const PrismPopoverMenu: React.FC<{
  trigger: React.ReactNode | ((open: boolean) => React.ReactNode)
  actions: { label: string; glyph?: HacGlyph; selected?: boolean; danger?: boolean; onClick: () => void }[]
}> = ({ trigger, actions }) => {
  const [open, setOpen] = useState(false)
  const [closing, setClosing] = useState(false)
  const closeTimerRef = useRef<number | null>(null)
  const triggerRef = useRef<HTMLDivElement>(null)

  const requestClose = () => {
    if (!open || closing) return
    setClosing(true)
    closeTimerRef.current = window.setTimeout(() => {
      setOpen(false)
      setClosing(false)
    }, 145)
  }

  const toggleOpen = () => {
    if (closeTimerRef.current) {
      window.clearTimeout(closeTimerRef.current)
      closeTimerRef.current = null
    }
    if (open && !closing) {
      requestClose()
    } else {
      setClosing(false)
      setOpen(true)
    }
  }

  useEffect(
    () => () => {
      if (closeTimerRef.current) window.clearTimeout(closeTimerRef.current)
    },
    []
  )

  return (
    <div ref={triggerRef} className="relative inline-block" onClick={(e) => e.stopPropagation()}>
      <div onClick={toggleOpen}>{typeof trigger === 'function' ? trigger(open && !closing) : trigger}</div>
      {open && (
        <PrismFluidMenuPortal
          anchorRef={triggerRef}
          open={open}
          closing={closing}
          align="right"
          minWidth={152}
          maxWidth={240}
          maxHeight={320}
          onRequestClose={requestClose}
        >
          {actions.map((act, idx) => (
            <button
              key={idx}
              type="button"
              onClick={() => {
                requestClose()
                act.onClick()
              }}
              className="w-full flex items-center justify-between gap-2.5 px-3 py-2 rounded-[12px] text-[12.5px] font-medium text-left transition-all duration-150 hover:bg-black/[0.045] dark:hover:bg-white/[0.065] active:scale-[0.985] cursor-pointer"
              style={{ color: act.danger ? 'var(--hb-red)' : act.selected ? 'var(--hb-primary)' : 'var(--hb-text)' }}
            >
              <span className="flex items-center gap-2.5 min-w-0">
                {act.glyph && (
                  <HacIcon
                    glyph={act.glyph}
                    size={15}
                    color={act.danger ? 'var(--hb-red)' : act.selected ? 'var(--hb-primary)' : 'var(--hb-text-muted)'}
                  />
                )}
                <span className="truncate">{act.label}</span>
              </span>
              {act.selected && <HacIcon glyph="Check" size={13} color="var(--hb-primary)" />}
            </button>
          ))}
        </PrismFluidMenuPortal>
      )}
    </div>
  )
}

// 1:1 Android HeroPowerCapsuleButton (64x39px)
export const HeroPowerCapsule: React.FC<{
  isRunning: boolean
  isTransitioning: boolean
  onClick: () => void
  title?: string
}> = ({ isRunning, isTransitioning, onClick, title }) => {
  const wrap = (el: React.ReactNode) => (title ? <PrismTooltip content={title}>{el}</PrismTooltip> : <>{el}</>)

  if (isRunning) {
    return wrap(
      <button
        type="button"
        onClick={onClick}
        aria-label={title}
        className="hb-power-comet h-[39px] w-[64px] shrink-0 cursor-pointer active:scale-92 transition-transform"
      >
        <div className="hb-power-comet-inner flex items-center justify-center">
          <div className="hb-power-comet-breathe" />
          <HacIcon glyph="Stop" size={16} color="var(--hb-primary)" filled className="relative z-10" />
        </div>
      </button>
    )
  }

  if (isTransitioning) {
    return wrap(
      <button
        type="button"
        disabled
        aria-label={title}
        className="h-[39px] w-[64px] rounded-full shrink-0 flex items-center justify-center"
        style={{
          backgroundColor: 'rgba(var(--hb-primary-rgb), 0.14)',
          border: '1.5px solid rgba(var(--hb-primary-rgb), 0.28)'
        }}
      >
        <span
          className="h-4 w-4 rounded-full border-2 animate-spin"
          style={{ borderColor: 'var(--hb-primary)', borderTopColor: 'transparent' }}
        />
      </button>
    )
  }

  return wrap(
    <button
      type="button"
      onClick={onClick}
      aria-label={title}
      className="h-[39px] w-[64px] rounded-full shrink-0 flex items-center justify-center cursor-pointer hb-interactive hover:opacity-90 active:scale-92"
      style={{
        backgroundColor: 'var(--hb-primary)',
        color: 'var(--hb-on-primary)'
      }}
    >
      <HacIcon glyph="Play" size={17} color="var(--hb-on-primary)" filled />
    </button>
  )
}

// 1:1 Android ProfileTrafficBar (solid ratio bar OR Silk-Aurora ribbon for unlimited plans)
export const ProfileTrafficBar: React.FC<{
  hasQuota: boolean
  ratio: number
  active: boolean
}> = ({ hasQuota, ratio, active }) => {
  const clamped = Math.max(0, Math.min(1, ratio))
  return (
    <div
      className="w-full h-[7px] rounded-full overflow-hidden"
      style={{ backgroundColor: 'var(--hb-inset)' }}
    >
      {hasQuota ? (
        <div
          className="h-full rounded-full transition-[width,background-color] duration-300"
          style={{
            width: `${Math.max(clamped * 100, clamped > 0 ? 3 : 0)}%`,
            backgroundColor: active
              ? clamped > 0.9
                ? 'var(--hb-red)'
                : 'var(--hb-primary)'
              : 'var(--hb-text-muted)'
          }}
        />
      ) : (
        <div className={`w-full h-full rounded-full ${active ? 'hb-aurora-active' : 'hb-aurora-idle'}`} />
      )}
    </div>
  )
}

// 1:1 Android SettingsScreen ThemeModePreviewTile (Light / Dark / Split System)
export const ThemeModePreviewTile: React.FC<{
  mode: ThemeMode
  label: string
  selected: boolean
  pureBlack: boolean
  onClick: () => void
}> = ({ mode, label, selected, pureBlack, onClick }) => {
  const Half: React.FC<{ dark: boolean }> = ({ dark }) => {
    const bg = !dark ? '#E5E7EE' : pureBlack ? '#000000' : '#0A0A0B'
    const card = !dark ? '#FFFFFF' : pureBlack ? '#1A1A1A' : '#1C1C1E'
    return (
      <div className="flex-1 h-full p-2 flex flex-col justify-between" style={{ backgroundColor: bg }}>
        <div className="space-y-1.5">
          <div className="h-4 rounded-[5px] flex items-center justify-end px-1.5" style={{ backgroundColor: card }}>
            <span className="h-2 w-2 rounded-full" style={{ backgroundColor: 'var(--hb-primary)' }} />
          </div>
          <div className="h-2.5 w-3/4 rounded-[4px]" style={{ backgroundColor: card }} />
        </div>
        <div className="h-3 rounded-full p-0.5 flex items-center" style={{ backgroundColor: card }}>
          <div
            className="h-full w-1/3 rounded-full"
            style={{ backgroundColor: 'rgba(var(--hb-primary-rgb), 0.30)' }}
          />
        </div>
      </div>
    )
  }

  return (
    <button
      type="button"
      onClick={onClick}
      className="flex flex-col items-center gap-2 cursor-pointer active:scale-96 transition-transform"
    >
      <div
        className="w-full h-[68px] rounded-[16px] overflow-hidden flex hb-interactive"
        style={{
          border: selected ? '2.2px solid var(--hb-primary)' : '1px solid var(--hb-card-border)'
        }}
      >
        {mode === 'LIGHT' && <Half dark={false} />}
        {mode === 'DARK' && <Half dark={true} />}
        {mode === 'SYSTEM' && (
          <>
            <Half dark={false} />
            <Half dark={true} />
          </>
        )}
      </div>
      <span
        className="text-[12.5px] transition-colors"
        style={{
          color: selected ? 'var(--hb-primary)' : 'var(--hb-text-muted)',
          fontWeight: selected ? 600 : 500
        }}
      >
        {label}
      </span>
    </button>
  )
}

// 1:1 Android FlClashColorSwatch (44px outer ring cell + 32px dot + standoff gap + check; name shown in header)
export const FlClashColorSwatch: React.FC<{
  color: string
  name: string
  selected: boolean
  onClick: () => void
}> = ({ color, name, selected, onClick }) => (
  <PrismTooltip content={name}>
    <button
      type="button"
      onClick={onClick}
      className="flex items-center justify-center cursor-pointer group"
      aria-label={name}
    >
      <div
        className="h-[44px] w-[44px] rounded-full flex items-center justify-center hb-interactive group-active:scale-90"
        style={{
          border: selected ? `2.4px solid ${color}` : '2.4px solid transparent'
        }}
      >
        <div
          className="h-[32px] w-[32px] rounded-full flex items-center justify-center transition-transform duration-150"
          style={{ backgroundColor: color }}
        >
          {selected && <HacIcon glyph="Check" size={15} color="#FFFFFF" />}
        </div>
      </div>
    </button>
  </PrismTooltip>
)

export const TinyTagPill: React.FC<{ text: string; accentColor?: string }> = ({ text, accentColor }) => (
  <span
    className="inline-flex items-center px-2 py-[2.5px] rounded-[7px] text-[10.5px] leading-tight whitespace-nowrap"
    style={{
      backgroundColor: accentColor ? `color-mix(in srgb, ${accentColor} 15%, transparent)` : 'var(--hb-block)',
      color: accentColor || 'var(--hb-text-muted)',
      fontWeight: accentColor ? 600 : 500
    }}
  >
    {text}
  </span>
)

export const ProtocolBadge: React.FC<{ protocol: string }> = ({ protocol }) => (
  <span
    className="inline-flex items-center px-[7px] py-[3px] rounded-[7px] text-[10.5px] font-medium tracking-wide"
    style={{ backgroundColor: 'var(--hb-block)', color: 'var(--hb-text-muted)' }}
  >
    {protocolShortTag(protocol)}
  </span>
)

export const LatencyBadge: React.FC<{
  latencyMs: number
  testing?: boolean
  timeoutLabel?: string
  onClick?: (e: React.MouseEvent) => void
}> = ({ latencyMs, testing = false, timeoutLabel = '超时', onClick }) => {
  if (testing) {
    return (
      <span
        className="inline-flex items-center justify-center px-2.5 py-1 rounded-[9px]"
        style={{ backgroundColor: 'var(--hb-block)', color: 'var(--hb-text-muted)' }}
      >
        <span className="inline-block h-3 w-3 rounded-full border-2 border-current border-t-transparent animate-spin" />
      </span>
    )
  }
  let label = '--'
  let color = 'var(--hb-text-faint)'
  let bg = 'var(--hb-block)'
  if (latencyMs === 0) {
    label = timeoutLabel
    color = 'var(--hb-red)'
    bg = 'rgba(255, 59, 48, 0.13)'
  } else if (latencyMs > 0 && latencyMs <= 500) {
    label = `${latencyMs}ms`
    color = 'var(--hb-green)'
    bg = 'rgba(40, 184, 78, 0.13)'
  } else if (latencyMs > 500) {
    label = `${latencyMs}ms`
    color = 'var(--hb-red)'
    bg = 'rgba(255, 59, 48, 0.13)'
  }
  return (
    <button
      type="button"
      onClick={onClick}
      className="inline-flex items-center px-2 py-[3px] rounded-[9px] text-[11px] font-semibold hb-mono transition-opacity hover:opacity-80 cursor-pointer"
      style={{ color, backgroundColor: bg }}
    >
      {label}
    </button>
  )
}

export const PulsingStatusDot: React.FC<{ active: boolean; color: string }> = ({ active, color }) => (
  <span className="relative inline-flex h-4 w-4 items-center justify-center shrink-0">
    {active && (
      <span
        className="absolute inline-flex h-[9px] w-[9px] rounded-full hb-pulse-ring"
        style={{ backgroundColor: color }}
      />
    )}
    <span className="relative inline-flex h-[9px] w-[9px] rounded-full" style={{ backgroundColor: color }} />
  </span>
)

const openDialogPortals: HTMLElement[] = []
const managedInertNodes = new WeakSet<HTMLElement>()
const FOCUSABLE_SELECTOR =
  'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])'

function syncModalInert() {
  const topPortal = openDialogPortals[openDialogPortals.length - 1] ?? null
  for (const child of Array.from(document.body.children)) {
    if (!(child instanceof HTMLElement)) continue
    if (child.tagName === 'SCRIPT' || child.tagName === 'STYLE') continue
    if (topPortal && child !== topPortal) {
      if (!child.inert) {
        child.inert = true
        managedInertNodes.add(child)
      }
    } else if (managedInertNodes.has(child)) {
      child.inert = false
      managedInertNodes.delete(child)
    }
  }
}

export const PrismModalPortal: React.FC<{
  open: boolean
  ariaLabel: string
  onClose: () => void
  widthClass?: string
  radius?: number
  paddingClass?: string
  children: React.ReactNode
}> = ({
  open,
  ariaLabel,
  onClose,
  widthClass = 'max-w-lg',
  radius = 26,
  paddingClass = 'p-6',
  children
}) => {
  const backdropRef = useRef<HTMLDivElement>(null)
  const panelRef = useRef<HTMLDivElement>(null)
  const onCloseRef = useRef(onClose)
  onCloseRef.current = onClose

  useEffect(() => {
    if (!open) return
    const portal = backdropRef.current
    const panel = panelRef.current
    if (!portal || !panel) return

    const previousFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null
    openDialogPortals.push(portal)
    syncModalInert()

    if (!panel.contains(document.activeElement)) {
      const target = panel.querySelector<HTMLElement>('[data-dialog-default]') ?? panel
      target.focus({ preventScroll: true })
    }

    const onKey = (e: KeyboardEvent) => {
      if (openDialogPortals[openDialogPortals.length - 1] !== portal) return
      if (e.key === 'Escape') {
        e.preventDefault()
        onCloseRef.current()
        return
      }
      if (e.key === 'Tab') {
        const focusables = Array.from(panel.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR)).filter(
          (el) => el.offsetParent !== null || el.getClientRects().length > 0
        )
        if (focusables.length === 0) {
          e.preventDefault()
          panel.focus({ preventScroll: true })
          return
        }
        const first = focusables[0]
        const last = focusables[focusables.length - 1]
        const active = document.activeElement as HTMLElement | null
        if (e.shiftKey) {
          if (!active || active === panel || active === first || !panel.contains(active)) {
            e.preventDefault()
            last.focus()
          }
        } else {
          if (!active || active === last || !panel.contains(active)) {
            e.preventDefault()
            first.focus()
          }
        }
      }
    }
    window.addEventListener('keydown', onKey, true)
    return () => {
      window.removeEventListener('keydown', onKey, true)
      const idx = openDialogPortals.lastIndexOf(portal)
      if (idx !== -1) openDialogPortals.splice(idx, 1)
      syncModalInert()
      if (previousFocus && previousFocus.isConnected) {
        previousFocus.focus({ preventScroll: true })
      }
    }
  }, [open])

  if (!open) return null
  return createPortal(
    <div
      ref={backdropRef}
      className="fixed inset-0 z-50 flex items-center justify-center p-4 hb-backdrop-enter"
      style={{ backgroundColor: 'rgba(0,0,0,0.38)', backdropFilter: 'blur(10px)' }}
      onClick={onClose}
    >
      <div
        ref={panelRef}
        role="dialog"
        aria-modal="true"
        aria-label={ariaLabel}
        tabIndex={-1}
        className={`hb-card hb-dialog-enter w-full ${widthClass} ${paddingClass} max-h-[86vh] overflow-y-auto outline-none`}
        style={{
          borderRadius: radius,
          boxShadow: 'var(--hb-popover-shadow)',
          border: '1px solid var(--hb-tooltip-border)'
        }}
        onClick={(e) => e.stopPropagation()}
      >
        {children}
      </div>
    </div>,
    document.body
  )
}

export const PrismDialog: React.FC<{
  open: boolean
  title: string
  onClose: () => void
  closeLabel?: string
  children: React.ReactNode
  widthClass?: string
}> = ({ open, title, onClose, closeLabel, children, widthClass = 'max-w-lg' }) => (
  <PrismModalPortal open={open} ariaLabel={title} onClose={onClose} widthClass={widthClass}>
    <div className="flex items-center justify-between mb-4">
      <h3 className="text-[16.5px] font-semibold tracking-tight">{title}</h3>
      <button
        type="button"
        aria-label={closeLabel}
        onClick={onClose}
        className="h-8 w-8 rounded-full flex items-center justify-center hb-interactive hover:opacity-80 active:scale-92 cursor-pointer"
        style={{ backgroundColor: 'var(--hb-block)' }}
      >
        <HacIcon glyph="Close" size={14} color="var(--hb-text-muted)" />
      </button>
    </div>
    {children}
  </PrismModalPortal>
)

export const PrismConfirmDialog: React.FC<{
  open: boolean
  title: string
  glyph?: HacGlyph
  confirmText: string
  cancelText: string
  destructive?: boolean
  hint?: string
  onConfirm: () => void
  onClose: () => void
  children?: React.ReactNode
}> = ({
  open,
  title,
  glyph,
  destructive,
  confirmText,
  cancelText,
  hint,
  onConfirm,
  onClose,
  children
}) => (
  <PrismModalPortal
    open={open}
    ariaLabel={title}
    onClose={onClose}
    widthClass="max-w-[368px]"
    radius={26}
    paddingClass="p-5"
  >
    <div className="flex flex-col text-left">
      <h3 className="flex items-center gap-2 text-[16.5px] font-semibold tracking-tight">
        {glyph && <HacIcon glyph={glyph} size={18} color={destructive ? 'var(--hb-red)' : 'var(--hb-primary)'} />}
        {title}
      </h3>
      {children && <div className="w-full mt-3.5">{children}</div>}
      {hint && (
        <p
          className={`text-[12.5px] leading-relaxed ${children ? 'mt-2.5' : 'mt-2'}`}
          style={{ color: 'var(--hb-text-muted)' }}
        >
          {hint}
        </p>
      )}
      <div className="w-full flex items-center gap-2.5 mt-4.5">
        <PrismPillButton dialogDefault={destructive} variant="ghost" className="flex-1 min-h-[38px] h-auto! whitespace-normal!" onClick={onClose}>
          {cancelText}
        </PrismPillButton>
        <PrismPillButton
          variant={destructive ? 'danger' : 'primary'}
          className="flex-1 min-h-[38px] h-auto! whitespace-normal! font-semibold"
          onClick={onConfirm}
        >
          {confirmText}
        </PrismPillButton>
      </div>
    </div>
  </PrismModalPortal>
)

export const PrismToastHost: React.FC = () => {
  const toasts = useAppStore((s) => s.toasts)
  const dismiss = useAppStore((s) => s.dismissToast)
  if (toasts.length === 0) return null
  return (
    <div className="fixed right-5 z-50 flex flex-col gap-2 pointer-events-none"
      style={{ bottom: 'calc(20px + var(--hb-bottom-nav-space, 0px))' }}>
      {toasts.map((t) => {
        const accent =
          t.tone === 'error'
            ? 'var(--hb-red)'
            : t.tone === 'success'
              ? 'var(--hb-green)'
              : 'var(--hb-primary)'
        return (
          <div
            key={t.id}
            onClick={() => dismiss(t.id)}
            className="hb-glass hb-toast-enter pointer-events-auto cursor-pointer px-4 py-2.5 rounded-full flex items-center gap-2.5 text-[13px] font-medium max-w-sm"
            style={{ boxShadow: 'var(--hb-popover-shadow)', border: '1px solid var(--hb-tooltip-border)' }}
          >
            <span className="h-2 w-2 rounded-full shrink-0" style={{ backgroundColor: accent }} />
            <span className="truncate">{t.message}</span>
          </div>
        )
      })}
    </div>
  )
}
