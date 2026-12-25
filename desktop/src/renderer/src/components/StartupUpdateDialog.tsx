import { RadiumAnimatedIcon } from '@/components/RadiumAnimatedIcon'
import { radiumNotes } from '@/utils/radiumNotes'
import { appName } from '@/utils/identity'
import React from 'react'
import { ReleaseNotesMarkdown } from '@/components/ReleaseNotesMarkdown'
import { resolveStrings } from '@/i18n/strings'
import { HacIcon } from '@/prism/HacIcon'
import { PrismModalPortal, PrismPillButton } from '@/prism/PrismKit'
import type { AppLanguage } from '@shared/types'

export const StartupUpdateDialog: React.FC<{
  open: boolean
  language: AppLanguage
  currentVersion: string
  latestVersion: string
  releaseNotes: string
  isReadyToInstall: boolean
  actionLabel?: string
  onUpdateNow: () => void
  onLater: () => void
  onSkipVersion: () => void
}> = ({
  open,
  language,
  currentVersion,
  latestVersion,
  releaseNotes,
  isReadyToInstall,
  actionLabel,
  onUpdateNow,
  onLater,
  onSkipVersion
}) => {
  const notes = appName === 'Radium' ? radiumNotes(language, releaseNotes) : releaseNotes
  const strings = resolveStrings(language)
  const title = isReadyToInstall ? strings.updatePromptReadyTitle : strings.updatePromptTitle

  return (
    <PrismModalPortal
      open={open}
      ariaLabel={title}
      onClose={onLater}
      widthClass="max-w-[392px]"
      radius={28}
      paddingClass="p-6"
    >
      <div className="flex flex-col items-center text-center">
        {appName === 'Radium' ? (
          <RadiumAnimatedIcon />
        ) : (
          <div
            className="h-12 w-12 rounded-[16px] flex items-center justify-center mb-3.5"
            style={{
              backgroundColor: 'rgba(var(--hb-primary-rgb), 0.12)',
              color: 'var(--hb-primary)'
            }}
          >
            <HacIcon glyph="Update" size={22} />
          </div>
        )}
        <h3 className="text-[17px] font-semibold tracking-tight">{title}</h3>

        <div className="flex items-center justify-center gap-2 mt-2.5">
          <span
            className="px-2.5 py-0.5 rounded-full text-[12px] hb-mono"
            style={{ backgroundColor: 'var(--hb-block)', color: 'var(--hb-text-muted)' }}
          >
            v{currentVersion.replace(/^v/i, '')}
          </span>
          <span className="text-[12px]" style={{ color: 'var(--hb-text-faint)' }}>
            →
          </span>
          <span
            className="px-2.5 py-0.5 rounded-full text-[12px] font-semibold hb-mono"
            style={{ backgroundColor: 'rgba(var(--hb-primary-rgb), 0.13)', color: 'var(--hb-primary)' }}
          >
            v{latestVersion.replace(/^v/i, '')}
          </span>
        </div>

        <div
          className="w-full mt-3.5 rounded-[16px] px-3.5 py-3 text-left max-h-[176px] overflow-y-auto text-[12.5px] leading-relaxed"
          style={{ backgroundColor: 'var(--hb-block)', color: 'var(--hb-text-muted)' }}
        >
          {notes?.trim() ? <ReleaseNotesMarkdown text={notes} /> : strings.updatePromptNoNotes}
        </div>

        <div className="w-full mt-5 space-y-2.5">
          <PrismPillButton
            variant="primary"
            className="w-full h-[42px] font-semibold"
            onClick={onUpdateNow}
          >
            {actionLabel ?? (isReadyToInstall ? strings.updatePromptInstallAction : strings.updatePromptAction)}
          </PrismPillButton>
          <div className="flex items-center gap-2.5">
            <PrismPillButton variant="ghost" className="flex-1 h-[38px]" onClick={onLater}>
              {strings.updatePromptLater}
            </PrismPillButton>
            <PrismPillButton variant="ghost" className="flex-1 h-[38px]" onClick={onSkipVersion}>
              {strings.updatePromptSkip}
            </PrismPillButton>
          </div>
        </div>
      </div>
    </PrismModalPortal>
  )
}
