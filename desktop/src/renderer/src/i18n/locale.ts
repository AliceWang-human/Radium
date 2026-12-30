// Keep automatic language and explicit preferences consistent across views.
export function resolvedLanguage(language?: string) {
  const value = !language?.trim() || language === 'SYSTEM'
    ? (typeof navigator !== 'undefined' && navigator.language) || 'zh-CN'
    : language
  if (/^zh[-_](tw|hk|hant|mo)/i.test(value)) return 'ZH_TW'
  return /^zh/i.test(value) ? 'ZH_CN' : 'EN'
}
