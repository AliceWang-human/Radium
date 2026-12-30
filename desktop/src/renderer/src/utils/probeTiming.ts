import type { AppLanguage, ProbeTiming } from '@shared/types'
import { macText } from '@/utils/macAccess'

// Setup includes resolver work. First byte is measured from request start.
// Never add these overlapping intervals together.
export function probeTiming(timing?: ProbeTiming, lang?: AppLanguage) {
  if (!timing?.total) return undefined
  const t = macText(lang)
  const samples: [string, number?][] = [
    [t('临时核心启动','臨時核心啟動','Temporary core startup'), timing.startup],
    ['DNS', timing.dns],
    [t('建链（含解析）','建立連線（含解析）','Setup incl. DNS'), timing.setup],
    [t('目标 TLS','目標 TLS','Target TLS'), timing.tls],
    [t('首次请求至首字节','首次請求至首位元組','First request to first byte'), timing.firstByte],
    [t('复用连接 RTT','重用連線 RTT','Reused connection RTT'), timing.reusedRTT],
    [t('补测','補測','Retry'), timing.retry],
    [timing.live ? t('运行核心总耗时','執行核心總耗時','Live core total') : t('总耗时','總耗時','Total'), timing.total]
  ]
  return samples.filter(([,us]) => us && us > 0).map(([label,us]) => label + '  ' + (us! / 1000).toFixed(2) + ' ms').join('\n')
}
