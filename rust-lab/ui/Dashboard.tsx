import { useState } from 'react'
import { HacIcon } from '../../desktop/src/renderer/src/prism/HacIcon'
import logo from '../../desktop/src/renderer/src/assets/barium-lab.png'
import type { Snapshot } from './monitor'

const phases = { starting: '正在启动', ready: '已就绪', stopped: '已停止', error: '异常' }
const counts = [
  ['nodes', 'Proxies', '代理节点'],
  ['groups', 'Grid', '订阅分组'],
  ['rules', 'Route', '路由规则']
] as const

function Logs({ logs }: { logs: Snapshot['logs'] }) {
  const [issues, setIssues] = useState(false)
  const rows = logs.filter(row => !issues || row.level !== 'info').reverse()
  return (
    <section className="logs" aria-label="运行日志">
      <div className="row">
        <h2>运行日志</h2>
        <div className="filter" role="group" aria-label="日志筛选">
          <button aria-pressed={!issues} onClick={() => setIssues(false)}>全部</button>
          <button aria-pressed={issues} onClick={() => setIssues(true)}>异常</button>
        </div>
      </div>
      {rows.length === 0
        ? <p className="empty">{issues ? '暂无警告或错误' : '暂无日志'}</p>
        : <ol tabIndex={0} aria-label="最新日志在前">
            {rows.map(({ level, message }, index) => (
              <li key={index}>
                <span className={level}>{level === 'error' ? '错误' : level === 'warn' ? '警告' : '信息'}</span>
                {message}
              </li>
            ))}
          </ol>}
    </section>
  )
}

export function Dashboard({ snapshot }: { snapshot: Snapshot }) {
  const { phase, version, pid, instanceId, revision, logs, error } = snapshot
  const ready = phase === 'ready'
  return (
    <main>
      <header className="row">
        <img src={logo} width="52" height="52" alt="" />
        <div>
          <h1>Barium Rust Lab</h1>
          <p>基于 Barium v1.0.5 · 独立测试环境</p>
        </div>
        <span className="readonly"><HacIcon glyph="Eye" size={17} />只读模式</span>
      </header>
      <section aria-label="核心概览">
        <div className="row">
          <h2>核心概览</h2>
          <span role="status" className={`phase ${phase}`}>{phases[phase]}</span>
          <span className="version">{version}</span>
        </div>
        {phase === 'error' && <p role="alert">{error || '无法读取核心状态。'}</p>}
        <dl className="meta">
          <div><dt>进程 PID</dt><dd>{pid ?? '—'}</dd></div>
          <div><dt>实例 ID</dt><dd>{instanceId.slice(0, 8) || '—'}</dd></div>
          <div><dt>快照修订号</dt><dd>{ready ? revision : '—'}</dd></div>
        </dl>
        <dl className="counts">
          {counts.map(([key, glyph, label]) => (
            <div key={key}>
              <dt><span className={key}><HacIcon glyph={glyph} size={21} /></span>{label}</dt>
              <dd>{ready ? snapshot[key].toLocaleString('zh-CN') : '—'}</dd>
            </div>
          ))}
        </dl>
      </section>
      <Logs logs={logs} />
      <footer className="row">
        <HacIcon glyph="Info" size={15} />
        <p>仅查看实验核心的状态与脱敏日志。系统代理与 TUN 保持不变。</p>
      </footer>
    </main>
  )
}
