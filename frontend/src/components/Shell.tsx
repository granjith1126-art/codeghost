import type { ReactNode } from 'react'
import { Link, useLocation } from 'react-router-dom'
import type { Scan } from '../api'
import { Brand } from './ui'

const ICONS: Record<string, ReactNode> = {
  overview: <><rect x="3" y="3" width="7" height="9" rx="1.5" /><rect x="14" y="3" width="7" height="5" rx="1.5" /><rect x="14" y="12" width="7" height="9" rx="1.5" /><rect x="3" y="16" width="7" height="5" rx="1.5" /></>,
  functions: <path d="M8 6 2 12l6 6M16 6l6 6-6 6" />,
  heal: <path d="M12 21s-7-4.4-9.3-9A5 5 0 0 1 12 6a5 5 0 0 1 9.3 6c-2.3 4.6-9.3 9-9.3 9z" />,
  history: <path d="M3 12a9 9 0 1 0 3-6.7M3 4v5h5M12 8v5l3 2" />,
  new: <path d="M12 5v14M5 12h14" />,
}

export default function Shell({ scan, children }: { scan?: Scan; children: ReactNode }) {
  const { pathname } = useLocation()
  const items = scan
    ? [
        ['overview', 'Overview', `/scans/${scan.id}`],
        ['functions', 'Functions', `/scans/${scan.id}#functions`],
        ['heal', 'Self-heal', `/scans/${scan.id}#heal`],
        ['history', 'History', '/history'],
        ['new', 'New scan', '/'],
      ]
    : [['history', 'History', '/history'], ['new', 'New scan', '/']]
  return (
    <div className="flex min-h-screen flex-wrap">
      <aside className="flex w-full flex-col gap-3 border-b border-[#1e1e2e] bg-ink-2 px-4 py-4 sm:w-auto sm:max-w-[260px] sm:flex-[1_1_240px] sm:gap-7 sm:border-r sm:border-b-0 sm:py-6">
        <div className="px-2"><Brand /></div>
        <nav aria-label="Repository" className="flex flex-row flex-wrap gap-1 text-[15px] sm:flex-col">
          {items.map(([key, label, href]) => {
            const active = (key === 'overview' || key === 'history') && pathname === href
            return (
              <Link key={key} to={href} aria-current={active ? 'page' : undefined}
                    className={`flex items-center gap-3 rounded-[10px] px-3 py-2.5 ${active ? 'bg-lime/10 font-semibold !text-lime' : '!text-muted hover:bg-white/[0.03] hover:!text-fg'}`}>
                <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" aria-hidden="true">{ICONS[key]}</svg>
                {label}
              </Link>
            )
          })}
        </nav>
        <div className="mt-auto hidden flex-col gap-2 rounded-[14px] border border-line bg-card p-4 sm:flex">
          <span className="text-xs font-semibold tracking-[0.08em] text-faint uppercase">Model</span>
          <span className="text-sm">Risk model v2 · logistic regression</span>
          <span className="text-[13px] text-dim">Runs locally · no API keys</span>
        </div>
      </aside>
      <main className="flex min-w-0 flex-[999_1_560px] flex-col gap-7 px-6 pt-8 pb-16 sm:px-10">{children}</main>
    </div>
  )
}
