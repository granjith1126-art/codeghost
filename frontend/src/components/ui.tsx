import type { ReactNode } from 'react'
import { Link } from 'react-router-dom'

export const HIGH = 0.06 // about 2x the average function
export const MID = 0.03

export function riskTone(p: number) {
  if (p >= HIGH) return { bg: 'bg-high', text: '!text-ink', label: 'High', soft: 'bg-high/10', fg: 'text-high-2' }
  if (p >= MID) return { bg: 'bg-mid', text: '!text-ink', label: 'Medium', soft: 'bg-mid/10', fg: 'text-mid' }
  return { bg: 'bg-low', text: '!text-fg', label: 'Low', soft: 'bg-low/20', fg: 'text-sky-300' }
}

export const pct = (x: number, digits = 1) => `${(100 * x).toFixed(digits)}%`

export function GhostLogo({ size = 28 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 32 32" aria-hidden="true">
      <path d="M16 3c-6.6 0-11 4.9-11 11.4V28l3.7-2.6L12.3 28l3.7-2.6 3.7 2.6 3.6-2.6L27 28V14.4C27 7.9 22.6 3 16 3z" fill="#D4FF3A" />
      <circle cx="12" cy="14" r="2.2" fill="#0A0A0F" />
      <circle cx="20" cy="14" r="2.2" fill="#0A0A0F" />
    </svg>
  )
}

export function Brand() {
  return (
    <Link to="/" className="flex items-center gap-2.5 !text-fg">
      <GhostLogo />
      <span className="font-display text-xl font-bold tracking-tight">CodeGhost</span>
    </Link>
  )
}

export function RiskBadge({ probability, score, size = 'md' }: { probability: number; score: number; size?: 'sm' | 'md' | 'lg' }) {
  const t = riskTone(probability)
  const dims = size === 'lg' ? 'h-26 w-26 rounded-3xl text-4xl' : size === 'md' ? 'h-12 w-12 rounded-xl text-lg' : 'h-8 w-11 rounded-lg text-sm'
  return (
    <span className={`inline-flex shrink-0 flex-col items-center justify-center font-display font-bold ${dims} ${t.bg} ${t.text}`}
          title={`${t.label} risk: ${pct(probability)} chance of a bug fix within 6 months`}>
      {score.toFixed(1)}
      {size === 'lg' && <span className="text-xs tracking-widest">{t.label.toUpperCase()}</span>}
    </span>
  )
}

export function Card({ children, className = '' }: { children: ReactNode; className?: string }) {
  return <section className={`rounded-2xl border border-line bg-card ${className}`}>{children}</section>
}

export function Spinner({ label }: { label: string }) {
  return (
    <div role="status" className="flex items-center gap-3 text-dim">
      <span className="h-4 w-4 animate-spin rounded-full border-2 border-line-2 border-t-lime" />
      {label}
    </div>
  )
}

export function ErrorNote({ message }: { message: string }) {
  return <p role="alert" className="rounded-xl border border-high/40 bg-high/10 px-4 py-3 text-sm text-high-2">{message}</p>
}

export function timeAgo(epochSeconds: number) {
  const s = Math.max(0, Date.now() / 1000 - epochSeconds)
  if (s < 60) return 'just now'
  if (s < 3600) return `${Math.round(s / 60)} min ago`
  if (s < 86400) return `${Math.round(s / 3600)} h ago`
  return `${Math.round(s / 86400)} d ago`
}
