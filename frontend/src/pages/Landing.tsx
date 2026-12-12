import { useEffect, useState, type FormEvent } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { api, type FunctionRisk, type Scan } from '../api'
import { Brand, ErrorNote, RiskBadge, timeAgo } from '../components/ui'

const EXAMPLES = ['pallets/flask', 'psf/requests', 'encode/httpx']

const STEPS = [
  ['Mine history', 'Walks every commit, finds the bug fixes, and maps each one to the functions it changed.'],
  ['Score risk', 'Rates each function from churn, authorship, past bugs and complexity, using only past data.'],
  ['Explain', 'Breaks every score into the factors behind it and links the past fixes it learned from.'],
  ['Self-heal', 'Runs your tests, patches failures with a local model, and keeps only fixes that pass.'],
]

function StatusPill({ scan }: { scan: Scan }) {
  if (scan.status === 'done') return <span className="rounded-full bg-lime/12 px-2.5 py-1 text-[13px] font-semibold text-lime">Complete</span>
  if (scan.status === 'failed') return <span className="rounded-full bg-high/12 px-2.5 py-1 text-[13px] font-semibold text-high-2">Failed</span>
  return <span className="rounded-full bg-violet/16 px-2.5 py-1 text-[13px] font-semibold text-violet-2">{scan.message} · {Math.round(scan.progress * 100)}%</span>
}

export default function Landing() {
  const navigate = useNavigate()
  const [url, setUrl] = useState('https://github.com/pallets/flask')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const [scans, setScans] = useState<Scan[]>([])
  const [preview, setPreview] = useState<{ scan: Scan; items: FunctionRisk[] } | null>(null)

  useEffect(() => {
    api.scans().then(async (list) => {
      setScans(list)
      const latest = list.find((s) => s.status === 'done')
      if (latest) setPreview({ scan: latest, items: (await api.functions(latest.id, { limit: 4 })).items })
    }).catch(() => { /* API offline: page still renders */ })
  }, [])

  async function submit(e: FormEvent, target = url) {
    e.preventDefault()
    setError('')
    setBusy(true)
    try {
      const scan = await api.startScan(target)
      navigate(`/scans/${scan.id}`)
    } catch (err) {
      setError((err as Error).message)
      setBusy(false)
    }
  }

  return (
    <div className="relative min-h-screen overflow-hidden">
      <div aria-hidden className="pointer-events-none absolute -top-80 left-1/2 h-[760px] w-[1100px] -translate-x-1/2 bg-[radial-gradient(closest-side,rgba(124,108,255,0.35),transparent_70%)]" />
      <div aria-hidden className="pointer-events-none absolute top-28 -right-40 h-[520px] w-[520px] bg-[radial-gradient(closest-side,rgba(212,255,58,0.14),transparent_70%)]" />

      <header className="relative mx-auto flex max-w-[1240px] flex-wrap items-center justify-between gap-4 px-8 py-6">
        <Brand />
        <nav aria-label="Main" className="flex flex-wrap items-center gap-7 text-[15px]">
          <a href="#how" className="!text-muted hover:!text-fg">How it works</a>
          <a href="#scans" className="!text-muted hover:!text-fg">Recent scans</a>
          <a href="https://github.com/granjith1126-art/codeghost" className="rounded-xl border border-line-2 px-4 py-2.5 !text-fg">Star on GitHub</a>
        </nav>
      </header>

      <section className="relative mx-auto flex max-w-[1240px] flex-wrap items-center gap-14 px-8 pt-16 pb-14">
        <div className="flex min-w-0 flex-[1_1_560px] flex-col gap-7">
          <span className="inline-flex items-center gap-2 self-start rounded-full border border-violet/40 bg-violet/14 px-3.5 py-1.5 text-[13px] font-semibold text-violet-2">
            <span className="h-2 w-2 rounded-full bg-lime" />Bug forecasting from your own Git history
          </span>
          <h1 className="m-0 font-display text-6xl leading-[0.98] font-bold tracking-[-0.035em] sm:text-7xl">
            Find the bugs<br />before they <span className="text-lime">find you.</span>
          </h1>
          <p className="m-0 max-w-[560px] text-lg leading-relaxed text-muted">
            CodeGhost learns from years of bug fixes in a repository, predicts which functions are most likely to break next,
            explains why, and repairs failing tests with a model that runs on your own machine.
          </p>
          <form onSubmit={submit} className="flex max-w-[620px] flex-wrap gap-3">
            <label htmlFor="repo" className="sr-only">GitHub repository URL</label>
            <div className="flex h-15 min-w-0 flex-[1_1_340px] items-center gap-2.5 rounded-2xl border border-line-2 bg-card px-4">
              <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="#8A8AA3" strokeWidth="2" aria-hidden="true"><path d="M10 13a5 5 0 0 0 7.5.5l3-3a5 5 0 0 0-7-7l-1.7 1.7" /><path d="M14 11a5 5 0 0 0-7.5-.5l-3 3a5 5 0 0 0 7 7l1.7-1.7" /></svg>
              <input id="repo" type="url" required value={url} onChange={(e) => setUrl(e.target.value)}
                     placeholder="https://github.com/owner/repo"
                     className="min-w-0 flex-1 bg-transparent font-mono text-[15px] text-fg outline-none placeholder:text-faint" />
            </div>
            <button type="submit" disabled={busy}
                    className="inline-flex h-15 items-center gap-2.5 rounded-2xl bg-lime px-6 text-base font-bold text-ink transition hover:bg-lime-2 disabled:opacity-60">
              {busy ? 'Starting…' : 'Scan repository'}
              <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.4" aria-hidden="true"><path d="M5 12h14M13 6l6 6-6 6" /></svg>
            </button>
          </form>
          {error && <ErrorNote message={error} />}
          <div className="flex flex-wrap items-center gap-2.5 text-sm text-faint">
            Try:
            {EXAMPLES.map((ex) => (
              <button key={ex} type="button" onClick={(e) => { setUrl(`https://github.com/${ex}`); submit(e as unknown as FormEvent, `https://github.com/${ex}`) }}
                      className="rounded-lg border border-line bg-[#17171f] px-3 py-1.5 font-mono text-[13px] text-fg-2 hover:border-line-2">
                {ex}
              </button>
            ))}
          </div>
        </div>

        <div className="min-w-0 flex-[1_1_440px] overflow-hidden rounded-[22px] border border-[#2a2a40] bg-panel shadow-[0_40px_80px_rgba(0,0,0,0.5)]">
          <div className="flex items-center justify-between border-b border-[#22223a] px-5 py-4">
            <span className="font-mono text-[13px] text-muted">{preview ? `${preview.scan.name} · riskiest functions` : 'Riskiest functions'}</span>
            {preview && <span className="text-xs text-faint">scanned {timeAgo(preview.scan.finished_at ?? preview.scan.created_at)}</span>}
          </div>
          <div className="flex flex-col gap-1.5 px-3 pt-2 pb-4">
            {preview ? preview.items.map((f, i) => (
              <Link key={f.id} to={`/scans/${preview.scan.id}/functions/${f.id}`}
                    className={`flex items-center gap-3.5 rounded-xl p-3 !text-fg hover:bg-white/[0.03] ${i === 0 ? 'bg-high/8' : ''}`}>
                <RiskBadge probability={f.probability} score={f.score} />
                <div className="min-w-0 flex-1">
                  <div className="truncate font-mono text-sm">{f.function}</div>
                  <div className="truncate text-[13px] text-dim">{f.reasons.map((r) => r.label).join(' · ') || f.file_path}</div>
                </div>
              </Link>
            )) : (
              <p className="px-3 py-10 text-center text-[15px] text-dim">Scan a repository and its riskiest functions show up here.</p>
            )}
          </div>
        </div>
      </section>

      <section id="how" className="relative mx-auto max-w-[1240px] px-8 py-12">
        <div className="mb-9 flex flex-wrap items-end justify-between gap-6">
          <h2 className="m-0 font-display text-[44px] leading-[1.05] tracking-[-0.03em]">From commit history<br />to a verified fix.</h2>
          <p className="m-0 max-w-[420px] text-base leading-relaxed text-dim">Every score shows its evidence, and every fix has to pass your tests before CodeGhost offers it.</p>
        </div>
        <div className="grid grid-cols-[repeat(auto-fit,minmax(240px,1fr))] gap-4">
          {STEPS.map(([title, text], i) => (
            <div key={title} className="flex flex-col gap-3.5 rounded-[20px] border border-line bg-card p-7">
              <span className="font-mono text-[13px] text-lime">0{i + 1}</span>
              <h3 className="m-0 font-display text-[22px]">{title}</h3>
              <p className="m-0 text-[15px] leading-relaxed text-dim">{text}</p>
            </div>
          ))}
        </div>
      </section>

      <section id="scans" className="relative mx-auto max-w-[1240px] px-8 pt-12 pb-24">
        <h2 className="mb-5 font-display text-[32px] tracking-[-0.02em]">Recent scans</h2>
        {scans.length === 0 ? (
          <p className="text-dim">No scans yet.</p>
        ) : (
          <div className="overflow-x-auto rounded-[18px] border border-line">
            <table className="w-full min-w-[760px] border-separate border-spacing-0 bg-panel text-[15px]">
              <thead>
                <tr className="text-left text-xs font-semibold tracking-[0.08em] text-faint uppercase">
                  {['Repository', 'Functions', 'High risk', 'Scanned', 'Status'].map((h, i) => (
                    <th key={h} scope="col" className={`border-b border-[#22223a] bg-card px-5 py-4 ${i === 4 ? 'text-right' : ''}`}>{h}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {scans.map((s) => (
                  <tr key={s.id} className="[&:last-child>*]:border-b-0">
                    <th scope="row" className="border-b border-[#22223a] px-5 py-4 text-left font-mono font-medium">
                      <Link to={`/scans/${s.id}`} className="!text-fg hover:!text-lime">{s.name}</Link>
                    </th>
                    <td className="border-b border-[#22223a] px-5 py-4">{'functions' in s.summary ? s.summary.functions : '–'}</td>
                    <td className="border-b border-[#22223a] px-5 py-4 font-semibold text-high-2">{'high_risk' in s.summary ? s.summary.high_risk : '–'}</td>
                    <td className="border-b border-[#22223a] px-5 py-4 text-dim">{timeAgo(s.created_at)}</td>
                    <td className="border-b border-[#22223a] px-5 py-4 text-right"><StatusPill scan={s} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  )
}
