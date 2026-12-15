import { useCallback, useEffect, useState } from 'react'
import { Link, useParams } from 'react-router-dom'
import { DEMO, api, apiUrl, watchScan, type FunctionRisk, type Scan } from '../api'
import { Card, ErrorNote, RiskBadge, Spinner, pct, riskTone, timeAgo } from '../components/ui'
import Shell from '../components/Shell'
import HealPanel from '../components/HealPanel'
import SecurityIntelPanel from '../components/SecurityIntelPanel'

const STAGE_LABELS: Record<string, string> = { queued: 'Queued', cloning: 'Cloning', mining: 'Mining history', scoring: 'Scoring', done: 'Done' }

function Progress({ scan }: { scan: Pick<Scan, 'status' | 'progress' | 'message'> }) {
  const stages = ['cloning', 'mining', 'scoring', 'done']
  const current = stages.indexOf(scan.status)
  return (
    <Card className="mx-auto mt-10 max-w-2xl p-8">
      <h1 className="m-0 font-display text-3xl">Scanning…</h1>
      <p className="mt-2 text-dim" aria-live="polite">{scan.message}</p>
      <div className="mt-6 h-3 rounded-full bg-[#22223a]" role="progressbar" aria-valuemin={0} aria-valuemax={100} aria-valuenow={Math.round(scan.progress * 100)}>
        <div className="h-3 rounded-full bg-lime transition-all duration-500" style={{ width: `${Math.max(4, scan.progress * 100)}%` }} />
      </div>
      <ol className="mt-6 grid grid-cols-4 gap-2 text-sm">
        {stages.map((s, i) => (
          <li key={s} className={`rounded-lg border px-3 py-2 ${i < current ? 'border-lime/30 text-lime' : i === current ? 'border-violet/50 text-violet-2' : 'border-line text-faint'}`}>
            {STAGE_LABELS[s]}
          </li>
        ))}
      </ol>
      <p className="mt-6 text-sm text-faint">Large repositories with long histories can take a minute or two.</p>
    </Card>
  )
}

function Kpi({ label, value, note, tone }: { label: string; value: string | number; note: string; tone?: 'high' | 'violet' }) {
  const cls = tone === 'high' ? 'bg-high text-ink' : tone === 'violet' ? 'bg-violet text-ink' : 'bg-card border border-line'
  return (
    <div className={`flex flex-col gap-2 rounded-[18px] p-5 ${cls}`}>
      <span className={`text-sm ${tone ? 'font-semibold' : 'text-dim'}`}>{label}</span>
      <span className="font-display text-[40px] leading-none font-bold">{value}</span>
      <span className={`text-[13px] ${tone ? 'font-medium' : 'text-faint'}`}>{note}</span>
    </div>
  )
}

export default function Overview() {
  const { id = '' } = useParams()
  const [scan, setScan] = useState<Scan | null>(null)
  const [live, setLive] = useState<Pick<Scan, 'status' | 'progress' | 'message'> | null>(null)
  const [error, setError] = useState('')
  const [query, setQuery] = useState('')
  const [onlyHistory, setOnlyHistory] = useState(false)
  const [funcs, setFuncs] = useState<{ total: number; items: FunctionRisk[] }>({ total: 0, items: [] })
  const [errSeverity, setErrSeverity] = useState('')
  const [errType, setErrType] = useState('')
  const [errQuery, setErrQuery] = useState('')

  const load = useCallback(() => api.scan(id).then(setScan).catch((e) => setError(e.message)), [id])

  useEffect(() => { load() }, [load])
  useEffect(() => {
    if (!scan || scan.status === 'done' || scan.status === 'failed') return
    return watchScan(id, (s) => {
      setLive(s)
      if (s.status === 'done' || s.status === 'failed') load()
    })
  }, [id, scan?.status, load]) // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => {
    if (scan?.status !== 'done') return
    const t = setTimeout(() => api.functions(id, { q: query, limit: 25, has_history: onlyHistory }).then(setFuncs), 150)
    return () => clearTimeout(t)
  }, [id, scan?.status, query, onlyHistory])

  if (error) return <Shell><ErrorNote message={error} /></Shell>
  if (!scan) return <Shell><Spinner label="Loading scan" /></Shell>
  if (scan.status === 'failed') return <Shell scan={scan}><ErrorNote message={scan.message} /><Link to="/">← Try another repository</Link></Shell>
  if (scan.status !== 'done' || !('functions' in scan.summary)) return <Shell scan={scan}><Progress scan={live ?? scan} /></Shell>

  const s = scan.summary
  const bench = 'recall_at_20pct_loc' in s.benchmark ? s.benchmark : null
  const files = (scan.files ?? []).slice(0, 14)
  const fileTypeEntries = Object.entries(scan.file_types ?? s.file_types ?? {})
  const allErrors = scan.file_errors ?? []
  const filteredErrors = allErrors.filter((e) => {
    if (errSeverity && e.severity.toLowerCase() !== errSeverity) return false
    if (errType && e.file_type.toLowerCase() !== errType) return false
    if (errQuery) {
      const ql = errQuery.toLowerCase()
      return (
        e.file_path.toLowerCase().includes(ql) ||
        e.message.toLowerCase().includes(ql) ||
        e.rule_id.toLowerCase().includes(ql)
      )
    }
    return true
  })

  return (
    <Shell scan={scan}>
      <div className="flex flex-wrap items-end justify-between gap-5">
        <div className="flex flex-col gap-2.5">
          <span className="text-sm text-faint">Repositories / <span className="text-fg-2">{scan.name.split('/')[0]}</span></span>
          <h1 className="m-0 font-display text-[44px] leading-none tracking-[-0.03em]">{scan.name.split('/').pop()}</h1>
          <div className="flex flex-wrap gap-2.5 font-mono text-[13px] text-dim">
            {scan.head_sha && <span className="rounded-lg border border-line bg-[#15151e] px-2.5 py-1">{scan.head_sha.slice(0, 8)}</span>}
            <span className="px-1 py-1">scanned {timeAgo(scan.finished_at ?? scan.created_at)}</span>
          </div>
        </div>
        <a href="#heal" className="inline-flex h-12 items-center rounded-xl bg-lime px-5 font-bold !text-ink hover:bg-lime-2">Self-heal failing tests</a>
      </div>

      <div className="grid grid-cols-[repeat(auto-fit,minmax(200px,1fr))] gap-4">
        <Kpi label="Files read (all types)" value={(s.total_files_scanned ?? s.files).toLocaleString()} note={`${fileTypeEntries.length || 1} file type${fileTypeEntries.length === 1 ? '' : 's'} detected`} />
        <Kpi label="Errors detected" value={(s.errors_total ?? 0).toLocaleString()} note={`${s.warnings_total ?? 0} warning(s) across all files`} tone={(s.errors_total ?? 0) > 0 ? 'high' : undefined} />
        <Kpi label="Functions scanned" value={s.functions.toLocaleString()} note={`across ${s.files} code files · ${s.high_risk} high risk`} />
        <Kpi label="Expected bug fixes" value={s.expected_fixes_6mo} note={`${s.bug_fix_commits.toLocaleString()} historical fix commits mined`} tone="violet" />
      </div>

      {fileTypeEntries.length > 0 && (
        <Card className="flex flex-col gap-3 !bg-panel p-5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="m-0 font-display text-lg">File types scanned ({fileTypeEntries.length})</h2>
            {errType && (
              <button type="button" onClick={() => setErrType('')} className="text-xs text-lime hover:underline">
                Clear filter ({errType})
              </button>
            )}
          </div>
          <div className="flex flex-wrap gap-2">
            {fileTypeEntries.map(([ftype, count]) => {
              const errsForType = s.errors_by_type?.[ftype] ?? 0
              const active = errType === ftype
              return (
                <button
                  key={ftype}
                  type="button"
                  onClick={() => setErrType(active ? '' : ftype)}
                  className={`flex items-center gap-2 rounded-lg border px-3 py-1.5 font-mono text-xs ${
                    active ? 'border-lime bg-lime/15 text-lime' : 'border-line bg-card text-fg-2 hover:border-line-2'
                  }`}
                >
                  <span>{ftype}</span>
                  <span className="text-dim">{count}</span>
                  {errsForType > 0 && <span className="rounded bg-high/20 px-1.5 py-0.5 text-high-2">{errsForType} err</span>}
                </button>
              )
            })}
          </div>
        </Card>
      )}

      <SecurityIntelPanel scanId={scan.id} errors={allErrors} />

      <section id="errors" className="flex flex-col gap-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h2 className="m-0 font-display text-[22px]">
            Detected errors across all files <span className="text-base font-normal text-faint">({filteredErrors.length})</span>
          </h2>
          <div className="flex flex-wrap items-center gap-2">
            {!DEMO && scan && (
              <>
                <a href={apiUrl(`/api/scans/${scan.id}/report.md`)} className="rounded-lg border border-line px-3 py-2 text-sm font-semibold text-fg-2 hover:text-fg">Report (.md)</a>
                <a href={apiUrl(`/api/scans/${scan.id}/report.sarif`)} className="rounded-lg border border-line px-3 py-2 text-sm font-semibold text-fg-2 hover:text-fg" title="For GitHub code scanning and VS Code">SARIF</a>
              </>
            )}
            <input
              value={errQuery}
              onChange={(e) => setErrQuery(e.target.value)}
              placeholder="Filter errors by path, rule, or message"
              className="h-10 rounded-full border border-line-2 bg-transparent px-4 text-sm text-fg outline-none placeholder:text-faint focus:border-lime"
            />
            {(['', 'error', 'warning'] as const).map((sev) => (
              <button
                key={sev || 'all'}
                type="button"
                onClick={() => setErrSeverity(sev)}
                className={`rounded-full px-3.5 py-2 text-sm font-semibold ${errSeverity === sev ? 'bg-fg text-ink' : 'border border-line-2 text-muted'}`}
              >
                {sev ? sev.toUpperCase() : 'All severities'}
              </button>
            ))}
          </div>
        </div>
        {filteredErrors.length === 0 ? (
          <Card className="p-6 text-sm text-dim">
            {allErrors.length === 0 ? 'No syntax, runtime, security, or config errors detected across the scanned files.' : 'No errors match the active filter.'}
          </Card>
        ) : (
          <div className="overflow-x-auto rounded-[18px] border border-line">
            <table className="w-full min-w-[820px] border-separate border-spacing-0 bg-panel text-[14px]">
              <thead>
                <tr className="text-left text-xs font-semibold tracking-[0.08em] text-faint uppercase">
                  {['Severity', 'File & line', 'Type', 'Rule', 'Message'].map((h) => (
                    <th key={h} scope="col" className="border-b border-[#22223a] bg-card px-4 py-3.5">{h}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {filteredErrors.slice(0, 150).map((er, idx) => (
                  <tr key={`${er.file_path}:${er.line}:${er.rule_id}:${idx}`} className="hover:bg-[#16161f] [&:last-child>*]:border-b-0">
                    <td className="border-b border-[#22223a] px-4 py-3">
                      <span className={`rounded-full px-2.5 py-1 text-xs font-semibold uppercase ${
                        er.severity === 'error' ? 'bg-high/15 text-high-2' : er.severity === 'warning' ? 'bg-mid/15 text-mid' : 'bg-violet/15 text-violet-2'
                      }`}>{er.severity}</span>
                    </td>
                    <td className="border-b border-[#22223a] px-4 py-3 font-mono text-xs text-fg">
                      {er.file_path}:{er.line}:{er.column}
                    </td>
                    <td className="border-b border-[#22223a] px-4 py-3 font-mono text-xs text-dim">{er.file_type}</td>
                    <td className="border-b border-[#22223a] px-4 py-3 font-mono text-xs text-lime">{er.rule_id}</td>
                    <td className="border-b border-[#22223a] px-4 py-3 text-fg-2">
                      <div>{er.message}</div>
                      {er.snippet && <code className="mt-1 block truncate font-mono text-xs text-faint">{er.snippet}</code>}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <div className="flex flex-wrap gap-4">
        <Card className="flex min-w-0 flex-[2_1_520px] flex-col gap-4 !bg-panel p-6">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <h2 className="m-0 font-display text-[22px]">Risk by file</h2>
            <div className="flex gap-3.5 text-[13px] text-dim">
              {[['bg-high', 'High'], ['bg-mid', 'Medium'], ['bg-low', 'Low']].map(([c, l]) => (
                <span key={l} className="flex items-center gap-1.5"><span className={`h-2.5 w-2.5 rounded-[3px] ${c}`} />{l}</span>
              ))}
            </div>
          </div>
          <p className="m-0 text-sm text-faint">Tile size = number of functions · colour and % = chance the file's riskiest function needs a bug fix in 6 months</p>
          <div className="flex flex-wrap gap-1.5 font-mono text-[13px]">
            {files.map((f) => {
              const t = riskTone(f.max_probability)
              return (
                <Link key={f.file_path} to={`/scans/${scan.id}/functions/${f.top_function_id}`}
                      style={{ flexGrow: f.functions, flexBasis: `${Math.min(46, 6 + f.functions * 1.4)}%` }}
                      className={`flex min-h-16 flex-col justify-between rounded-[10px] p-3 ${t.bg} ${t.text} hover:brightness-110`}
                      title={`${f.file_path}: ${f.functions} functions, ${f.expected_fixes} expected bug fixes`}>
                  <span className="truncate">{f.file_path.split('/').slice(-2).join('/')}</span>
                  <span className="font-display text-xl font-bold">{pct(f.max_probability, 0)}</span>
                </Link>
              )
            })}
          </div>
        </Card>

        <Card className="flex min-w-0 flex-[1_1_300px] flex-col gap-4 !bg-panel p-6">
          <h2 className="m-0 font-display text-[22px]">Where to look first</h2>
          {bench ? (
            <>
              <p className="m-0 text-[15px] leading-relaxed text-dim">
                In a backtest on {bench.repos} projects, reviewing the riskiest code first until <strong className="text-fg">20% of lines</strong> were read
                caught this share of the bugs fixed in the next 6 months:
              </p>
              <div className="flex items-baseline gap-2.5">
                <span className="font-display text-6xl leading-none font-bold text-lime">{pct(bench.recall_at_20pct_loc, 0)}</span>
                <span className="text-[15px] text-dim">vs {pct(bench.random_recall_at_20pct_loc, 0)} in random order</span>
              </div>
              <div role="img" aria-label={`CodeGhost ${pct(bench.recall_at_20pct_loc, 0)} versus random ${pct(bench.random_recall_at_20pct_loc, 0)}`} className="flex flex-col gap-2.5">
                {[['CodeGhost', bench.recall_at_20pct_loc, 'bg-lime'], ['Random order', bench.random_recall_at_20pct_loc, 'bg-[#6e6e86]']].map(([l, v, c]) => (
                  <div key={l as string} className="flex flex-col gap-1.5">
                    <span className="text-[13px] text-muted">{l}</span>
                    <div className="h-3 rounded-full bg-[#22223a]"><div className={`h-3 rounded-full ${c}`} style={{ width: `${(v as number) * 100}%` }} /></div>
                  </div>
                ))}
              </div>
              <span className="mt-auto text-[13px] text-faint">Risk model v2 · chronological test · {bench.rows.toLocaleString()} function snapshots</span>
            </>
          ) : <p className="text-dim">Benchmark results not found.</p>}
        </Card>
      </div>

      <section id="functions" className="flex flex-col gap-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h2 className="m-0 font-display text-[22px]">Riskiest functions <span className="text-base font-normal text-faint">({funcs.total})</span></h2>
          <div className="flex flex-wrap items-center gap-2">
            <label htmlFor="fsearch" className="sr-only">Search functions</label>
            <input id="fsearch" value={query} onChange={(e) => setQuery(e.target.value)} placeholder="Search function or file"
                   className="h-10 rounded-full border border-line-2 bg-transparent px-4 text-sm text-fg outline-none placeholder:text-faint focus:border-lime" />
            <button type="button" onClick={() => setOnlyHistory(false)} aria-pressed={!onlyHistory}
                    className={`rounded-full px-3.5 py-2 text-sm font-semibold ${!onlyHistory ? 'bg-fg text-ink' : 'border border-line-2 text-muted'}`}>All</button>
            <button type="button" onClick={() => setOnlyHistory(true)} aria-pressed={onlyHistory}
                    className={`rounded-full px-3.5 py-2 text-sm font-semibold ${onlyHistory ? 'bg-fg text-ink' : 'border border-line-2 text-muted'}`}>Bug-fixed before</button>
          </div>
        </div>
        <div className="overflow-x-auto rounded-[18px] border border-line">
          <table className="w-full min-w-[820px] border-separate border-spacing-0 bg-panel text-[15px]">
            <thead>
              <tr className="text-left text-xs font-semibold tracking-[0.08em] text-faint uppercase">
                {[['Risk', '10%'], ['Function', '30%'], ['Why', '36%'], ['Chance (6 mo)', '12%'], ['Past fixes', '12%']].map(([h, w]) => (
                  <th key={h} scope="col" style={{ width: w }} className="border-b border-[#22223a] bg-card px-5 py-4">{h}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {funcs.items.map((f) => (
                <tr key={f.id} className="hover:bg-[#16161f] [&:last-child>*]:border-b-0">
                  <td className="border-b border-[#22223a] px-5 py-3.5"><RiskBadge probability={f.probability} score={f.score} size="sm" /></td>
                  <th scope="row" className="border-b border-[#22223a] px-5 py-3.5 text-left font-medium">
                    <Link to={`/scans/${scan.id}/functions/${f.id}`} className="font-mono text-sm !text-fg hover:!text-lime">{f.function}</Link>
                    <div className="text-[13px] font-normal text-faint">{f.file_path}:{f.start_line}</div>
                  </th>
                  <td className="border-b border-[#22223a] px-5 py-3.5 text-muted">{f.reasons.map((r) => r.label).join(', ') || '–'}</td>
                  <td className="border-b border-[#22223a] px-5 py-3.5">{pct(f.probability)}</td>
                  <td className="border-b border-[#22223a] px-5 py-3.5">{f.past_fixes}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      <HealPanel scanId={scan.id} initial={scan.heal ?? null} />
    </Shell>
  )
}
