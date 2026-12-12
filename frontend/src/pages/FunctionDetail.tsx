import { useEffect, useState } from 'react'
import { Link, useParams } from 'react-router-dom'
import { api, type FunctionDetail as Detail, type Scan } from '../api'
import HealPanel from '../components/HealPanel'
import Shell from '../components/Shell'
import { Card, ErrorNote, RiskBadge, Spinner, pct, riskTone } from '../components/ui'

const fmtDate = (epoch: number) => new Date(epoch * 1000).toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' })

export default function FunctionDetail() {
  const { id = '', fid = '0' } = useParams()
  const [scan, setScan] = useState<Scan | null>(null)
  const [fn, setFn] = useState<Detail | null>(null)
  const [error, setError] = useState('')

  useEffect(() => {
    setFn(null)
    Promise.all([api.scan(id), api.functionDetail(id, Number(fid))])
      .then(([s, f]) => { setScan(s); setFn(f) })
      .catch((e) => setError(e.message))
  }, [id, fid])

  if (error) return <Shell><ErrorNote message={error} /></Shell>
  if (!scan || !fn) return <Shell><Spinner label="Loading function" /></Shell>

  const tone = riskTone(fn.probability)
  const fixLines = fn.lines.filter((l) => l.last_changed_by_fix).length
  const maxImpact = Math.max(...fn.reasons.map((r) => r.impact), 0.001)
  const commitUrl = (sha: string) => (fn.repo_url ? `${fn.repo_url}/commit/${sha}` : undefined)
  const fileUrl = fn.repo_url && fn.head_sha ? `${fn.repo_url}/blob/${fn.head_sha}/${fn.file_path}#L${fn.start_line}-L${fn.end_line}` : undefined

  return (
    <Shell scan={scan}>
      <div className="flex flex-wrap items-center gap-3 text-[15px]">
        <Link to={`/scans/${scan.id}`} className="!text-muted hover:!text-fg">← {scan.name}</Link>
        <span className="text-[#3a3a52]">/</span>
        <span className="font-mono text-sm text-fg-2">{fn.file_path}</span>
        {fileUrl && <a href={fileUrl} className="ml-auto rounded-xl border border-line-2 px-4 py-2 text-sm font-semibold !text-fg">View on GitHub</a>}
      </div>

      <div className="flex flex-wrap items-center gap-6">
        <RiskBadge probability={fn.probability} score={fn.score} size="lg" />
        <div className="flex min-w-0 flex-[1_1_400px] flex-col gap-2">
          <h1 className="m-0 font-mono text-4xl font-medium tracking-[-0.02em] break-all">{fn.function}</h1>
          <p className="m-0 text-[17px] leading-relaxed text-muted">
            <strong className={tone.fg}>{pct(fn.probability)}</strong> chance this function needs a bug fix in the next 6 months
            {fn.reasons.length > 0 && <> · mainly: {fn.reasons.map((r) => r.label.toLowerCase()).join(', ')}</>}.
            {fn.past_fixes > 0 && <> It has been bug-fixed {fn.past_fixes} time{fn.past_fixes > 1 ? 's' : ''} before.</>}
          </p>
        </div>
      </div>

      <div className="flex flex-wrap items-start gap-5">
        <section className="min-w-0 flex-[3_1_600px] overflow-hidden rounded-[20px] border border-line bg-[#0e0e16]">
          <div className="flex items-center justify-between border-b border-[#22223a] bg-[#12121b] px-5 py-3.5">
            <span className="font-mono text-[13px] text-dim">{fn.file_path.split('/').pop()} · lines {fn.start_line}–{fn.end_line}</span>
            {fixLines > 0 && (
              <span className="inline-flex items-center gap-2 text-[13px] text-high-2">
                <span className="h-2.5 w-2.5 rounded-[3px] bg-high" />{fixLines} line{fixLines > 1 ? 's' : ''} last changed by a bug fix
              </span>
            )}
          </div>
          <pre className="m-0 max-h-[620px] overflow-auto py-3.5 font-mono text-sm leading-[26px] text-fg-2">
            {fn.lines.map((l) => (
              <div key={l.number} className={`flex gap-4 px-5 ${l.last_changed_by_fix ? 'bg-high/16 shadow-[inset_3px_0_0_#FF5A36]' : ''}`}>
                <span className={`w-10 shrink-0 text-right select-none ${l.last_changed_by_fix ? 'text-high-2' : 'text-[#55556b]'}`}>{l.number}</span>
                <span className="whitespace-pre">{l.text || ' '}</span>
              </div>
            ))}
          </pre>
        </section>

        <aside className="flex min-w-0 flex-[2_1_380px] flex-col gap-5">
          <Card className="flex flex-col gap-4 p-6">
            <h2 className="m-0 font-display text-xl">Why it's risky</h2>
            {fn.reasons.length === 0 && <p className="m-0 text-dim">No single factor stands out: this function looks ordinary for this repository.</p>}
            {fn.reasons.map((r, i) => (
              <div key={r.feature} className="flex flex-col gap-1.5">
                <div className="flex justify-between text-sm"><span>{r.label}</span><span className="text-dim">+{r.impact.toFixed(2)}</span></div>
                <div className="h-2 rounded bg-[#22223a]">
                  <div className={`h-2 rounded ${['bg-high', 'bg-[#ff7a52]', 'bg-mid'][i] ?? 'bg-mid'}`} style={{ width: `${(r.impact / maxImpact) * 100}%` }} />
                </div>
              </div>
            ))}
            <p className="m-0 text-xs text-faint">Each bar is the factor's exact contribution to the model's log-odds for this function.</p>
          </Card>

          <Card className="flex flex-col gap-3 p-6">
            <h2 className="m-0 font-display text-xl">Detected issues in function ({fn.file_errors?.length ?? 0})</h2>
            {(!fn.file_errors || fn.file_errors.length === 0) ? (
              <p className="m-0 text-dim">No static, syntax, or security errors detected inside lines {fn.start_line}–{fn.end_line}.</p>
            ) : (
              fn.file_errors.map((er, i) => (
                <div key={i} className="flex flex-col gap-1 rounded-[12px] border border-high/30 bg-high/8 p-3 text-sm">
                  <span className="font-mono text-xs text-high-2">Line {er.line} · {er.rule_id} ({er.severity})</span>
                  <span className="text-fg">{er.message}</span>
                </div>
              ))
            )}
          </Card>

          <Card className="flex flex-col gap-3 p-6">
            <h2 className="m-0 font-display text-xl">Change history</h2>
            {fn.history.length === 0 && <p className="m-0 text-dim">No recorded changes to this function.</p>}
            {fn.history.slice(0, 6).map((h) => {
              const href = commitUrl(h.sha)
              const body = (
                <>
                  <span className="flex justify-between gap-3 font-mono text-[13px]">
                    <span className={h.is_fix ? 'text-high-2' : 'text-lime'}>{h.sha.slice(0, 7)} · {h.is_fix ? 'bug fix' : 'change'}</span>
                    <span className="text-dim">{fmtDate(h.date)}</span>
                  </span>
                  <span className="text-[15px] text-fg">{h.subject || '(no message)'}</span>
                </>
              )
              return href ? (
                <a key={h.sha} href={href} className="flex flex-col gap-1.5 rounded-[14px] border border-[#26263a] bg-[#0e0e16] p-3.5 hover:border-line-2">{body}</a>
              ) : (
                <div key={h.sha} className="flex flex-col gap-1.5 rounded-[14px] border border-[#26263a] bg-[#0e0e16] p-3.5">{body}</div>
              )
            })}
          </Card>
        </aside>
      </div>

      <HealPanel scanId={scan.id} initial={scan.heal ?? null} focusFunction={fn.function} />
    </Shell>
  )
}
