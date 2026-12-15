import { useEffect, useState } from 'react'
import { DEMO, api, apiUrl, type Fix, type Heal, type OpenFinding } from '../api'
import Diff from './Diff'
import { ErrorNote, Spinner } from './ui'

const OUTCOME: Record<string, string> = {
  accepted: 'text-lime', manual_review: 'text-mid', still_failing: 'text-mid', regression: 'text-high-2', invalid_answer: 'text-faint',
}

export default function HealPanel({ scanId, initial, focusFunction }: { scanId: string; initial: Heal | null; focusFunction?: string }) {
  const [heal, setHeal] = useState<Heal | null>(initial)
  const [error, setError] = useState('')

  useEffect(() => {
    if (heal?.status !== 'running') return
    const t = window.setInterval(() => api.heal(scanId).then(setHeal).catch(() => {}), 1500)
    return () => window.clearInterval(t)
  }, [heal?.status, scanId])

  async function start() {
    setError('')
    try { setHeal(await api.startHeal(scanId)) } catch (e) { setError((e as Error).message) }
  }

  const [fixes, setFixes] = useState<Fix[]>([])
  const [picked, setPicked] = useState<Set<number>>(new Set())
  const [skipped, setSkipped] = useState<number[]>([])
  const [open, setOpen] = useState<OpenFinding[]>([])
  const [busy, setBusy] = useState('')
  const [notes, setNotes] = useState<Record<string, string>>({})
  const [names, setNames] = useState<Record<string, string>>({})
  const done = heal && !['running', 'not_started', 'error'].includes(heal.status)

  useEffect(() => {
    if (!done || DEMO) return
    api.fixes(scanId).then(({ fixes, open }) => {
      setFixes(fixes)
      setOpen(open ?? [])
      setPicked(new Set(fixes.filter((f) => !f.proposed && f.confidence >= 0.5).map((f) => f.id)))
    }).catch(() => {})
  }, [done, heal?.summary, scanId])

  useEffect(() => {
    if (fixes.length === 0) return
    api.preview(scanId, [...picked]).then((p) => setSkipped(p.skipped)).catch(() => {})
  }, [picked, fixes, scanId])

  const keyOf = (o: OpenFinding) => `${o.file_path}:${o.line}:${o.rule_id}`

  async function propose(o: OpenFinding) {
    const key = keyOf(o)
    setBusy(key)
    setNotes((n) => ({ ...n, [key]: '' }))
    try {
      const r = await api.propose(scanId, { file_path: o.file_path, line: o.line, rule_id: o.rule_id, env: names[key]?.trim() || undefined })
      if (r.has_edit && r.fix) {
        const fix = r.fix
        setFixes((fs) => [...fs.filter((f) => f.id !== fix.id), fix])
        setNotes((n) => ({ ...n, [key]: 'A fix is proposed below. Tick it to approve it.' }))
      } else {
        setNotes((n) => ({ ...n, [key]: `No safe edit could be verified. ${r.guidance}` }))
      }
    } catch (e) {
      setNotes((n) => ({ ...n, [key]: (e as Error).message }))
    } finally {
      setBusy('')
    }
  }

  const toggle = (id: number) => setPicked((p) => { const n = new Set(p); n.has(id) ? n.delete(id) : n.add(id); return n })
  const idsQuery = [...picked].sort((a, b) => a - b).join(',')

  const attempts = (heal?.attempts ?? []).filter((a) => !focusFunction || a.function === focusFunction)
  return (
    <section id="heal" className="overflow-hidden rounded-[20px] border border-[#2e2e50] bg-panel">
      <div className="flex flex-wrap items-center justify-between gap-4 border-b border-[#22223a] px-6 py-5">
        <div className="flex flex-col gap-1.5">
          <h2 className="m-0 font-display text-[22px]">Self-healing</h2>
          <span className="text-sm text-dim">
            Runs the project's tests, repairs failures with rules and the built-in local model, and keeps a patch only if
            the failing test passes and nothing else breaks.
          </span>
        </div>
        <button type="button" onClick={start} disabled={DEMO || heal?.status === 'running'}
                className="h-11 rounded-xl bg-lime px-5 text-sm font-bold text-ink hover:bg-lime-2 disabled:opacity-60">
          {heal && heal.status !== 'not_started' ? 'Run again' : 'Run tests & heal'}
        </button>
      </div>
      <div className="flex flex-col gap-4 px-6 py-5">
        {error && <ErrorNote message={error} />}
        {DEMO && <p className="m-0 text-dim">Self-healing runs the project's own test suite, so it needs the live app on your machine: <code className="font-mono text-fg-2">python -m codeghost_core.api</code>.</p>}
        {!DEMO && (!heal || heal.status === 'not_started') ? <p className="m-0 text-dim">Not run yet.</p> : null}
        {heal?.status === 'running' && <Spinner label={heal.message ?? 'Healing…'} />}
        {heal?.status === 'error' && <ErrorNote message={heal.message ?? 'Healing failed'} />}
        {heal && !['running', 'not_started', 'error'].includes(heal.status) && (
          <>
            <div className="flex flex-wrap items-center gap-3">
              <span className={`rounded-full px-3.5 py-1.5 text-sm font-semibold ${heal.status === 'healed' || heal.status === 'already_passing' ? 'bg-lime/12 text-lime' : 'bg-mid/12 text-mid'}`}>
                {heal.summary ?? heal.status}
              </span>
              <span className="text-sm text-faint">{heal.model ? `Model: ${heal.model}` : 'Model weights not installed: rule-based fixes only'}</span>
            </div>
            {heal.findings_total ? (
              <p className="m-0 text-sm text-dim">
                {heal.findings_fixed ?? 0} of {heal.findings_total} detected errors fixed
                {heal.compile_checked ? ', each Java patch checked with the compiler' : ''}.
                {' '}Items marked "manual review" (for example risky dependency upgrades) need a human decision.
              </p>
            ) : null}
            {heal.build_error ? (
              <details className="rounded-xl border border-line bg-ink-2 px-4 py-3 text-sm text-dim">
                <summary className="cursor-pointer font-semibold text-mid">The project's own build failed: show the log</summary>
                <pre className="mt-3 max-h-64 overflow-auto whitespace-pre-wrap font-mono text-xs text-fg-2">{heal.build_error}</pre>
              </details>
            ) : null}
            {attempts.length > 0 && (
              <ol className="m-0 flex list-none flex-col gap-2 p-0 text-sm">
                {attempts.map((a) => (
                  <li key={a.number} className="flex flex-wrap gap-x-3 rounded-lg bg-card px-3 py-2">
                    <span className="font-mono text-faint">#{a.number}</span>
                    <span className="font-mono text-fg-2">{a.function ?? a.file_path}</span>
                    <span className="text-faint">{a.source} · {a.target_test.split('::').pop()}</span>
                    <span className={`ml-auto font-semibold ${OUTCOME[a.outcome] ?? 'text-high-2'}`}>{a.outcome.replace('_', ' ')}</span>
                  </li>
                ))}
              </ol>
            )}
            {fixes.length > 0 && (
              <div className="flex flex-col gap-3 rounded-xl border border-line bg-card px-4 py-4">
                <div className="flex flex-wrap items-center gap-3">
                  <h3 className="m-0 font-display text-lg">Review each fix</h3>
                  <span className="text-sm text-dim">{picked.size} of {fixes.length} selected</span>
                  <button type="button" onClick={() => setPicked(new Set(fixes.map((f) => f.id)))} className="text-sm text-fg-2 underline">Select all</button>
                  <button type="button" onClick={() => setPicked(new Set())} className="text-sm text-fg-2 underline">Select none</button>
                </div>
                <ul className="m-0 flex list-none flex-col gap-2 p-0">
                  {fixes.map((f) => (
                    <li key={f.id} className="rounded-lg border border-line bg-ink-2 px-3 py-2">
                      <label className="flex flex-wrap items-center gap-x-3 gap-y-1 text-sm">
                        <input type="checkbox" checked={picked.has(f.id)} onChange={() => toggle(f.id)} />
                        <span className="font-mono text-fg-2">{f.file_path}:{f.line}</span>
                        <span className="font-semibold">{f.rule_id}</span>
                        {f.proposed && <span className="rounded-full bg-mid/12 px-2 py-0.5 text-xs font-semibold text-mid">proposed: tick to approve</span>}
                        <span className="text-faint">{f.source}</span>
                        <span className={`ml-auto font-semibold ${f.confidence >= 0.8 ? 'text-lime' : f.confidence >= 0.5 ? 'text-mid' : 'text-high-2'}`}>
                          {Math.round(f.confidence * 100)}% confident
                        </span>
                      </label>
                      {f.explanation && <p className="m-0 mt-1 text-sm text-dim">{f.explanation}</p>}
                      {skipped.includes(f.id) && (
                        <p className="m-0 mt-1 text-sm text-high-2">Cannot be applied without a fix you left out; it will be skipped.</p>
                      )}
                      <details className="mt-2">
                        <summary className="cursor-pointer text-sm text-fg-2">Show change</summary>
                        <div className="mt-2 overflow-hidden rounded-lg border border-line"><Diff text={f.diff} /></div>
                      </details>
                    </li>
                  ))}
                </ul>
                <div className="flex flex-wrap items-center gap-3 text-sm">
                  <a href={apiUrl(`/api/scans/${scanId}/heal/download?ids=${idsQuery}`)} className="rounded-lg bg-lime px-3.5 py-2 font-bold text-ink hover:bg-lime-2">Download selected (.zip)</a>
                  <a href={apiUrl(`/api/scans/${scanId}/heal/patch?ids=${idsQuery}`)} className="rounded-lg border border-line px-3.5 py-2 font-semibold text-fg-2 hover:text-fg">Download selected patch</a>
                </div>
              </div>
            )}
            {open.length > 0 && (
              <div className="flex flex-col gap-3 rounded-xl border border-line bg-card px-4 py-4">
                <h3 className="m-0 font-display text-lg">Needs your decision ({open.length})</h3>
                <p className="m-0 text-sm text-dim">
                  These findings have no safe automatic fix. Ask for a proposed fix: it is checked the same way as the others,
                  but only applied if you tick it in the list above.
                </p>
                <ul className="m-0 flex list-none flex-col gap-2 p-0">
                  {open.slice(0, 100).map((o) => {
                    const key = keyOf(o)
                    const packed = o.file_path.includes('!/')
                    const secret = o.rule_id.startsWith('SECRET_') && !packed
                    return (
                      <li key={key} className="rounded-lg border border-line bg-ink-2 px-3 py-2">
                        <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-sm">
                          <span className="font-mono text-fg-2">{o.file_path}:{o.line}</span>
                          <span className="font-semibold">{o.rule_id}</span>
                          {!packed && (
                            <button type="button" disabled={DEMO || busy === key} onClick={() => propose(o)}
                                    className="ml-auto rounded-lg border border-line px-3 py-1 font-semibold text-fg-2 hover:text-fg disabled:opacity-60">
                              {busy === key ? 'Working…' : 'Propose a fix'}
                            </button>
                          )}
                        </div>
                        <p className="m-0 mt-1 text-sm text-dim">{o.message}</p>
                        <p className="m-0 mt-1 text-sm text-fg-2">{o.guidance}</p>
                        {secret && (
                          <input value={names[key] ?? ''} onChange={(e) => setNames((n) => ({ ...n, [key]: e.target.value }))}
                                 placeholder="Environment variable name (optional)" aria-label="Environment variable name"
                                 className="mt-2 w-full max-w-xs rounded-lg border border-line bg-ink px-3 py-1.5 font-mono text-sm" />
                        )}
                        {notes[key] && <p className="m-0 mt-1 text-sm text-mid">{notes[key]}</p>}
                      </li>
                    )
                  })}
                </ul>
                {open.length > 100 && <p className="m-0 text-sm text-faint">Showing the first 100. The full list is in the report.</p>}
              </div>
            )}
            {heal.diff && !DEMO && heal.files_changed != null ? (
              <div className="flex flex-wrap items-center gap-3 rounded-xl border border-line bg-card px-4 py-3 text-sm">
                <span className="text-fg-2">{heal.files_changed ?? 'Some'} file(s) corrected. Put the fixes in your own repository:</span>
                <a href={apiUrl(`/api/scans/${scanId}/heal/download`)} className="rounded-lg bg-lime px-3.5 py-2 font-bold text-ink hover:bg-lime-2">Download corrected repo (.zip)</a>
                <a href={apiUrl(`/api/scans/${scanId}/heal/patch`)} className="rounded-lg border border-line px-3.5 py-2 font-semibold text-fg-2 hover:text-fg">Download patch</a>
                <span className="basis-full text-xs text-faint">
                  Unzip over your project, or run <code className="font-mono">git apply codeghost-fixes.patch</code> in your checkout, review the diff, then commit and push.
                </span>
              </div>
            ) : heal.diff && !DEMO ? (
              <p className="m-0 text-sm text-dim">This fix was made by an older version, so its download is not available. Run healing again to get the corrected-repo download.</p>
            ) : null}
            {heal.diff ? (
              <div className="overflow-hidden rounded-xl border border-line bg-ink-2"><Diff text={heal.diff} /></div>
            ) : heal.status !== 'already_passing' && <p className="m-0 text-dim">No verified fix yet.</p>}
            {heal.remaining_failures && heal.remaining_failures.length > 0 && (
              <p className="m-0 text-sm text-dim">Still failing: <span className="font-mono">{heal.remaining_failures.slice(0, 5).join(', ')}</span></p>
            )}
          </>
        )}
      </div>
    </section>
  )
}
