import { useEffect, useState } from 'react'
import { DEMO, api, apiUrl, type Heal } from '../api'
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
        {DEMO && <p className="m-0 text-dim">Self-healing runs the project's own test suite, so it needs the live app on your machine: <code className="font-mono text-fg-2">python -m backend.api</code>.</p>}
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
