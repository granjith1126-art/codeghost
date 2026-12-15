import { useEffect, useState } from 'react'
import { api, DEMO, type FileError, type InvestigationReport, type RepairPreviewReport, type RepoIntel, type SecurityIntel } from '../api'
import { Card } from './ui'

type Props = {
  scanId: string
  errors: FileError[]
}

export default function SecurityIntelPanel({ scanId, errors }: Props) {
  const [intel, setIntel] = useState<RepoIntel | null>(null)
  const [secIntel, setSecIntel] = useState<SecurityIntel | null>(null)
  const [loading, setLoading] = useState(false)
  const [errMsg, setErrMsg] = useState('')
  const [invReport, setInvReport] = useState<InvestigationReport | null>(null)
  const [repReport, setRepReport] = useState<RepairPreviewReport | null>(null)
  const [busyAction, setBusyAction] = useState('')

  useEffect(() => {
    if (DEMO) return
    let alive = true
    setLoading(true)
    Promise.allSettled([api.intel(scanId), api.securityIntel(scanId)])
      .then(([ri, si]) => {
        if (!alive) return
        if (ri.status === 'fulfilled') setIntel(ri.value)
        if (si.status === 'fulfilled') setSecIntel(si.value)
        if (ri.status === 'rejected' && si.status === 'rejected') {
          setErrMsg('Repository intelligence unavailable for this scan snapshot.')
        }
      })
      .finally(() => { if (alive) setLoading(false) })
    return () => { alive = false }
  }, [scanId])

  if (DEMO) return null

  const runInvestigate = async (er: FileError) => {
    setBusyAction(`${er.file_path}:${er.line}:inv`)
    setRepReport(null)
    try {
      const r = await api.investigateFinding(scanId, {
        file_path: er.file_path, line: er.line, rule_id: er.rule_id, severity: er.severity, message: er.message,
      })
      setInvReport(r)
    } catch (e) {
      setErrMsg(e instanceof Error ? e.message : 'Investigation failed')
    } finally {
      setBusyAction('')
    }
  }

  const runRepairPreview = async (er: FileError) => {
    setBusyAction(`${er.file_path}:${er.line}:rep`)
    setInvReport(null)
    try {
      const r = await api.repairPreview(scanId, {
        file_path: er.file_path, line: er.line, rule_id: er.rule_id, severity: er.severity, message: er.message,
      })
      setRepReport(r)
    } catch (e) {
      setErrMsg(e instanceof Error ? e.message : 'Repair preview failed')
    } finally {
      setBusyAction('')
    }
  }

  return (
    <section id="security-intel" className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="m-0 font-display text-[22px]">Security Intelligence &amp; Data-Flow Explorer</h2>
        {loading && <span className="font-mono text-xs text-lime">Building architecture &amp; taint profile...</span>}
      </div>

      {errMsg && <Card className="border-mid/40 p-4 text-sm text-mid">{errMsg}</Card>}

      {intel && (
        <div className="grid grid-cols-[repeat(auto-fit,minmax(260px,1fr))] gap-4">
          <Card className="flex flex-col gap-2 !bg-panel p-5">
            <div className="text-xs font-semibold tracking-wider text-faint uppercase">Languages &amp; Support Tiers</div>
            <div className="flex flex-col gap-1.5 font-mono text-xs">
              {intel.languages.slice(0, 6).map((l) => (
                <div key={l.language} className="flex items-center justify-between gap-2">
                  <span className="text-fg">{l.language} ({l.files})</span>
                  <span className="rounded bg-card px-2 py-0.5 text-faint">{l.support_tier}</span>
                </div>
              ))}
            </div>
          </Card>

          <Card className="flex flex-col gap-2 !bg-panel p-5">
            <div className="text-xs font-semibold tracking-wider text-faint uppercase">Attack Surface &amp; Boundaries</div>
            <div className="grid grid-cols-2 gap-2 text-xs text-fg-2">
              <div>Frameworks: <b className="text-fg">{intel.frameworks.length}</b></div>
              <div>Dependencies: <b className="text-fg">{intel.dependencies.length}</b></div>
              <div>Entry points: <b className="text-fg">{intel.entry_points.length}</b></div>
              <div>Auth guards: <b className="text-fg">{intel.auth_boundaries.length}</b></div>
              <div>Trust boundaries: <b className="text-fg">{intel.trust_boundaries.length}</b></div>
              <div>Infra assets: <b className="text-fg">{intel.infra_assets.length}</b></div>
            </div>
            {intel.frameworks.length > 0 && (
              <div className="mt-1 flex flex-wrap gap-1.5">
                {intel.frameworks.slice(0, 8).map((fw) => (
                  <span key={`${fw.framework}-${fw.line}`} className="rounded border border-line bg-card px-2 py-0.5 font-mono text-[11px] text-lime">
                    {fw.framework}
                  </span>
                ))}
              </div>
            )}
          </Card>
        </div>
      )}

      {secIntel && (secIntel.dataflow_findings.length > 0 || secIntel.cross_language_flows.length > 0) && (
        <Card className="flex flex-col gap-3 !bg-panel p-5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="m-0 font-display text-lg">
              Interprocedural &amp; Cross-Language Source-to-Sink Paths ({secIntel.dataflow_findings.length + secIntel.cross_language_flows.length})
            </h3>
            <span className="font-mono text-xs text-dim">
              {secIntel.modules_indexed} AST/CFG modules · {secIntel.functions_indexed} functions · {secIntel.cross_language_flows.length} frontend→backend links
            </span>
          </div>

          {secIntel.cross_language_flows.slice(0, 8).map((cf) => (
            <div key={cf.flow_id} className="rounded-xl border border-line bg-card p-3 text-xs">
              <div className="flex flex-wrap items-center gap-2 font-mono">
                <span className="rounded bg-high/20 px-2 py-0.5 text-high-2">{cf.cwe}</span>
                <span className="text-lime">{cf.http_method} {cf.endpoint}</span>
                <span className="text-dim">{cf.frontend_file}:{cf.frontend_line} → {cf.sink_file}:{cf.sink_line}</span>
              </div>
              <div className="mt-1.5 text-fg-2">{cf.summary}</div>
            </div>
          ))}

          {secIntel.dataflow_findings.slice(0, 8).map((df, i) => (
            <div key={`${df.file_path}:${df.line}:${i}`} className="rounded-xl border border-line bg-card p-3 text-xs">
              <div className="flex flex-wrap items-center gap-2 font-mono">
                <span className="rounded bg-mid/20 px-2 py-0.5 text-mid">{df.cwe}</span>
                <span className="text-fg">{df.file_path}:{df.line}</span>
                <span className="text-faint">in {df.function_name} · conf {(df.confidence * 100).toFixed(0)}%</span>
              </div>
              <div className="mt-1 text-fg-2">{df.message}</div>
              {df.path_steps.length > 0 && (
                <div className="mt-1.5 truncate font-mono text-[11px] text-dim">{df.path_steps.join(' → ')}</div>
              )}
            </div>
          ))}
        </Card>
      )}

      {errors.length > 0 && (
        <Card className="flex flex-col gap-3 !bg-panel p-5">
          <div className="text-xs font-semibold tracking-wider text-faint uppercase">
            Quick Evidence Investigation &amp; Sandboxed Patch Verification
          </div>
          <div className="flex flex-wrap gap-2">
            {errors.slice(0, 6).map((er, i) => (
              <div key={`${er.file_path}:${er.line}:${i}`} className="flex items-center gap-1.5 rounded-lg border border-line bg-card px-2.5 py-1.5 text-xs">
                <span className="font-mono text-fg-2">{er.rule_id}</span>
                <span className="font-mono text-faint">{er.file_path.split('/').pop()}:{er.line}</span>
                <button
                  type="button"
                  disabled={!!busyAction}
                  onClick={() => runInvestigate(er)}
                  className="rounded border border-line-2 px-2 py-0.5 text-[11px] text-lime hover:bg-lime/10"
                >
                  Investigate
                </button>
                <button
                  type="button"
                  disabled={!!busyAction}
                  onClick={() => runRepairPreview(er)}
                  className="rounded border border-line-2 px-2 py-0.5 text-[11px] text-violet-2 hover:bg-violet/10"
                >
                  Verify Fix
                </button>
              </div>
            ))}
          </div>

          {invReport && (
            <div className="rounded-xl border border-line bg-card p-4 text-xs">
              <div className="flex flex-wrap items-center gap-2 font-mono">
                <span className="rounded bg-lime/15 px-2 py-0.5 text-lime">{invReport.status}</span>
                <span className="text-fg">{invReport.cwe} · confidence {(invReport.confidence * 100).toFixed(0)}% ({invReport.confidence_band})</span>
                <span className="text-faint">FP likelihood {(invReport.fp_likelihood * 100).toFixed(0)}%</span>
              </div>
              <p className="mt-2 text-fg-2"><b>Root cause:</b> {invReport.root_cause}</p>
              <p className="mt-1 text-fg-2"><b>Remediation:</b> {invReport.remediation_strategy}</p>
              {invReport.evidence.code_snippet && (
                <pre className="mt-2 overflow-x-auto rounded bg-ink p-2.5 font-mono text-[11px] text-fg-2">{invReport.evidence.code_snippet}</pre>
              )}
            </div>
          )}

          {repReport && (
            <div className="rounded-xl border border-line bg-card p-4 text-xs">
              <div className="flex flex-wrap items-center gap-2 font-mono">
                <span className="rounded bg-violet/20 px-2 py-0.5 text-violet-2">{repReport.status}</span>
                <span className="text-fg">{repReport.file_path}:{repReport.line}</span>
                {repReport.winning_candidate && (
                  <span className="text-lime">Verifier: {repReport.winning_candidate.verification.verdict}</span>
                )}
              </div>
              <p className="mt-2 text-fg-2">{repReport.notes}</p>
              {repReport.patch_diff && (
                <pre className="mt-2 overflow-x-auto rounded bg-ink p-2.5 font-mono text-[11px] text-lime">{repReport.patch_diff}</pre>
              )}
            </div>
          )}
        </Card>
      )}
    </section>
  )
}
