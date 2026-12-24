export type Reason = { feature: string; label: string; impact: number }

export type FunctionRisk = {
  id: number
  function: string
  file_path: string
  language?: string
  start_line: number
  end_line: number
  lines_of_code: number
  probability: number
  score: number
  reasons: Reason[]
  past_fixes: number
  scoring_mode?: string
}

export type FileError = {
  file_path: string
  file_type: string
  line: number
  column: number
  severity: 'error' | 'warning' | 'info' | string
  category: string
  rule_id: string
  message: string
  snippet?: string
}

export type FileInventory = {
  file_path: string
  file_type: string
  size_bytes: number
  line_count: number | null
  status: string
  error_count: number
  warning_count: number
  functions_count: number
}

export type FileRisk = {
  file_path: string
  functions: number
  max_score: number
  max_probability: number
  expected_fixes: number
  error_count?: number
  language?: string
  top_function_id: number
}

export type Benchmark = {
  recall_at_20pct_loc: number
  random_recall_at_20pct_loc: number
  roc_auc: number
  repos: number
  rows: number
}

export type ScanStatus = 'queued' | 'cloning' | 'mining' | 'scoring' | 'done' | 'failed'

export type HealAttempt = {
  number: number
  source: string
  target_test: string
  file_path: string | null
  function: string | null
  diff: string
  outcome: string
  failed_after: string[]
}

export type Heal = {
  status: 'not_started' | 'running' | 'healed' | 'partially_healed' | 'not_healed' | 'already_passing' | 'environment_blocked' | 'error'
  message?: string
  model?: string | null
  summary?: string
  initial_failures?: string[]
  remaining_failures?: string[]
  attempts?: HealAttempt[]
  diff?: string
  findings_total?: number
  findings_fixed?: number
  compile_checked?: boolean
  build_error?: string
  files_changed?: number
}

export type Fix = {
  id: number
  file_path: string
  line: number
  rule_id: string
  source: string
  confidence: number
  explanation: string
  diff: string
  proposed?: boolean
}

export type OpenFinding = {
  file_path: string
  line: number
  rule_id: string
  severity: string
  message: string
  snippet: string
  guidance: string
}

export type ProposeResult = {
  has_edit: boolean
  outcome: string
  guidance: string
  asks_name: boolean
  model: string | null
  fix: Fix | null
}

export type Preview = { files_changed: number; skipped: number[]; diff: string }

export type HistoryRow = {
  id: string
  created_at: number
  head_sha: string | null
  errors: number
  warnings: number
  files: number | null
  new: number | null
  resolved: number | null
  healed: number | null
}
export type HistoryGroup = { name: string; repo_url: string; scans: HistoryRow[] }

export type Scan = {
  id: string
  repo_url: string
  name: string
  status: ScanStatus
  progress: number
  message: string
  created_at: number
  finished_at: number | null
  head_sha: string | null
  summary: {
    functions: number
    files: number
    total_files_scanned?: number
    file_types?: Record<string, number>
    errors_total?: number
    warnings_total?: number
    errors_by_type?: Record<string, number>
    high_risk: number
    high_risk_threshold: number
    bug_fix_commits: number
    commits_mined: number
    expected_fixes_6mo: number
    benchmark: Benchmark | Record<string, never>
  } | Record<string, never>
  files?: FileRisk[]
  file_types?: Record<string, number>
  file_errors?: FileError[]
  all_files?: FileInventory[]
  heal?: Heal | null
}

export type FunctionDetail = FunctionRisk & {
  lines: { number: number; text: string; last_commit: string | null; last_changed_by_fix: boolean }[]
  history: { sha: string; date: number; is_fix: boolean; lines: number; subject: string }[]
  file_errors?: FileError[]
  repo_url: string | null
  head_sha: string | null
}

export type RepoIntel = {
  repo_name: string
  files_total: number
  files_excluded_generated: number
  languages: { language: string; files: number; lines: number; support_tier: string; sample_files: string[] }[]
  frameworks: { framework: string; language: string; category: string; evidence_file: string; line: number; evidence: string }[]
  dependencies: { ecosystem: string; name: string; version_spec: string; source_file: string; line: number; manifest_kind: string }[]
  entry_points: { kind: string; name: string; file_path: string; line: number; method: string; route_or_target: string; framework: string; auth_protected: boolean | null }[]
  auth_boundaries: { mechanism: string; file_path: string; line: number; scope: string; evidence: string }[]
  trust_boundaries: { boundary_type: string; source_file: string; source_line: number; sink_file: string; sink_line: number; summary: string }[]
  infra_assets: { kind: string; file_path: string; details: string }[]
  dependency_graph_summary: Record<string, number>
}

export type SecurityIntel = {
  modules_indexed: number
  functions_indexed: number
  frontend_api_calls: number
  backend_entry_points: number
  dataflow_findings: {
    rule_id: string
    cwe: string
    category: string
    severity: string
    file_path: string
    line: number
    function_name: string
    source_line: number
    source_expr: string
    sink_expr: string
    message: string
    confidence: number
    path_steps: string[]
  }[]
  cross_language_flows: {
    flow_id: string
    frontend_file: string
    frontend_line: number
    http_method: string
    endpoint: string
    backend_file: string
    backend_handler: string
    backend_line: number
    sink_category: string
    cwe: string
    severity: string
    sink_file: string
    sink_line: number
    path_steps: string[]
    summary: string
    confidence: number
  }[]
  category_counts: Record<string, number>
}

export type FindingQuery = { file_path: string; line: number; rule_id: string; severity?: string; message?: string }

export type InvestigationReport = {
  finding_id: string
  rule_id: string
  cwe: string
  severity: string
  file_path: string
  line: number
  status: string
  root_cause: string
  exploitability: string
  missing_validation: string
  remediation_strategy: string
  fp_likelihood: number
  confidence: number
  confidence_band: string
  evidence: {
    code_snippet: string
    function_name: string
    cfg_reachable: boolean | null
    active_guards: string[]
    sanitizers_detected: string[]
    source_to_sink_path: string[]
    entry_points_in_file: string[]
    auth_boundaries_in_file: string[]
  }
}

export type RepairPreviewReport = {
  finding_id: string
  rule_id: string
  file_path: string
  line: number
  status: string
  requires_human_approval: boolean
  verification_state: 'verified' | 'partially_verified' | 'unverified'
  original_untouched: boolean
  patch_diff: string
  notes: string
  winning_candidate?: {
    source: string
    is_ai_generated: boolean
    suggestion_only: boolean
    verification: { approved: boolean; verdict: string; reasons: string[] }
  } | null
}

// Set VITE_API_BASE=https://api.example.com at build time when the backend is hosted separately from the frontend.
export const API_BASE: string = ((import.meta.env.VITE_API_BASE as string | undefined) ?? '').replace(/\/$/, '')
export const apiUrl = (path: string): string => API_BASE + path

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(apiUrl(path), { headers: { 'Content-Type': 'application/json' }, ...init })
  if (!res.ok) {
    let detail = res.statusText
    try { detail = (await res.json()).detail ?? detail } catch { /* not json */ }
    throw new Error(detail)
  }
  return res.json() as Promise<T>
}

// ---------------------------------------------------------------------------
// Demo mode (npm run build:demo): the same UI reading a snapshot of real scan
// results from ./data.json instead of the live API. Scanning new repos and
// self-healing need the live server, so those calls explain that instead.
export const DEMO = import.meta.env.VITE_DEMO === '1'

type DemoData = {
  scans: Scan[]
  scan: Record<string, Scan>
  functions: Record<string, FunctionRisk[]>
  details: Record<string, FunctionDetail>
}
let demoData: Promise<DemoData> | null = null
const demo = (): Promise<DemoData> => (demoData ??= fetch('./data.json').then((r) => r.json() as Promise<DemoData>))
const LIVE_ONLY = 'This in-chat demo shows real results for the repositories listed below. Run CodeGhost locally (python -m codeghost_core.api) to scan any repository.'

const demoApi = {
  startScan: async (repo_url: string): Promise<Scan> => {
    const d = await demo()
    const name = repo_url.replace(/^https:\/\/github\.com\//, '').replace(/\.git$|\/$/g, '').toLowerCase()
    const hit = d.scans.find((s) => s.name.toLowerCase() === name)
    if (!hit) throw new Error(LIVE_ONLY)
    return hit
  },
  scans: async () => (await demo()).scans,
  scan: async (id: string) => {
    const s = (await demo()).scan[id]
    if (!s) throw new Error('Scan not found in this demo')
    return s
  },
  functions: async (id: string, params: { q?: string; limit?: number; has_history?: boolean } = {}) => {
    let items = (await demo()).functions[id] ?? []
    if (params.q) {
      const q = params.q.toLowerCase()
      items = items.filter((f) => f.function.toLowerCase().includes(q) || f.file_path.toLowerCase().includes(q))
    }
    if (params.has_history) items = items.filter((f) => f.past_fixes > 0)
    return { total: items.length, items: items.slice(0, params.limit ?? 50) }
  },
  functionDetail: async (id: string, fid: number) => {
    const f = (await demo()).details[`${id}/${fid}`]
    if (!f) throw new Error('This demo includes full details for the 40 riskiest functions of each repository. Run CodeGhost locally for every function.')
    return f
  },
  startHeal: async (): Promise<Heal> => { throw new Error('Self-healing runs the project\'s test suite, so it needs the live app: python -m codeghost_core.api') },
  heal: async (): Promise<Heal> => ({ status: 'not_started' }),
  fixes: async (): Promise<{ fixes: Fix[]; open: OpenFinding[] }> => ({ fixes: [], open: [] }),
  propose: async (): Promise<ProposeResult> => ({ has_edit: false, outcome: 'no_fix', guidance: '', asks_name: false, model: null, fix: null }),
  preview: async (): Promise<Preview> => ({ files_changed: 0, skipped: [], diff: '' }),
  history: async (): Promise<HistoryGroup[]> => [],
  intel: async (): Promise<RepoIntel> => ({
    repo_name: 'demo', files_total: 0, files_excluded_generated: 0,
    languages: [], frameworks: [], dependencies: [], entry_points: [],
    auth_boundaries: [], trust_boundaries: [], infra_assets: [], dependency_graph_summary: {},
  }),
  securityIntel: async (): Promise<SecurityIntel> => ({
    modules_indexed: 0, functions_indexed: 0, frontend_api_calls: 0, backend_entry_points: 0,
    dataflow_findings: [], cross_language_flows: [], category_counts: {},
  }),
  investigateFinding: async (): Promise<InvestigationReport> => { throw new Error(LIVE_ONLY) },
  repairPreview: async (): Promise<RepairPreviewReport> => { throw new Error(LIVE_ONLY) },
  errors: async (): Promise<{ total: number; items: FileError[] }> => ({ total: 0, items: [] }),
  allFiles: async (): Promise<{ total: number; items: FileInventory[] }> => ({ total: 0, items: [] }),
}

const liveApi = {
  startScan: (repo_url: string) => request<Scan>('/api/scans', { method: 'POST', body: JSON.stringify({ repo_url }) }),
  scans: () => request<Scan[]>('/api/scans'),
  scan: (id: string) => request<Scan>(`/api/scans/${id}`),
  functions: (id: string, params: { q?: string; limit?: number; has_history?: boolean } = {}) => {
    const qs = new URLSearchParams()
    if (params.q) qs.set('q', params.q)
    qs.set('limit', String(params.limit ?? 50))
    if (params.has_history) qs.set('has_history', 'true')
    return request<{ total: number; items: FunctionRisk[] }>(`/api/scans/${id}/functions?${qs}`)
  },
  functionDetail: (id: string, fid: number) => request<FunctionDetail>(`/api/scans/${id}/functions/${fid}`),
  startHeal: (id: string) => request<Heal>(`/api/scans/${id}/heal`, { method: 'POST' }),
  heal: (id: string) => request<Heal>(`/api/scans/${id}/heal`),
  fixes: (id: string) => request<{ fixes: Fix[]; open: OpenFinding[] }>(`/api/scans/${id}/heal/fixes`),
  propose: (id: string, body: { file_path: string; line: number; rule_id: string; env?: string }) =>
    request<ProposeResult>(`/api/scans/${id}/heal/propose`, { method: 'POST', body: JSON.stringify(body) }),
  preview: (id: string, ids: number[]) =>
    request<Preview>(`/api/scans/${id}/heal/preview`, { method: 'POST', body: JSON.stringify({ ids }) }),
  history: () => request<HistoryGroup[]>('/api/history'),
  intel: (id: string) => request<RepoIntel>(`/api/scans/${id}/intel`),
  securityIntel: (id: string) => request<SecurityIntel>(`/api/scans/${id}/security-intelligence`),
  investigateFinding: (id: string, body: FindingQuery) =>
    request<InvestigationReport>(`/api/scans/${id}/investigate`, { method: 'POST', body: JSON.stringify(body) }),
  repairPreview: (id: string, body: FindingQuery) =>
    request<RepairPreviewReport>(`/api/scans/${id}/repair-preview`, { method: 'POST', body: JSON.stringify(body) }),
  errors: (id: string, params: { severity?: string; file_type?: string; q?: string; limit?: number } = {}) => {
    const qs = new URLSearchParams()
    if (params.severity) qs.set('severity', params.severity)
    if (params.file_type) qs.set('file_type', params.file_type)
    if (params.q) qs.set('q', params.q)
    qs.set('limit', String(params.limit ?? 200))
    return request<{ total: number; items: FileError[] }>(`/api/scans/${id}/errors?${qs}`)
  },
  allFiles: (id: string, params: { file_type?: string; only_errors?: boolean; q?: string; limit?: number } = {}) => {
    const qs = new URLSearchParams()
    if (params.file_type) qs.set('file_type', params.file_type)
    if (params.only_errors) qs.set('only_errors', 'true')
    if (params.q) qs.set('q', params.q)
    qs.set('limit', String(params.limit ?? 500))
    return request<{ total: number; items: FileInventory[] }>(`/api/scans/${id}/files?${qs}`)
  },
}

export const api: typeof liveApi = DEMO ? (demoApi as unknown as typeof liveApi) : liveApi

export function watchScan(id: string, onUpdate: (s: Pick<Scan, 'status' | 'progress' | 'message'>) => void): () => void {
  if (DEMO) { api.scan(id).then(onUpdate); return () => {} }
  const base = API_BASE || location.origin
  const wsBase = base.replace(/^http/, 'ws')
  let closed = false
  let poll: number | undefined
  const ws = new WebSocket(`${wsBase}/api/scans/${id}/ws`)
  ws.onmessage = (e) => onUpdate(JSON.parse(e.data))
  ws.onerror = () => {
    // Fallback to polling when WebSockets are blocked (proxies, some hosts).
    if (closed || poll) return
    poll = window.setInterval(async () => {
      const s = await api.scan(id)
      onUpdate(s)
      if (s.status === 'done' || s.status === 'failed') window.clearInterval(poll)
    }, 1000)
  }
  return () => { closed = true; ws.close(); if (poll) window.clearInterval(poll) }
}
