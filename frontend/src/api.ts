export type Reason = { feature: string; label: string; impact: number }

export type FunctionRisk = {
  id: number
  function: string
  file_path: string
  start_line: number
  end_line: number
  lines_of_code: number
  probability: number
  score: number
  reasons: Reason[]
  past_fixes: number
}

export type FileRisk = {
  file_path: string
  functions: number
  max_score: number
  max_probability: number
  expected_fixes: number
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
  status: 'not_started' | 'running' | 'healed' | 'partially_healed' | 'not_healed' | 'already_passing' | 'error'
  message?: string
  model?: string | null
  summary?: string
  initial_failures?: string[]
  remaining_failures?: string[]
  attempts?: HealAttempt[]
  diff?: string
}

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
    high_risk: number
    high_risk_threshold: number
    bug_fix_commits: number
    commits_mined: number
    expected_fixes_6mo: number
    benchmark: Benchmark | Record<string, never>
  } | Record<string, never>
  files?: FileRisk[]
  heal?: Heal | null
}

export type FunctionDetail = FunctionRisk & {
  lines: { number: number; text: string; last_commit: string | null; last_changed_by_fix: boolean }[]
  history: { sha: string; date: number; is_fix: boolean; lines: number; subject: string }[]
  repo_url: string | null
  head_sha: string | null
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(path, { headers: { 'Content-Type': 'application/json' }, ...init })
  if (!res.ok) {
    let detail = res.statusText
    try { detail = (await res.json()).detail ?? detail } catch { /* not json */ }
    throw new Error(detail)
  }
  return res.json() as Promise<T>
}

export const api = {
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
}

export function watchScan(id: string, onUpdate: (s: Pick<Scan, 'status' | 'progress' | 'message'>) => void): () => void {
  const proto = location.protocol === 'https:' ? 'wss' : 'ws'
  let closed = false
  let poll: number | undefined
  const ws = new WebSocket(`${proto}://${location.host}/api/scans/${id}/ws`)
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
