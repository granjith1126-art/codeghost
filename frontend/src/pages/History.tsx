import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { api, type HistoryGroup } from '../api'
import Shell from '../components/Shell'
import { Card, ErrorNote, Spinner, timeAgo } from '../components/ui'

const delta = (n: number | null, good: boolean) =>
  n == null ? <span className="text-faint">first scan</span>
  : <span className={n === 0 ? 'text-faint' : good ? 'text-lime' : 'text-high-2'}>{good ? '−' : '+'}{n}</span>

export default function History() {
  const [groups, setGroups] = useState<HistoryGroup[] | null>(null)
  const [error, setError] = useState('')
  useEffect(() => { api.history().then(setGroups).catch((e: Error) => setError(e.message)) }, [])
  return (
    <Shell>
      <header className="flex flex-col gap-2">
        <h1 className="m-0 font-display text-4xl">Scan history</h1>
        <p className="m-0 text-dim">Every finished scan per repository, with the findings that appeared or were resolved since the scan before it.</p>
      </header>
      {error && <ErrorNote message={error} />}
      {!groups && !error && <Spinner label="Loading history…" />}
      {groups && groups.length === 0 && <p className="text-dim">No finished scans yet.</p>}
      {groups?.map((g) => (
        <Card key={g.name} className="overflow-x-auto p-6">
          <h2 className="m-0 mb-4 font-display text-xl">{g.name}</h2>
          <table className="w-full min-w-[560px] border-collapse text-left text-sm">
            <thead>
              <tr className="text-faint">
                <th className="py-2 font-semibold">Scan</th><th className="py-2 font-semibold">Commit</th>
                <th className="py-2 font-semibold">Errors</th><th className="py-2 font-semibold">Warnings</th>
                <th className="py-2 font-semibold">New</th><th className="py-2 font-semibold">Resolved</th>
              </tr>
            </thead>
            <tbody>
              {[...g.scans].reverse().map((r) => (
                <tr key={r.id} className="border-t border-line">
                  <td className="py-2"><Link to={`/scans/${r.id}`} className="text-fg-2 underline">{timeAgo(r.created_at)}</Link></td>
                  <td className="py-2 font-mono text-fg-2">{r.head_sha?.slice(0, 7) ?? '—'}</td>
                  <td className="py-2">{r.errors}</td><td className="py-2">{r.warnings}</td>
                  <td className="py-2">{delta(r.new, false)}</td><td className="py-2">{delta(r.resolved, true)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </Card>
      ))}
    </Shell>
  )
}
