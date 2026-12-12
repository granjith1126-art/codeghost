export default function Diff({ text }: { text: string }) {
  return (
    <pre className="m-0 overflow-x-auto py-3 font-mono text-sm leading-[26px] text-fg-2">
      {text.split('\n').map((line, i) => {
        const cls = line.startsWith('+++') || line.startsWith('---') ? 'text-faint'
          : line.startsWith('+') ? 'bg-lime/10 text-lime-2'
          : line.startsWith('-') ? 'bg-high/14 text-[#ffb3a1]'
          : line.startsWith('@@') ? 'text-violet-2' : ''
        return <div key={i} className={`px-5 whitespace-pre ${cls}`}>{line || ' '}</div>
      })}
    </pre>
  )
}
