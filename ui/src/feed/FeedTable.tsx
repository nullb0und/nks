import { flexRender, getCoreRowModel, useReactTable, type ColumnDef } from '@tanstack/react-table'
import { useVirtualizer } from '@tanstack/react-virtual'
import { useCallback, useLayoutEffect, useMemo, useRef } from 'react'
import type { FeedRow } from './feedModel'
import type { EventType } from './types'

const icons: Record<EventType, string> = {
  exec: '›_',
  file_read: '↤',
  file_write: '↥',
  host: '▣',
  network: '⇄',
  syscall: '⚙',
  model: '◇',
  mcp: '↔',
  other: '•',
}

const timeFormat = new Intl.DateTimeFormat(undefined, {
  hour: '2-digit',
  minute: '2-digit',
  second: '2-digit',
})

const columns: ColumnDef<FeedRow>[] = [
  {
    id: 'time',
    header: 'Time',
    cell: ({ row }) => (
      <time dateTime={row.original.ts} title={row.original.ts}>
        {Number.isFinite(row.original.time) ? timeFormat.format(row.original.time) : '—'}
      </time>
    ),
  },
  {
    id: 'type',
    header: 'Type',
    cell: ({ row }) => (
      <span className="feed-type">
        <span className="feed-icon" aria-hidden="true">
          {icons[row.original.category]}
        </span>
        {row.original.type}
      </span>
    ),
  },
  {
    id: 'target',
    header: 'Target',
    cell: ({ row }) => (
      <button
        type="button"
        className="feed-target"
        title={row.original.target}
        aria-label={`Event ${row.original.seq}, ${row.original.target}`}
      >
        {row.original.target}
      </button>
    ),
  },
  {
    id: 'client',
    header: 'Client',
    cell: ({ row }) => <span title={row.original.client}>{row.original.client || '—'}</span>,
  },
  {
    id: 'verdict',
    header: 'Verdict',
    cell: ({ row }) =>
      row.original.verdict ? (
        <span className={`feed-verdict ${row.original.verdict}`}>{row.original.verdict}</span>
      ) : (
        '—'
      ),
  },
  {
    id: 'source',
    header: 'Source',
    cell: ({ row }) => row.original.source || '—',
  },
  {
    id: 'rule',
    header: 'Rule ID',
    cell: ({ row }) => <code title={row.original.rule}>{row.original.rule || '—'}</code>,
  },
  {
    id: 'latency',
    header: 'Latency',
    cell: ({ row }) =>
      row.original.latency === undefined ? '—' : `${row.original.latency.toFixed(1)} ms`,
  },
]

export function FeedTable({
  rows,
  following,
  pause,
  follow,
  open,
}: {
  rows: FeedRow[]
  following: boolean
  pause: () => void
  follow: () => void
  open: (row: FeedRow) => void
}) {
  const scroll = useRef<HTMLDivElement>(null)
  const scrollTop = useRef(0)
  const getItemKey = useCallback((index: number) => rows[index].seq, [rows])
  const list = useVirtualizer({
    count: rows.length,
    getScrollElement: () => scroll.current,
    getItemKey,
    estimateSize: () => 42,
    initialRect: { width: 820, height: 420 },
    overscan: 8,
    anchorTo: 'end',
    followOnAppend: following,
    scrollEndThreshold: 8,
  })
  const items = list.getVirtualItems()
  // TanStack Table only needs row models for the rows in the virtual window.
  const windowRows = useMemo(() => items.map((item) => rows[item.index]), [items, rows])
  const table = useReactTable({
    data: windowRows,
    columns,
    getRowId: (row) => String(row.seq),
    getCoreRowModel: getCoreRowModel(),
    manualPagination: true,
  })
  const visible = table.getRowModel().rows

  const initialScroll = useRef(false)
  useLayoutEffect(() => {
    if (following && rows.length && !initialScroll.current) {
      list.scrollToEnd()
      initialScroll.current = true
    }
    if (!following) initialScroll.current = false
  }, [following, list, rows.length])

  return (
    <div
      className="feed-scroll"
      ref={scroll}
      tabIndex={0}
      role="region"
      aria-label="Audit events"
      onScroll={(event) => {
        const node = event.currentTarget
        const offset = node.scrollTop
        if (node.scrollHeight - node.clientHeight - offset <= 3) follow()
        else if (offset < scrollTop.current) pause()
        scrollTop.current = offset
      }}
      onWheel={(event) => {
        if (event.deltaY < 0) {
          list.cancelScroll()
          pause()
        }
      }}
      onKeyDown={(event) => {
        if (['ArrowUp', 'PageUp', 'Home'].includes(event.key)) {
          list.cancelScroll()
          pause()
        }
      }}
    >
      <table className="feed-table" aria-label="Session events" aria-rowcount={rows.length + 1}>
        <thead>
          {table.getHeaderGroups().map((group) => (
            <tr key={group.id}>
              {group.headers.map((header) => (
                <th scope="col" key={header.id}>
                  {flexRender(header.column.columnDef.header, header.getContext())}
                </th>
              ))}
            </tr>
          ))}
        </thead>
        <tbody style={{ height: list.getTotalSize() }}>
          {visible.map((row, index) => {
            const item = items[index]
            return (
              <tr
                key={row.id}
                aria-rowindex={item.index + 2}
                style={{ transform: `translateY(${item.start}px)`, height: item.size }}
                onClick={() => open(row.original)}
              >
                {row.getVisibleCells().map((cell) => (
                  <td key={cell.id}>{flexRender(cell.column.columnDef.cell, cell.getContext())}</td>
                ))}
              </tr>
            )
          })}
        </tbody>
      </table>
      {!rows.length && <p className="feed-empty">No events match this view.</p>}
    </div>
  )
}
