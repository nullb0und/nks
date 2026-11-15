import { memo, useCallback, useEffect, useRef, useState } from 'react'
import { defaultRangeExtractor, useVirtualizer, type Range } from '@tanstack/react-virtual'
import type { ChatRow } from '../supervisorApi'
import { Markdown } from './Markdown'

const Row = memo(function Row({
  row,
  onLink,
  onTool,
}: {
  row: ChatRow
  onLink: (url: string, source: HTMLButtonElement) => void
  onTool: (id: string) => void
}) {
  if (row.kind === 'tool') {
    return (
      <div className="chat-tool">
        <div>
          <strong>{row.name}</strong>
          <code>{row.text}</code>
        </div>
        <span className={`tool-status ${row.status}`}>{row.status}</span>
        <button type="button" onClick={() => onTool(row.id)} aria-controls="chat-activity">
          View in activity
        </button>
      </div>
    )
  }
  return (
    <article
      className={`chat-message ${row.kind}`}
      aria-label={row.kind === 'user' ? 'You' : 'Agent'}
    >
      <strong>{row.kind === 'user' ? 'You' : 'Agent'}</strong>
      {row.kind === 'user' ? (
        <p className="chat-text">{row.text}</p>
      ) : (
        <div className="chat-markdown">
          <Markdown text={row.text} onLink={onLink} streaming={row.seq === undefined} />
        </div>
      )}
    </article>
  )
})

export function Transcript({
  rows,
  onLink,
  onTool,
  typing,
}: {
  rows: ChatRow[]
  onLink: (url: string, source: HTMLButtonElement) => void
  onTool: (id: string) => void
  typing: boolean
}) {
  const scroller = useRef<HTMLDivElement>(null)
  const [following, setFollowing] = useState(true)
  const [focused, setFocused] = useState<string>()
  const focusedIndex = focused ? rows.findIndex((row) => row.id === focused) : -1
  const rangeExtractor = useCallback(
    (range: Range) => {
      const indices = defaultRangeExtractor(range)
      if (focusedIndex >= 0 && !indices.includes(focusedIndex)) {
        return [...indices, focusedIndex].sort((a, b) => a - b)
      }
      return indices
    },
    [focusedIndex],
  )
  const reduceMotion = window.matchMedia?.('(prefers-reduced-motion: reduce)').matches
  const list = useVirtualizer({
    count: rows.length,
    getScrollElement: () => scroller.current,
    estimateSize: () => 105,
    overscan: 5,
    getItemKey: (index) => rows[index].id,
    rangeExtractor,
    anchorTo: 'end',
    followOnAppend: following && (reduceMotion ? 'auto' : 'smooth'),
    scrollEndThreshold: 48,
    initialRect: { width: 640, height: 420 },
  })
  const initialized = useRef(false)
  useEffect(() => {
    if (!initialized.current && rows.length) {
      initialized.current = true
      list.scrollToEnd()
    }
  }, [list, rows.length])

  return (
    <div className="chat-transcript">
      <div
        className="chat-scroll"
        ref={scroller}
        tabIndex={0}
        role="region"
        aria-label="Conversation transcript"
        onScroll={() => {
          if (list.isAtEnd(48)) setFollowing(true)
          else if (list.scrollDirection === 'backward') setFollowing(false)
        }}
        onWheel={(event) => {
          if (event.deltaY < 0) {
            list.cancelScroll()
            setFollowing(false)
          }
        }}
        onKeyDown={(event) => {
          if (['ArrowUp', 'PageUp', 'Home'].includes(event.key)) {
            list.cancelScroll()
            setFollowing(false)
          }
        }}
      >
        {rows.length === 0 && <p className="chat-empty">Messages will appear here.</p>}
        <div className="chat-rows" role="list" style={{ height: list.getTotalSize() }}>
          {list.getVirtualItems().map((item) => {
            const row = rows[item.index]
            return (
              <div
                className="chat-row"
                key={item.key}
                ref={list.measureElement}
                data-index={item.index}
                style={{ transform: `translateY(${item.start}px)` }}
                role="listitem"
                aria-posinset={item.index + 1}
                aria-setsize={rows.length}
                onFocus={() => setFocused(row.id)}
                onBlur={(event) => {
                  if (!event.currentTarget.contains(event.relatedTarget)) setFocused(undefined)
                }}
              >
                <Row row={row} onLink={onLink} onTool={onTool} />
              </div>
            )
          })}
        </div>
      </div>
      <div className="chat-transcript-actions">
        <span role="status">{typing ? 'Agent is responding…' : ''}</span>
        {!following && (
          <button
            type="button"
            onClick={() => {
              setFollowing(true)
              list.scrollToEnd({ behavior: reduceMotion ? 'auto' : 'smooth' })
            }}
          >
            Jump to latest
          </button>
        )}
      </div>
    </div>
  )
}
