import { useMemo, useRef, useState, type ComponentPropsWithoutRef } from 'react'
import ReactMarkdown, { type Components } from 'react-markdown'
import rehypeHighlight from 'rehype-highlight'

function browserUrl(value: string): string | undefined {
  try {
    const url = new URL(value)
    if ((url.protocol === 'https:' || url.protocol === 'http:') && !url.username && !url.password) {
      return url.href
    }
  } catch {
    // Relative paths and unsupported schemes are plain text.
  }
}

function CodeBlock({ children }: ComponentPropsWithoutRef<'pre'>) {
  const code = useRef<HTMLPreElement>(null)
  const [feedback, setFeedback] = useState('')
  async function copy() {
    try {
      await navigator.clipboard.writeText(code.current?.textContent ?? '')
      setFeedback('Copied')
    } catch {
      setFeedback('Copy failed')
    }
  }
  return (
    <div className="chat-code">
      <button type="button" onClick={() => void copy()} aria-label="Copy code block">
        {feedback || 'Copy'}
      </button>
      <pre ref={code}>{children}</pre>
      <span role="status" className="sr-only">
        {feedback}
      </span>
    </div>
  )
}

export function Markdown({
  text,
  onLink,
  streaming,
}: {
  text: string
  onLink: (url: string, source: HTMLButtonElement) => void
  streaming?: boolean
}) {
  const components = useMemo<Components>(
    () => ({
      pre: CodeBlock,
      a: ({ href, children }) => {
        const url = href && browserUrl(href)
        return url ? (
          <button
            type="button"
            className="chat-link"
            aria-haspopup="dialog"
            onClick={(event) => onLink(url, event.currentTarget)}
          >
            {children}
          </button>
        ) : (
          <span>{children}</span>
        )
      },
    }),
    [onLink],
  )
  return (
    <ReactMarkdown
      skipHtml
      disallowedElements={['img']}
      rehypePlugins={streaming || text.length > 32768 ? [] : [rehypeHighlight]}
      components={components}
    >
      {text}
    </ReactMarkdown>
  )
}
