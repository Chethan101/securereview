import { Highlight } from 'prism-react-renderer'

// The colours are in styles.css, so that they follow light and dark mode.
const NO_THEME = { plain: {}, styles: [] }

type Props = { code: string; firstLine?: number }

/** Highlighted Python. With `firstLine`, lines are numbered from there. */
export function Code({ code, firstLine }: Props) {
  return (
    <Highlight code={code} language="python" theme={NO_THEME}>
      {({ tokens, getTokenProps }) => (
        <pre className="code" tabIndex={0}>
          <code>
            {tokens.map((line, index) => (
              <span className="code-line" key={index}>
                {firstLine !== undefined && (
                  <span className="line-number" aria-hidden="true">
                    {firstLine + index}
                  </span>
                )}
                <span>
                  {line.map((token, position) => (
                    <span key={position} {...getTokenProps({ token })} />
                  ))}
                </span>
              </span>
            ))}
          </code>
        </pre>
      )}
    </Highlight>
  )
}
