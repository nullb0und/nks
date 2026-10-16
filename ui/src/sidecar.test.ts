import { describe, expect, it } from 'vitest'
import { parseReady } from './sidecar'

describe('READY trust boundary', () => {
  it('accepts a loopback port and a 256-bit URL-safe token', () => {
    expect(parseReady(`READY {"port":51234,"token":"${'a'.repeat(43)}"}`)).toEqual({
      port: 51234,
      token: 'a'.repeat(43),
    })
  })

  it.each([
    'log: starting',
    'READY null',
    'READY {}',
    'READY {',
    `READY {"port":0,"token":"${'a'.repeat(43)}"}`,
    `READY {"port":65536,"token":"${'a'.repeat(43)}"}`,
    `READY {"port":"51234","token":"${'a'.repeat(43)}"}`,
    'READY {"port":51234,"token":"short"}',
  ])('rejects invalid startup output: %s', (line) => {
    expect(() => parseReady(line)).toThrow()
  })
})
