import { expect, test } from 'claude-code/testing'

import { DEFAULT_ON_ERROR, decide, hasNonText, promptNotice, rewriteContent, sourceOf, textOfContent } from './logic'

test('maps tools to trust classes, and ignores the rest', async () => {
  expect(sourceOf('WebFetch')).toBe('web')
  expect(sourceOf('mcp__github__get_issue')).toBe('mcp')
  expect(sourceOf('Read')).toBe('file')
  expect(sourceOf('Bash')).toBe('bash')
  expect(sourceOf('Edit')).toBe(null)
  expect(sourceOf('TodoWrite')).toBe(null)
})

test('reads text from string or block content', async () => {
  expect(textOfContent('plain')).toBe('plain')
  expect(textOfContent([{ type: 'text', text: 'a' }, { type: 'image', source: {} }, { type: 'text', text: 'b' }])).toBe('a\nb')
  expect(textOfContent([{ type: 'image' }])).toBe(null)
  expect(hasNonText([{ type: 'text', text: 'a' }, { type: 'image' }])).toBe(true)
})

test('an allowed result passes untouched', async () => {
  expect(decide('WebFetch', 'web', { ok: true, action: 'allow', risk: 0 }, DEFAULT_ON_ERROR)).toEqual({ kind: 'pass' })
})

test('block replaces the result and offers the override', async () => {
  const v = decide('WebFetch', 'web', { ok: true, action: 'block', risk: 0.9, reasons: ['L1-override: ignore'], sha256: 'x'.repeat(64) }, DEFAULT_ON_ERROR)
  expect(v.kind).toBe('block')
  if (v.kind === 'block') {
    expect(v.text).toContain('NOT shown')
    expect(v.text).toContain('/jevscan allow')
    expect(v.sha256).toBe('x'.repeat(64))
  }
})

test('strip swaps in the cleaned text; flag keeps the content with a warning', async () => {
  const s = decide('WebFetch', 'web', { ok: true, action: 'strip', risk: 0.8, reasons: ['comment'], text: 'clean' }, DEFAULT_ON_ERROR)
  expect(s).toMatchObject({ kind: 'replace', text: 'clean' })
  const f = decide('Read', 'file', { ok: true, action: 'flag', risk: 0.5, reasons: ['x'] }, DEFAULT_ON_ERROR)
  expect(f.kind).toBe('warn')
  if (f.kind === 'warn') expect(f.note).toContain('untrusted data')
})

test('fails closed for untrusted sources and open for the rest when the scanner is down', async () => {
  expect(decide('WebFetch', 'web', null, DEFAULT_ON_ERROR).kind).toBe('block')
  expect(decide('mcp__x__y', 'mcp', { ok: false, error: 'boom' }, DEFAULT_ON_ERROR).kind).toBe('block')
  expect(decide('Read', 'file', null, DEFAULT_ON_ERROR).kind).toBe('pass')
  expect(decide('Bash', 'bash', { ok: false }, DEFAULT_ON_ERROR).kind).toBe('pass')
  // A garbled answer (no action) is treated like no answer.
  expect(decide('WebFetch', 'web', { ok: true }, DEFAULT_ON_ERROR).kind).toBe('block')
})

test('the allowlisted-path answer passes', async () => {
  expect(decide('Read', 'file', { ok: true, action: 'allow', allowlisted: true }, DEFAULT_ON_ERROR).kind).toBe('pass')
})

test('typed prompts are only ever noticed, never changed', async () => {
  expect(promptNotice({ ok: true, action: 'allow' })).toBe(null)
  expect(promptNotice(null)).toBe(null)
  expect(promptNotice({ ok: true, action: 'flag', risk: 0.7, reasons: ['r'] })).toContain('Sent unchanged')
})

test('rewrites content in place and keeps non-text blocks', async () => {
  expect(rewriteContent('old', 'new', 'replace')).toBe('new')
  expect(rewriteContent('old', ' +w', 'append')).toBe('old +w')
  const blocks = [{ type: 'text', text: 'a' }, { type: 'image' }, { type: 'text', text: 'b' }]
  expect(rewriteContent(blocks, 'X', 'replace')).toEqual([{ type: 'text', text: 'X' }, { type: 'image' }])
  expect(rewriteContent(blocks, '!', 'append')).toEqual([{ type: 'text', text: 'a' }, { type: 'image' }, { type: 'text', text: 'b!' }])
})
