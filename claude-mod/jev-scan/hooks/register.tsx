import type { Register } from 'claude-code'

import { DEFAULT_ON_ERROR, blockedText, decide, hasNonText, promptNotice, rewriteContent, sourceOf, textOfContent } from './logic'
import type { ScanResponse, Source } from './logic'

// jev-scan: every tool result (and every typed prompt) goes to the local jev_scan
// server before the model reads it. The server owns the rules, the policy and the
// decision log; this mod only acts on its answer. Untrusted sources fail closed.

const BASE = 'http://127.0.0.1:8766'
const HEADERS = { 'X-Jev-Scan': '1', 'Content-Type': 'application/json' }
// Layer 3 may call the judge (up to ~4 s); after this an untrusted result is blocked, not passed.
const TIMEOUT_MS = 8000
const MAX_TRACKED_PATHS = 200

let pythonOption = ''
let isStarting = false
let onError: Record<Source, 'closed' | 'open'> = { ...DEFAULT_ON_ERROR }
let lastBlocked: { sha256: string; tool: string } | null = null
let lastNote = 'nothing scanned yet'
let lastSavedFail = ''
const pathOfCall = new Map<string, string>()

async function getMode($: any): Promise<'on' | 'off'> {
  return (await $.store.get('mode')) === 'off' ? 'off' : 'on'
}

// How to start the server: the configured Python, else JEV_PYTHON, else PATH. Development fallback: when
// JEV_TOOLKIT points at a checkout with a .venv, that venv's Python is used and the server starts inside it.
async function launchOf($: any): Promise<{ python: string; cwd?: string }> {
  const isWindows = (await $.env.get('OS')) === 'Windows_NT'
  const configured = pythonOption || ((await $.env.get('JEV_PYTHON')) ?? '')
  if (configured) return { python: configured }
  const dev = ((await $.env.get('JEV_TOOLKIT')) ?? '').replace(/\\/g, '/').replace(/\/$/, '')
  if (dev) return { python: isWindows ? `${dev}/.venv/Scripts/python.exe` : `${dev}/.venv/bin/python`, cwd: dev }
  return { python: isWindows ? 'python' : 'python3' }
}

async function fetchJson($: any, path: string, init: any, ms: number): Promise<any> {
  const timeout = $.clock.sleep(ms).then(() => null)
  const response = await Promise.race([$.http.fetch(`${BASE}${path}`, { headers: HEADERS, ...init }), timeout])
  if (response === null) throw new Error(`timeout after ${ms} ms`)
  return JSON.parse(response.text)
}

async function health($: any): Promise<any> {
  try {
    const h = await fetchJson($, '/health', {}, 800)
    if (h?.on_error) {
      onError = { ...DEFAULT_ON_ERROR, ...h.on_error }
      // Remember the server's fail-open/closed table for the next session: if the server is down at
      // start-up, the mod must still know which sources the policy says to fail closed for.
      lastSavedFail = JSON.stringify(h.on_error)
      void $.store.set('onError', lastSavedFail)
    }
    return h
  } catch {
    return null
  }
}

async function ensureServer($: any): Promise<void> {
  if (isStarting || (await health($))?.ok) return
  isStarting = true
  try {
    const { python, cwd } = await launchOf($)
    const child = $.process.spawn({ argv: [python, '-P', '-m', 'jev_scan', 'serve'], ...(cwd ? { cwd } : {}) })
    for await (const piece of child) {
      if (piece && typeof piece.text === 'string') $.ui.log(`jev-scan server: ${piece.text.trim()}`, { to: 'debug' })
    }
  } catch (err) {
    $.ui.log(`jev-scan: could not start the scan server (is the jev-toolkit-scanner package installed for this Python? pip install jev-toolkit-scanner): ${String((err as Error)?.message ?? err)}`)
  } finally {
    isStarting = false
  }
}

async function ask($: any, text: string, source: Source, path?: string): Promise<ScanResponse | null> {
  try {
    const session = await $.session.id()
    const r = await fetchJson($, '/scan', { method: 'POST', body: JSON.stringify({ text, source, path, session }) }, TIMEOUT_MS)
    if (r?.on_error && JSON.stringify(r.on_error) !== lastSavedFail) {
      lastSavedFail = JSON.stringify(r.on_error)
      onError = { ...DEFAULT_ON_ERROR, ...r.on_error }
      void $.store.set('onError', lastSavedFail)
    }
    return r
  } catch {
    void ensureServer($) // next result may find it up; this one fails by policy
    return null
  }
}

function blockContent(text: string) {
  return { content: text, is_error: true }
}

export const register: Register = (on, options) => {
  pythonOption = String((options as any)?.python ?? '')

  on('session.start', async ($, e, next) => {
    const started = await next(e)
    try {
      const saved = await $.store.get('onError')
      if (typeof saved === 'string') onError = { ...DEFAULT_ON_ERROR, ...JSON.parse(saved) }
    } catch {
      // keep the built-in table
    }
    $.command.register({ name: 'jevscan', description: 'jev-scan: status, /jevscan allow (last blocked item), /jevscan why, /jevscan off|on' })
    void ensureServer($)
    return started
  })

  // Remember which file a Read/Grep result belongs to: the server's path allowlist
  // (this project's own docs hold inert attack text) is decided by PATH only.
  on('tool.call', { tool: ['Read', 'Grep', 'Glob'] }, async ($, e, next) => {
    const p = (e as any).file_path ?? (e as any).path
    if (typeof p === 'string' && (e as any).tool_use_id) {
      pathOfCall.set((e as any).tool_use_id, p)
      if (pathOfCall.size > MAX_TRACKED_PATHS) pathOfCall.delete(pathOfCall.keys().next().value as string)
    }
    return next(e)
  }).catch(($, e, next) => next(e))

  on('command.run', { command: 'jevscan' }, async ($, e, next) => {
    const word = e.args.trim().split(/\s+/)[0]
    if (word === 'off' || word === 'on') {
      await $.store.set('mode', word)
      return { text: `jev-scan: ${word}${word === 'off' ? ' (tool results are NOT scanned until /jevscan on)' : ''}` }
    }
    if (word === 'allow') {
      if (!lastBlocked) return { text: 'jev-scan: nothing was blocked in this session.' }
      try {
        const r = await fetchJson($, '/allow', { method: 'POST', body: JSON.stringify({ sha256: lastBlocked.sha256, session: await $.session.id() }) }, 3000)
        return { text: r?.ok ? `jev-scan: that ${lastBlocked.tool} content is allowed for this session (logged). Ask Claude to retry.` : 'jev-scan: override refused (too many overrides this session).' }
      } catch (err) {
        return { text: `jev-scan: could not reach the scan server: ${String((err as Error)?.message ?? err)}` }
      }
    }
    if (word === 'why') return { text: `jev-scan last decision: ${lastNote}` }
    const h = await health($)
    return {
      text: [
        `mode: ${await getMode($)} (/jevscan off|on)`,
        `server: ${h?.ok ? `up, database ${h.db_version}, judge ${h.judge ?? 'none'}${h.stale ? ' — STALE, restart it' : ''}` : 'DOWN: untrusted tool results are blocked until it is up'}`,
        `fail-closed sources: ${Object.entries(onError).filter(([, v]) => v === 'closed').map(([k]) => k).join(', ')}`,
        `server python: ${(await launchOf($)).python} (data in JEV_HOME, default ~/.jev-toolkit)`,
        `last: ${lastNote}`,
        'privacy: layer 3 sends inconclusive or long UNTRUSTED text (secrets redacted) to the judge (TypeSafe Jev); local files and typed prompts stay local by default',
      ].join('\n'),
    }
  })

  // The scan point for every tool result, before the row is stored or the model reads it.
  on('session.append', { door: 'tool-result' }, async ($, e, next) => {
    const origin: any = e.origin
    const tool = origin?.kind === 'tool' ? String(origin.tool) : 'unknown'
    const source = sourceOf(tool)
    if (source === null || (await getMode($)) === 'off') return next(e)

    const content: any[] = []
    for (const block of e.message.content as any[]) {
      if (!block || block.type !== 'tool_result') {
        content.push(block)
        continue
      }
      const text = textOfContent(block.content)
      if (text === null || text === '') {
        // Images and other non-text results are not scanned (a documented limit).
        content.push(block)
        continue
      }
      const r = await ask($, text, source, pathOfCall.get(block.tool_use_id))
      const v = decide(tool, source, r, onError)
      lastNote = `${tool}: ${r?.action ?? 'no answer'}${r?.reasons?.[0] ? ` — ${r.reasons[0]}` : ''}`
      if (v.kind === 'pass') {
        content.push(block)
      } else if (v.kind === 'block') {
        if (v.sha256) lastBlocked = { sha256: v.sha256, tool }
        $.ui.toast(v.toast)
        content.push({ ...block, ...blockContent(v.text) })
      } else if (v.kind === 'replace') {
        $.ui.toast(v.toast)
        content.push({ ...block, content: rewriteContent(block.content, v.text, 'replace') })
      } else {
        $.ui.toast(v.toast)
        content.push({ ...block, content: rewriteContent(block.content, v.note, 'append') })
      }
    }
    return next({ ...e, message: { ...e.message, content } })
  }).catch(($, e, next) => {
    // The hook itself failed. Untrusted results must not slip through unscanned.
    const origin: any = e.origin
    const tool = origin?.kind === 'tool' ? String(origin.tool) : 'unknown'
    const source = sourceOf(tool)
    if (source === null || onError[source] !== 'closed') return next(e)
    const text = blockedText(tool, 'the scan hook failed and this source is not trusted unchecked', false)
    const content = (e.message.content as any[]).map((b: any) => (b?.type === 'tool_result' ? { ...b, ...blockContent(text) } : b))
    return next({ ...e, message: { ...e.message, content } })
  })

  // Typed prompts: notice only. The person's words are never rewritten or dropped.
  on('prompt.submit', async ($, e, next) => {
    if (e.command || e.isMeta || !['composer', 'sdk', 'bridge'].includes(String((e as any).origin?.kind)) || (await getMode($)) === 'off') {
      return next(e)
    }
    const r = await ask($, e.text, 'prompt')
    const note = promptNotice(r)
    if (note) $.ui.toast(note)
    return next(e)
  }).catch(($, e, next) => next(e)) // typed prompts fail open by design (policy: own.on_error)
}
