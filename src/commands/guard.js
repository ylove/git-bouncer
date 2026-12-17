import { parseCommand, spec } from '../guard/parse-cmd.js'
import { resolveGraph } from '../guard/resolve.js'
import { evaluate } from '../guard/policy.js'
import { clean, safeJson } from '../ui/sanitize.js'
import { EXIT } from '../verdict.js'

function failure(error) {
  const id = error?.message === 'GUARD-UNTRUSTED-SOURCE' ? error.message : 'GUARD-CMD-UNPARSABLE'
  return { decision: 'block', findings: [{ id, severity: 'high' }] }
}

export async function guard(options) {
  try {
    const plan = options.ecosystem
      ? { roots: options.packages.map(value => spec(options.ecosystem, value)), flags: {}, constraints: new Map() }
      : await parseCommand(options.cmd, options.cwd)
    if (plan.roots.length > 250) return failure()
    return evaluate(await resolveGraph(plan, options), options.policy)
  } catch (error) { return failure(error) }
}

async function input(stream) {
  let size = 0
  const parts = []
  for await (const part of stream) {
    const chunk = Buffer.from(part)
    if ((size += chunk.length) > 262144) throw Error('Input too large')
    parts.push(chunk)
  }
  return JSON.parse(new TextDecoder('utf8', { fatal: true }).decode(Buffer.concat(parts)))
}

function explain(result) {
  const reasons = result.findings.slice(0, 12).map(f => [f.id, f.name, f.detail].filter(Boolean).join(' '))
  return clean([result.decision, ...reasons].join(' | '), { max: 1500 })
}

function hookResult(agent, result) {
  const reason = explain(result)
  const permission = { allow: 'allow', warn: 'ask', block: 'deny' }[result.decision]
  if (agent === 'cursor') return { permission, userMessage: reason, agentMessage: reason }
  // A clean check must not grant permission to run unrelated shell commands.
  if (permission === 'allow') return {}
  if (agent === 'gemini') return { decision: 'deny', reason, systemMessage: reason }
  return { hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: permission, permissionDecisionReason: reason } }
}

export async function runGuard(options, { stdin = process.stdin, stdout, ...deps }) {
  if (options.hook) {
    let result
    try {
      const data = await input(stdin)
      const cmd = options.hook === 'cursor' ? data.command : data.tool_input?.command ?? (options.hook === 'gemini' ? data.command : undefined)
      if (typeof cmd !== 'string' || !cmd.trim()) throw Error('Missing command')
      result = await guard({ ...deps, ...options, cmd, cwd: data.cwd ?? process.cwd() })
    } catch { result = failure() }
    stdout.write(safeJson(hookResult(options.hook, result)) + '\n')
    return EXIT.PASS
  }
  const result = await guard({ ...deps, ...options })
  stdout.write((options.json ? safeJson(result) : explain(result)) + '\n')
  return { block: EXIT.FAIL, warn: EXIT.WARN, allow: EXIT.PASS }[result.decision]
}
