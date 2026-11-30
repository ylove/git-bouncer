// Human-readable output. Every string that came from the scanned repo goes through clean(), and
// multiline untrusted text is indented under a fixed prefix so it can never look like our own lines.
//
// A line of ours must also never be imitated by the tail of a long one. So every field of a finding has
// its runs of blanks collapsed (field()), and on a terminal long text is broken here, with every line
// indented, instead of being left for the terminal to wrap to its left edge.

import { clean, field, wrap } from './sanitize.js'

const useColor = stream => Boolean(stream.isTTY) && !process.env.NO_COLOR && process.env.TERM !== 'dumb'

export function createOutput(stream = process.stderr) {
  const color = useColor(stream)
  const paint = (code, s) => (color ? `\u001B[${code}m${s}\u001B[0m` : s)
  const c = {
    bold: s => paint('1', s), dim: s => paint('2', s), red: s => paint('31', s), green: s => paint('32', s),
    yellow: s => paint('33', s), cyan: s => paint('36', s),
  }
  const write = s => stream.write(`${s}\n`)
  // The terminal's width, when there is one (a file or a pipe has no lines to wrap).
  const columns = () => (stream.isTTY && Number.isInteger(stream.columns) && stream.columns > 0 ? Math.min(Math.max(stream.columns, 40), 240) : 0)
  /** Write `text` after `lead`, broken into indented lines that fit the terminal. */
  const put = (lead, leadWidth, text, paintText = s => s, tail = '', tailWidth = 0, rest = ' '.repeat(leadWidth)) => {
    const cols = columns()
    const lines = cols ? wrap(text, cols - leadWidth - 1) : [text]
    const fits = !cols || lines.at(-1).length + tailWidth <= cols - leadWidth - 1
    lines.forEach((l, i) => write(`${i === 0 ? lead : rest}${paintText(l)}${i === lines.length - 1 && fits ? tail : ''}`))
    if (!fits) write(`${rest}${tail.trimStart()}`)
  }
  const sev = {
    critical: s => c.red(c.bold(s)), high: s => c.red(s), medium: s => c.yellow(s), low: s => c.cyan(s), info: s => c.dim(s),
  }
  const badge = s => (sev[s] || c.red)(`[${clean(s, { max: 12 })}]`)

  return {
    c,
    line: (s = '') => write(s),
    step: s => write(`${c.bold('\u203A')} ${s}`),
    note: s => put('  ', 2, String(s), c.dim),
    // Progress lines from the sandbox are untrusted (they can include repo-derived text): clean and dim them.
    progress: s => { for (const l of String(s).split('\n')) if (l.trim()) put(`  ${c.dim('│ ')}`, 4, field(l, { max: 200 }), c.dim, '', 0, `  ${c.dim('│ ')}`) },

    findings(list) {
      const order = ['critical', 'high', 'medium', 'low', 'info']
      const sorted = [...list].sort((a, b) => (order.indexOf(a.severity) + 9) % 9 - (order.indexOf(b.severity) + 9) % 9)
      for (const f of sorted) {
        const id = field(f.id, { max: 64 })
        put(`  ${badge(f.severity)} `, 5 + clean(f.severity, { max: 12 }).length, field(f.title, { max: 200 }), c.bold, ` ${c.dim(id)}`, id.length + 1)
        const where = [f.file && field(f.file, { max: 200 }), f.line && `line ${f.line}`].filter(Boolean).join(', ')
        if (where) put(`      ${c.dim('where:')} `, 13, where)
        if (f.evidence) put(`      ${c.dim('what: ')} `, 13, field(f.evidence, { max: 240 }))
        if (f.detail) put(`      ${c.dim('why:  ')} `, 13, field(f.detail, { max: 600 }))
      }
    },

    /**
     * @param {{floor?: false|'clean'|'warnings', dotnet?: boolean}} [opts]
     *   floor: the result is incomplete only because of a floor (a .NET build, or a build system git-bouncer
     *   doesn't model), with or without other warnings. dotnet: the .NET floor is the only one.
     */
    verdict(v, counts, { floor = false, dotnet = false } = {}) {
      const never = dotnet ? 'git-bouncer never calls a .NET build safe.' : 'opening or building this project runs code git-bouncer does not model.'
      const tally = ['critical', 'high', 'medium', 'low', 'info', 'unknown'].filter(k => counts[k]).map(k => `${counts[k]} ${k}`).join(', ') || 'no findings'
      const text = {
        pass: c.green(c.bold('✔ LET IN')) + c.green('  No known red flags. Running the project still runs its code.'),
        warn: c.yellow(c.bold('\u25B2 WARNING')) + c.yellow('  Nothing that clearly attacks you, but look at the warnings above first.'),
        fail: c.red(c.bold('✖ TURNED AWAY')) + c.red('  This repo shows signs it could attack your machine.'),
        incomplete: floor === 'clean'
          ? c.yellow(c.bold('? BUILD IT IN A SANDBOX')) + c.yellow(`  No known red flags, but ${never}`)
          : floor === 'warnings'
            ? c.yellow(c.bold('? BUILD IT IN A SANDBOX')) + c.yellow(`  Look at the warnings above first; ${never}`)
            : c.yellow(c.bold('? INCOMPLETE')) + c.yellow('  The pat-down did not finish, so this is not a clean result.'),
      }[v]
      write('')
      write(`${text}  ${c.dim(`(${tally})`)}`)
    },
  }
}
