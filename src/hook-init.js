export const agents = ['claude', 'gemini', 'cursor']

export function hookInit(agent = 'claude') {
  const command = 'git-bouncer guard --hook ' + agent
  if (agent === 'cursor') return { version: 1, hooks: { beforeShellExecution: [{ command }] } }
  const claude = agent === 'claude'
  const event = claude ? 'PreToolUse' : 'BeforeTool'
  return { hooks: { [event]: [{ matcher: claude ? 'Bash' : 'run_shell_command', hooks: [{ type: 'command', command }] }] } }
}
