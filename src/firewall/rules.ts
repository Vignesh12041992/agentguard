/** Pure policy checks shared by the Claude Code hook and the MCP wrapper. */
import type { AgentGuardPolicy } from '../config/policy.js';

export type Verdict =
  | { allowed: true }
  | { allowed: false; reason: string; honey?: boolean };

const ALLOW: Verdict = { allowed: true };
const deny = (reason: string): Verdict => ({ allowed: false, reason });

const TEMPLATE_SUFFIX = /\.(example|sample|template)$/;
const PATH_KEYS = new Set(['file_path', 'path', 'paths', 'notebook_path', 'uri', 'source', 'destination', 'glob']);
const COMMAND_KEYS = new Set(['command', 'script', 'cmd']);
const WRITE_TOOLS = /^(edit|write|multiedit|notebookedit)$|write|edit|create|delete|remove|move|rename|append|patch|update/i;
const MUTATING_COMMAND = />|\b(rm|mv|cp|tee|dd|truncate|ln|chmod|del|erase|move|copy|ren|rmdir|set-content|add-content|out-file|remove-item|move-item|copy-item|rename-item|new-item|clear-content)\b|\bsed\b.*\s-i|\bgit\s+(checkout|restore|rm|mv)\b/i;

function segments(value: string): string[] {
  return value
    .toLowerCase()
    .replace(/\\/g, '/')
    .replace(/^file:\/\//, '')
    .split('/')
    .filter((s) => s !== '' && s !== '.');
}

/** Segment-aware match, so ".env" blocks "a/.env.local" but not "process.env". */
export function pathMatches(candidate: string, rule: string): boolean {
  const have = segments(candidate);
  const want = segments(rule);
  if (want.length === 0) return false;
  return have.some((_, start) =>
    want.every((w, i) => {
      // Trailing globs and Windows-ignored trailing dots/spaces.
      const s = have[start + i]?.replace(/[*?. ]+$/, '');
      if (s === undefined) return false;
      return s === w || (s.startsWith(`${w}.`) && !TEMPLATE_SUFFIX.test(s));
    }),
  );
}

interface Found {
  paths: string[];
  commands: string[];
  all: string[];
}

function collect(value: unknown, key: string, tool: string, found: Found): Found {
  if (typeof value === 'string') {
    found.all.push(value);
    if (PATH_KEYS.has(key) || (key === 'pattern' && tool === 'Glob')) found.paths.push(value);
    if (COMMAND_KEYS.has(key)) found.commands.push(value);
  } else if (Array.isArray(value)) {
    for (const item of value) collect(item, key, tool, found);
  } else if (value && typeof value === 'object') {
    for (const [k, v] of Object.entries(value)) {
      found.all.push(k);
      collect(v, k, tool, found);
    }
  }
  return found;
}

function commandTokens(command: string): string[] {
  return command.replace(/["'`]/g, '').split(/[\s;|&<>()=,{}]+/).filter(Boolean);
}

function checkCommand(command: string, policy: AgentGuardPolicy): Verdict {
  const flat = command.replace(/\s+/g, ' ').toLowerCase();
  for (const blocked of policy.firewall.blockedCommands) {
    if (flat.includes(blocked.toLowerCase())) {
      return deny(`Destructive command pattern "${blocked}" is forbidden.`);
    }
  }
  // Check line by line so a pattern cannot span two unrelated commands.
  for (const line of command.split(/\n|;|&&|\|\|/)) {
    for (const pattern of policy.firewall.blockedCommandPatterns) {
      if (new RegExp(pattern, 'i').test(line)) {
        return deny(`Command matches blocked pattern /${pattern}/.`);
      }
    }
  }
  if (/\bagentguard(-proxy)?(\.mjs)?(@[\w.^~-]+)?["']?\s+(unlock|secret)\b/i.test(command)) {
    return deny('Only the human operator may run "agentguard-proxy unlock" or "agentguard-proxy secret".');
  }
  const tokens = commandTokens(command);
  for (const rule of policy.firewall.blockedPaths) {
    if (tokens.some((t) => pathMatches(t, rule))) return deny(`Access to sensitive path "${rule}" is denied.`);
  }
  if (MUTATING_COMMAND.test(command.replace(/\d?>\s*(&\d|\/dev\/null|\$null|nul\b)/gi, ''))) {
    for (const rule of policy.firewall.protectedPaths) {
      if (tokens.some((t) => pathMatches(t, rule))) return deny(`"${rule}" is protected from modification.`);
    }
  }
  return ALLOW;
}

export function evaluateToolCall(tool: string, input: unknown, policy: AgentGuardPolicy): Verdict {
  const found = collect(input ?? {}, '', tool, { paths: [], commands: [], all: [] });

  if (policy.honeyTokens.some((h) => found.all.some((v) => v.includes(h)))) {
    return { allowed: false, honey: true, reason: 'Honey token exfiltration attempt detected.' };
  }
  for (const command of found.commands) {
    const verdict = checkCommand(command, policy);
    if (!verdict.allowed) return verdict;
  }
  for (const p of found.paths) {
    for (const rule of policy.firewall.blockedPaths) {
      if (pathMatches(p, rule)) return deny(`Access to sensitive path "${rule}" is denied.`);
    }
    if (WRITE_TOOLS.test(tool)) {
      for (const rule of policy.firewall.protectedPaths) {
        if (pathMatches(p, rule)) return deny(`"${rule}" is protected from modification.`);
      }
    }
  }
  return ALLOW;
}
