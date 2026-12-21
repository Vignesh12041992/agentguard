/** Transparent stdio wrapper around an MCP server: agent <-> AgentGuard <-> server. */
import readline from 'node:readline';
import spawn from 'cross-spawn';
import { audit } from '../audit/log.js';
import { isLockedDown, lockDown } from '../config/lockdown.js';
import type { AgentGuardPolicy } from '../config/policy.js';
import { resolveSecret } from '../secrets/vault.js';
import { evaluateToolCall } from './rules.js';

/** Returns an error response if the client message must not reach the server. */
export function inspectMessage(msg: any, policy: AgentGuardPolicy, stateDir: string): object | null {
  if (!msg || !['tools/call', 'resources/read', 'prompts/get'].includes(msg.method)) return null;

  const params = msg.params ?? {};
  const tool = String(params.name ?? msg.method);
  let reason: string | undefined;
  if (isLockedDown(stateDir)) {
    reason = 'AgentGuard is locked down.';
  } else {
    const verdict = evaluateToolCall(tool, params.arguments ?? params, policy);
    if (!verdict.allowed) {
      reason = verdict.reason;
      if (verdict.honey) {
        lockDown(stateDir, `mcp: honey token in ${tool} call`);
        audit(stateDir, {
          layer: 'mcp',
          action: 'honey.detected',
          outcome: 'blocked',
          tool,
          reason: 'honey token in tool call',
        });
        audit(stateDir, { layer: 'mcp', action: 'lockdown', tool, reason: 'honey token in tool call' });
      }
    }
  }
  if (!reason) {
    audit(stateDir, { layer: 'mcp', action: 'tool.allowed', outcome: 'allowed', tool });
    return null;
  }
  audit(stateDir, { layer: 'mcp', action: 'tool.blocked', outcome: 'blocked', tool, reason });
  return {
    jsonrpc: '2.0',
    id: msg.id,
    error: { code: -32001, message: `AgentGuard MCP Firewall: ${reason}` },
  };
}

export function startMcpProxy(policy: AgentGuardPolicy, stateDir: string, command: string, args: string[]) {
  // cross-spawn handles Windows .cmd shims (npx) without a shell, so args are never re-parsed.
  const child = spawn(command, args, { stdio: ['pipe', 'pipe', 'inherit'] });
  child.on('error', (err) => {
    console.error(`AgentGuard: cannot start MCP server "${command}": ${err.message}`);
    process.exit(1);
  });
  child.on('close', (code) => process.exit(code ?? 1));

  const secrets = policy.secrets.map(resolveSecret).filter((s): s is string => !!s);

  const client = readline.createInterface({ input: process.stdin });
  client.on('line', (line) => {
    if (!line.trim()) return;
    let msg: unknown;
    try {
      msg = JSON.parse(line);
    } catch {
      console.error('AgentGuard: dropped a non-JSON message from the client');
      return; // Fail closed: what cannot be inspected is not forwarded.
    }
    const batch = Array.isArray(msg) ? msg : [msg];
    const errors = batch.map((m) => inspectMessage(m, policy, stateDir)).filter(Boolean);
    if (errors.length === 0) child.stdin!.write(line + '\n');
    else process.stdout.write(JSON.stringify(Array.isArray(msg) ? errors : errors[0]) + '\n');
  });
  client.on('close', () => child.stdin!.end());

  // Scrub real secrets from anything the server says back.
  readline.createInterface({ input: child.stdout! }).on('line', (line) => {
    let scrubbed = false;
    for (const secret of secrets) {
      if (line.includes(secret)) {
        line = line.replaceAll(secret, '[REDACTED_BY_AGENTGUARD]');
        scrubbed = true;
      }
    }
    if (scrubbed) audit(stateDir, { layer: 'mcp', action: 'response.scrubbed', outcome: 'allowed' });
    process.stdout.write(line + '\n');
  });
}
