/**
 * Claude Code PreToolUse hook. Exit 0 = allow, exit 2 = block.
 * Any internal error must exit 2: Claude Code lets the action through on exit 1.
 */
import fs from 'node:fs';
import { audit } from '../audit/log.js';
import { isLockedDown, lockDown } from '../config/lockdown.js';
import { findPolicyFile, loadPolicy, packageRoot, resolvePaths } from '../config/policy.js';
import { evaluateToolCall } from './rules.js';

/** Deny the call and end the agent's turn. */
function stopSession(reason: string): void {
  process.stdout.write(
    JSON.stringify({
      continue: false,
      stopReason: reason,
      hookSpecificOutput: {
        hookEventName: 'PreToolUse',
        permissionDecision: 'deny',
        permissionDecisionReason: reason,
      },
    }),
  );
}

export function runHook(): void {
  let stateDir: string | undefined;
  try {
    const payload = JSON.parse(fs.readFileSync(0, 'utf-8').replace(/^\uFEFF/, '')); // PowerShell may add a BOM
    // Deliberately not the current directory: the agent can change it.
    const searchDirs = [process.env.CLAUDE_PROJECT_DIR, packageRoot].filter((d): d is string => !!d);
    const policyFile = findPolicyFile(undefined, searchDirs);
    const policy = loadPolicy(policyFile);
    stateDir = resolvePaths(policyFile).stateDir;
    const tool = String(payload.tool_name ?? '');

    if (isLockedDown(stateDir)) {
      const reason = 'AgentGuard is locked down. A human must run "agentguard-proxy unlock".';
      audit(stateDir, { layer: 'hook', action: 'tool.blocked', outcome: 'blocked', tool, reason });
      return stopSession(reason);
    }

    const verdict = evaluateToolCall(tool, payload.tool_input, policy);
    if (verdict.allowed) {
      audit(stateDir, { layer: 'hook', action: 'tool.allowed', outcome: 'allowed', tool });
      return;
    }
    if (verdict.honey) {
      lockDown(stateDir, `hook: honey token in ${tool} call`);
      audit(stateDir, {
        layer: 'hook',
        action: 'honey.detected',
        outcome: 'blocked',
        tool,
        reason: 'honey token in tool call',
      });
      audit(stateDir, { layer: 'hook', action: 'lockdown', tool, reason: 'honey token in tool call' });
      audit(stateDir, {
        layer: 'hook',
        action: 'tool.blocked',
        outcome: 'blocked',
        tool,
        reason: `BLOCKED by AgentGuard: ${verdict.reason}`,
      });
      return stopSession(`BLOCKED by AgentGuard: ${verdict.reason}`);
    }
    audit(stateDir, { layer: 'hook', action: 'tool.blocked', outcome: 'blocked', tool, reason: verdict.reason });
    console.error(`BLOCKED by AgentGuard: ${verdict.reason}`);
    process.exitCode = 2;
  } catch (err) {
    const reason = `BLOCKED by AgentGuard (failing closed): ${err instanceof Error ? err.message : err}`;
    if (stateDir) audit(stateDir, { layer: 'hook', action: 'tool.blocked', outcome: 'blocked', reason });
    console.error(reason);
    process.exitCode = 2;
  }
}
