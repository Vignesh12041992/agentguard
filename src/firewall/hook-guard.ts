/**
 * Claude Code PreToolUse hook. Exit 0 = allow, exit 2 = block.
 * Any internal error must exit 2: Claude Code lets the action through on exit 1.
 */
import fs from 'node:fs';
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
  try {
    const payload = JSON.parse(fs.readFileSync(0, 'utf-8').replace(/^\uFEFF/, '')); // PowerShell may add a BOM
    // Deliberately not the current directory: the agent can change it.
    const searchDirs = [process.env.CLAUDE_PROJECT_DIR, packageRoot].filter((d): d is string => !!d);
    const policyFile = findPolicyFile(undefined, searchDirs);
    const policy = loadPolicy(policyFile);
    const { stateDir } = resolvePaths(policyFile);

    if (isLockedDown(stateDir)) {
      return stopSession('AgentGuard is locked down. A human must run "agentguard-proxy unlock".');
    }

    const verdict = evaluateToolCall(String(payload.tool_name ?? ''), payload.tool_input, policy);
    if (verdict.allowed) return;
    if (verdict.honey) {
      lockDown(stateDir, `hook: honey token in ${payload.tool_name} call`);
      return stopSession(`BLOCKED by AgentGuard: ${verdict.reason}`);
    }
    console.error(`BLOCKED by AgentGuard: ${verdict.reason}`);
    process.exitCode = 2;
  } catch (err) {
    console.error(`BLOCKED by AgentGuard (failing closed): ${err instanceof Error ? err.message : err}`);
    process.exitCode = 2;
  }
}
