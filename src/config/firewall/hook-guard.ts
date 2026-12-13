import fs from 'node:fs';
import { loadPolicy } from '../config/policy.js';

async function runHook() {
  const policy = loadPolicy();
  const input = fs.readFileSync(0, 'utf-8');
  const payload = JSON.parse(input);

  const toolName: string = payload.tool_name ?? '';
  const toolInput = JSON.stringify(payload.tool_input ?? {});

  // 1. Check for Honey Tokens in tool arguments
  for (const honey of policy.honeyTokens) {
    if (toolInput.includes(honey)) {
      console.error('BLOCKED: Honey token exfiltration attempt detected.');
      process.exit(2);
    }
  }

  // 2. Block Destructive Shell Commands
  if (toolName === 'Bash') {
    const cmd: string = payload.tool_input?.command ?? '';
    for (const blocked of policy.firewall.blockedCommands) {
      if (cmd.toLowerCase().includes(blocked.toLowerCase())) {
        console.error(`BLOCKED by AgentGuard: Destructive command pattern "${blocked}" is forbidden.`);
        process.exit(2);
      }
    }
  }

  // 3. Block Sensitive File Access (.env, .aws, .ssh)
  for (const blockedPath of policy.firewall.blockedPaths) {
    if (toolInput.includes(blockedPath)) {
      console.error(`BLOCKED by AgentGuard: Access to sensitive path "${blockedPath}" is denied.`);
      process.exit(2);
    }
  }

  process.exit(0);
}

runHook();
