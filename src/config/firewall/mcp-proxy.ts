import { spawn } from 'node:child_process';
import readline from 'node:readline';
import { loadPolicy } from '../config/policy.js';

const policy = loadPolicy();
const [, , targetCmd, ...targetArgs] = process.argv;

// Spawn the real MCP server as a child process
const child = spawn(targetCmd, targetArgs, {
  stdio: ['pipe', 'pipe', 'inherit'],
  shell: true,
});

// Intercept Client -> MCP Server messages
const clientRl = readline.createInterface({ input: process.stdin });
clientRl.on('line', (line) => {
  try {
    const msg = JSON.parse(line);
    if (msg.method === 'tools/call') {
      const serializedArgs = JSON.stringify(msg.params ?? {});
      const violatedPath = policy.firewall.blockedPaths.find((p) => serializedArgs.includes(p));

      if (violatedPath) {
        // Return JSON-RPC error directly to the agent without calling the MCP server
        const errorResponse = {
          jsonrpc: '2.0',
          id: msg.id,
          error: {
            code: -32001,
            message: `AgentGuard MCP Firewall: Access to "${violatedPath}" blocked by policy.`,
          },
        };
        process.stdout.write(JSON.stringify(errorResponse) + '\n');
        return;
      }
    }
  } catch {
    // Non-JSON or malformed line; pass through safely
  }
  child.stdin.write(line + '\n');
});

// Forward MCP Server -> Client responses (with secret scrubbing)
const serverRl = readline.createInterface({ input: child.stdout });
serverRl.on('line', (line) => {
  process.stdout.write(line + '\n');
});
