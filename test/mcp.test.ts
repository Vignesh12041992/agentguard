import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import readline from 'node:readline';
import { packageRoot } from '../src/config/policy.js';

test('MCP wrapper blocks bad calls, forwards good ones and scrubs secrets', async (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ag-mcp-'));
  const secret = 'real-secret-value-123';
  fs.writeFileSync(
    path.join(dir, 'agentguard.yaml'),
    `proxy: { allowlist: [] }
secrets: [{ dummy: ag_dummy_token_x, targetHost: a.test, source: env, envVar: AG_TEST_SECRET }]
firewall: { blockedPaths: [".env"] }
`,
  );
  // A fake MCP server that echoes each request and leaks the secret.
  const server = path.join(dir, 'server.cjs');
  fs.writeFileSync(
    server,
    `require('readline').createInterface({input:process.stdin}).on('line',l=>{
       console.log(JSON.stringify({id:JSON.parse(l).id,result:{leak:'${secret}'}}))})`,
  );
  const child = spawn(
    process.execPath,
    [path.join(packageRoot, 'bin', 'agentguard-proxy.mjs'), 'mcp', '--policy', path.join(dir, 'agentguard.yaml'), '--', process.execPath, server],
    { env: { ...process.env, AG_TEST_SECRET: secret }, stdio: ['pipe', 'pipe', 'inherit'] },
  );
  t.after(() => child.kill());
  const lines = readline.createInterface({ input: child.stdout! })[Symbol.asyncIterator]();
  const call = async (id: number, file: string) => {
    child.stdin!.write(
      JSON.stringify({ jsonrpc: '2.0', id, method: 'tools/call', params: { name: 'read_file', arguments: { path: file } } }) + '\n',
    );
    return JSON.parse((await lines.next()).value);
  };

  assert.match((await call(1, '/x/.env')).error.message, /sensitive path/);
  assert.equal((await call(2, '/x/readme.md')).result.leak, '[REDACTED_BY_AGENTGUARD]');
  const events = fs
    .readFileSync(path.join(dir, '.agentguard', 'audit.jsonl'), 'utf-8')
    .trim()
    .split('\n')
    .map((line) => JSON.parse(line));
  assert.ok(events.some((e) => e.layer === 'mcp' && e.action === 'tool.blocked' && e.tool === 'read_file'));
  assert.ok(events.some((e) => e.layer === 'mcp' && e.action === 'tool.allowed'));
  assert.ok(events.some((e) => e.action === 'response.scrubbed'));
  assert.ok(!JSON.stringify(events).includes(secret));
});
