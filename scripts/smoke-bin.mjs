// Quick check that the binaries built for this OS/arch actually run.
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const ext = process.platform === 'win32' ? '.exe' : '';
const suffix = `${process.platform}-${process.arch}${ext}`;
const proxy = path.join(root, 'dist-bin', `agentguard-proxy-${suffix}`);
const hook = path.join(root, 'dist-bin', `agentguard-hook-${suffix}`);
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentguard-smoke-'));

function run(file, args, options = {}) {
  const result = spawnSync(file, args, { cwd: dir, encoding: 'utf-8', ...options });
  if (result.error) throw result.error;
  return result;
}

try {
  let result = run(proxy, ['--help']);
  if (result.status !== 0 || !result.stdout.includes('agentguard-proxy')) {
    throw new Error(`--help failed: ${result.stderr}`);
  }

  result = run(proxy, ['init']);
  if (result.status !== 0 || !fs.existsSync(path.join(dir, 'agentguard.yaml'))) {
    throw new Error(`init failed: ${result.stderr}`);
  }

  result = run(proxy, ['check']);
  if (result.status !== 0 || !result.stdout.includes('Policy OK')) {
    throw new Error(`check failed: ${result.stderr}`);
  }

  result = run(hook, [], {
    input: JSON.stringify({ tool_name: 'Bash', tool_input: { command: 'rm -rf /' } }),
    env: { ...process.env, CLAUDE_PROJECT_DIR: dir },
  });
  if (result.status !== 2) {
    throw new Error(`hook did not block: status ${result.status} ${result.stderr}`);
  }
  console.log('Smoke test passed.');
} catch (err) {
  console.error(`Smoke test failed: ${err.message}`);
  process.exitCode = 1;
} finally {
  fs.rmSync(dir, { recursive: true, force: true });
}
