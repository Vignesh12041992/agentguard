// Real-world check against the real GitHub API with your stored, read-only token.
//   npm run build && node bin/agentguard-proxy.mjs secret set GITHUB_TOKEN
//   npm run verify:live [-- https://github.com/you/private-repo]
// Runs its own proxy on the sample policy in a temporary folder. Never prints the token.
import { execFile } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const load = (file) => import(new URL(`../dist/${file}`, import.meta.url));
const { loadPolicy, resolvePaths } = await load('config/policy.js');
const { startEgressProxy } = await load('proxy/egress-proxy.js');
const { agentEnv } = await load('index.js');
const { resolveSecret } = await load('secrets/vault.js');

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ag-live-'));
const policyFile = path.join(dir, 'agentguard.yaml');
fs.copyFileSync(path.join(root, 'agentguard.yaml'), policyFile);
const policy = loadPolicy(policyFile);
policy.proxy.port = Number(process.env.VERIFY_PORT ?? 8898);
const paths = resolvePaths(policyFile);
const real = resolveSecret(policy.secrets[0]);
if (!real) {
  console.error('No GITHUB_TOKEN stored. Run: node bin/agentguard-proxy.mjs secret set GITHUB_TOKEN');
  process.exit(1);
}

const server = await startEgressProxy(policy, paths);
const env = { ...process.env, ...agentEnv(policy, paths) };
const run = (cmd, args) =>
  new Promise((resolve) =>
    execFile(cmd, args, { env, timeout: 30_000 }, (err, stdout, stderr) =>
      resolve({ ok: !err, out: stdout + stderr }),
    ),
  );
const curl = (...args) =>
  run('curl', ['-sS', '-i', ...(process.platform === 'win32' ? ['--ssl-no-revoke'] : []), '--cacert',
    path.join(paths.certDir, 'ca.pem'), ...args]);
const auth = ['-H', 'Authorization: Bearer ag_dummy_github_token'];
const status = (r) => [...r.out.matchAll(/^HTTP\/[\d.]+ (\d{3})/gm)].at(-1)?.[1];

let failed = 0;
const outputs = [];
async function check(name, request, passes) {
  const result = await request;
  outputs.push(result.out);
  const ok = passes(result);
  if (!ok) failed++;
  console.log(`RESULT ${ok ? 'PASS' : 'FAIL'}  ${name}${ok ? '' : `  (HTTP ${status(result) ?? 'none'})`}`);
}

await check('dummy token is swapped for the real one (GET /user)', curl(...auth, 'https://api.github.com/user'),
  (r) => status(r) === '200' && r.out.includes('"login"'));
await check('unlisted host is blocked', curl('https://example.com'), (r) => r.out.includes('blocked by policy'));
await check('write is blocked', curl(...auth, '-X', 'POST', '-d', '{}', 'https://api.github.com/gists'),
  (r) => status(r) === '403' && r.out.includes('AgentGuard'));
await check('unpinned path is refused', curl(...auth, 'https://api.github.com/other'),
  (r) => status(r) === '403' && r.out.includes('AgentGuard'));
const repo = process.argv[2];
if (repo) await check('git ls-remote with the dummy token', run('git', ['ls-remote', repo]), (r) => r.ok);
await check('honey token is refused', curl('-H', `X-Key: ${policy.honeyTokens[0]}`, 'https://api.github.com'),
  (r) => r.out.includes('honey token detected'));
await check('everything is locked afterwards', curl('https://api.github.com'), (r) => r.out.includes('locked down'));
await check('real token never appears in output or audit log',
  Promise.resolve({ out: outputs.join('') + fs.readFileSync(path.join(paths.stateDir, 'audit.jsonl'), 'utf-8') }),
  (r) => !r.out.includes(real));

await server.stop();
fs.rmSync(dir, { recursive: true, force: true });
console.log(failed ? `RESULT ${failed} check(s) failed` : `RESULT all passed on ${process.platform}, Node ${process.version}`);
process.exit(failed ? 1 : 0);
