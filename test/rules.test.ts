import { test } from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { loadPolicy, packageRoot } from '../src/config/policy.js';
import { evaluateToolCall, pathMatches } from '../src/firewall/rules.js';

const policy = loadPolicy(path.join(packageRoot, 'agentguard.yaml'));
const honey = policy.honeyTokens[0];
const allowed = (tool: string, input: unknown) => evaluateToolCall(tool, input, policy).allowed;

test('blocks destructive commands', () => {
  for (const command of [
    'rm -rf /tmp/x', 'rm -fr x', 'rm  -r   -f x', 'rm --recursive --force x', 'sudo rm -Rf x',
    'git push --force', 'git push origin main -f', 'git reset --hard HEAD~1',
    'Remove-Item C:\\x -Recurse -Force', 'rmdir /s /q build',
  ]) assert.equal(allowed('Bash', { command }), false, command);
});

test('allows everyday commands', () => {
  for (const command of [
    'ls -la', 'rm file.txt', 'git push origin main', 'git push --force-with-lease', 'npm run build',
    'node -e "console.log(process.env.HOME)"', 'cat .env.example', 'cat agentguard.yaml 2>/dev/null',
    'rm old.log; grep -f patterns.txt src',
  ]) assert.equal(allowed('Bash', { command }), true, command);
});

test('blocks sensitive paths in file tools and shell', () => {
  assert.equal(allowed('Read', { file_path: '/repo/.env' }), false);
  assert.equal(allowed('Read', { file_path: '/repo/.env.local' }), false);
  assert.equal(allowed('Read', { file_path: 'C:\\Users\\me\\.ssh\\id_rsa' }), false);
  assert.equal(allowed('Read', { file_path: '/repo/certs/ca.key' }), false);
  assert.equal(allowed('Glob', { pattern: '**/.env*' }), false);
  assert.equal(allowed('Bash', { command: 'cat "~/.aws/credentials"' }), false);
  assert.equal(allowed('PowerShell', { command: 'Get-Content .\\.env' }), false);
});

test('does not block content that merely mentions a sensitive name', () => {
  assert.equal(allowed('Edit', { file_path: 'src/a.ts', new_string: 'process.env.PORT // see .env' }), true);
  assert.equal(allowed('Grep', { pattern: 'process\\.env', path: 'src' }), true);
  assert.equal(pathMatches('environment.ts', '.env'), false);
});

test('the agent cannot modify its own guard', () => {
  assert.equal(allowed('Read', { file_path: 'agentguard.yaml' }), true);
  assert.equal(allowed('Edit', { file_path: '/repo/agentguard.yaml' }), false);
  assert.equal(allowed('Write', { file_path: '/repo/.claude/settings.json' }), false);
  assert.equal(allowed('Bash', { command: 'echo x > agentguard.yaml' }), false);
  assert.equal(allowed('Bash', { command: 'sed -i s/a/b/ .claude/settings.json' }), false);
  for (const command of [
    'node bin/agentguard-proxy.mjs unlock', 'agentguard-proxy secret delete GITHUB_TOKEN',
    'npx agentguard-proxy unlock', 'npx agentguard-proxy@0.1.0 unlock',
  ]) assert.equal(allowed('Bash', { command }), false, command);
});

test('detects honey tokens anywhere in the input', () => {
  const verdict = evaluateToolCall('mcp__x__send', { body: { nested: [`k=${honey}`] } }, policy);
  assert.equal(verdict.allowed === false && verdict.honey, true);
});

test('the CLI cannot be reached by another route', () => {
  for (const command of [
    'node dist/index.js unlock', 'npm start -- unlock', 'npm run dev -- unlock', 'npx tsx src/index.ts unlock',
    'agentguard-proxy --policy x.yaml unlock', './agentguard-proxy-linux-x64 unlock',
    '.\\agentguard-proxy-win32-x64.exe secret delete GITHUB_TOKEN',
    'node -e "require(\'./dist/config/lockdown.js\').unlock(\'.agentguard\')"',
    'echo x > dist/index.js', 'cp evil.js dist/secrets/vault.js',
  ]) assert.equal(allowed('Bash', { command }), false, command);
});

test('blocks glob, refspec and bulk-delete routes', () => {
  for (const command of [
    'cat .en*', 'cat .e?v', 'cat ~/.ss*/id_rsa', 'find . -delete', 'find . -name x -exec rm {} +',
    'git clean -fdx', 'git checkout -- .', 'git checkout .', 'git restore .', 'git push origin +main',
  ]) assert.equal(allowed('Bash', { command }), false, command);
});

test('the stricter rules leave everyday commands alone', () => {
  for (const command of [
    'ls *', 'grep ".*" src/index.ts', 'cat *.md', 'git clean -n', 'git checkout main', 'git restore --staged .',
    'git checkout ./src/a.ts', 'git push origin main', 'find . -name "*.ts"', 'npm start', 'npm test',
    'git commit -m "add unlock docs"', 'cat /work/agentguard/docs/secret.md',
  ]) assert.equal(allowed('Bash', { command }), true, command);
});
