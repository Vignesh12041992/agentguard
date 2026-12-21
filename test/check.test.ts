import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { checkRequest, summarizePolicy } from '../src/config/check.js';
import { lockDown } from '../src/config/lockdown.js';
import { packageRoot, PolicySchema, resolvePaths } from '../src/config/policy.js';

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ag-check-'));
const policyFile = path.join(dir, 'agentguard.yaml');
const paths = resolvePaths(policyFile);
process.env.AG_TEST_SECRET = 'real-secret-value';

const policy = PolicySchema.parse({
  proxy: {
    allowlist: ['api.github.com', 'github.com'],
    passthrough: ['api.anthropic.com'],
    maxBodyBytes: 1024,
    maxRequestsPerMinute: 10,
  },
  access: [
    {
      host: 'api.github.com',
      allow: [{ methods: ['GET', 'HEAD'], paths: ['/**'] }],
    },
  ],
  limits: [{ host: 'api.github.com', maxBodyBytes: 512 }],
  secrets: [
    {
      dummy: 'ag_dummy_github_token',
      targetHost: 'api.github.com',
      targetPaths: ['/user'],
      source: 'env',
      envVar: 'AG_TEST_SECRET',
    },
  ],
  honeyTokens: ['AKIA_HONEY_CHECK_123'],
  firewall: {},
});

const secretBase = {
  dummy: 'ag_dummy_github_token',
  targetHost: 'api.github.com',
  source: 'env' as const,
  envVar: 'AG_TEST_SECRET',
};

test('secret rules default targetPaths to all paths and reject wildcard targetHost', () => {
  const parsed = PolicySchema.parse({ proxy: { allowlist: ['api.github.com'] }, secrets: [secretBase], firewall: {} });
  assert.deepEqual(parsed.secrets[0].targetPaths, ['/**']);
  assert.throws(
    () =>
      PolicySchema.parse({
        proxy: { allowlist: ['api.github.com'] },
        secrets: [{ ...secretBase, targetHost: '*.github.com' }],
        firewall: {},
      }),
    /wildcards are not allowed for secret targetHost/,
  );
});

test('checkRequest mirrors proxy decisions without starting the proxy', () => {
  const allowed = checkRequest(policy, paths, 'get', 'https://api.github.com/user');
  assert.equal(allowed.allowed, true);
  assert.equal(allowed.host, 'api.github.com');
  assert.equal(allowed.path, '/user');
  assert.deepEqual(allowed.requestLimit, { maxBodyBytes: 512, maxRequestsPerMinute: 10 });
  assert.deepEqual(allowed.secret, { name: 'AG_TEST_SECRET', available: true, pathAllowed: true });

  const otherPath = checkRequest(policy, paths, 'GET', 'https://api.github.com/other');
  assert.equal(otherPath.allowed, true);
  assert.deepEqual(otherPath.secret, { name: 'AG_TEST_SECRET', available: true, pathAllowed: false });

  const blocked = checkRequest(policy, paths, 'POST', 'https://api.github.com/user?x=1');
  assert.equal(blocked.allowed, false);
  assert.match(blocked.reason ?? '', /POST \/user is not allowed/);

  const unknown = checkRequest(policy, paths, 'GET', 'https://example.com/');
  assert.equal(unknown.allowed, false);
  assert.match(unknown.reason ?? '', /egress to example\.com is blocked/);

  const passthrough = checkRequest(policy, paths, 'POST', 'https://api.anthropic.com/v1/messages');
  assert.equal(passthrough.allowed, true);
  assert.equal(passthrough.passthrough, true);
  assert.equal(passthrough.secret, undefined);

  const tooLong = checkRequest(policy, paths, 'GET', `https://api.github.com/?q=${'a'.repeat(5000)}`);
  assert.equal(tooLong.allowed, false);
  assert.match(tooLong.reason ?? '', /URL is longer than/);

  assert.throws(() => checkRequest(policy, paths, 'GET', 'not a url'), /Invalid URL/);
  assert.throws(() => checkRequest(policy, paths, 'GET', 'ftp://api.github.com/'), /Unsupported URL protocol/);
  assert.throws(() => checkRequest(policy, paths, 'G3T', 'https://api.github.com/'), /Invalid HTTP method/);
});

test('summarizePolicy reports counts and secret availability', () => {
  const summary = summarizePolicy(policy, paths);
  assert.equal(summary.policyFile, policyFile);
  assert.equal(summary.allowlist, 2);
  assert.equal(summary.passthrough, 1);
  assert.equal(summary.accessHosts, 1);
  assert.equal(summary.limitHosts, 1);
  assert.equal(summary.defaultBodyLimit, 1024);
  assert.equal(summary.defaultRateLimit, 10);
  assert.deepEqual(summary.secrets, { total: 1, available: 1 });
  assert.equal(summary.lockedDown, false);
});

test('lockdown blocks every checked request', () => {
  const statePaths = resolvePaths(path.join(dir, 'locked', 'agentguard.yaml'));
  assert.equal(checkRequest(policy, statePaths, 'GET', 'https://api.github.com/user').allowed, true);
  lockDown(statePaths.stateDir, 'test');
  const blocked = checkRequest(policy, statePaths, 'GET', 'https://api.github.com/user');
  assert.equal(blocked.allowed, false);
  assert.match(blocked.reason ?? '', /locked down/);
  assert.equal(summarizePolicy(policy, statePaths).lockedDown, true);
  // Passthrough hosts are never inspected, including by lockdown.
  assert.equal(checkRequest(policy, statePaths, 'GET', 'https://api.anthropic.com/v1/messages').allowed, true);
});

test('CLI check validates the policy and dry-runs a request', () => {
  fs.writeFileSync(
    policyFile,
    `proxy:
  allowlist: [api.github.com]
  maxBodyBytes: 1024
  maxRequestsPerMinute: 10
access:
  - host: api.github.com
    allow:
      - methods: [GET]
limits:
  - host: api.github.com
    maxBodyBytes: 512
secrets:
  - dummy: ag_dummy_github_token
    targetHost: api.github.com
    targetPaths: ["/user"]
    source: env
    envVar: AG_TEST_SECRET
firewall: {}
`,
  );
  const bin = path.join(packageRoot, 'bin', 'agentguard-proxy.mjs');
  const env = { ...process.env, AG_TEST_SECRET: 'real-secret-value', AGENTGUARD_STATE_DIR: path.join(dir, 'cli-state') };

  const summary = spawnSync(process.execPath, [bin, 'check', '--policy', policyFile], { encoding: 'utf-8', env });
  assert.equal(summary.status, 0, summary.stderr);
  assert.match(summary.stdout, /Policy OK:/);
  assert.match(summary.stdout, /Secrets: 1 configured, 1 available/);

  const allowed = spawnSync(
    process.execPath,
    [bin, 'check', '--policy', policyFile, 'GET', 'https://api.github.com/user'],
    { encoding: 'utf-8', env },
  );
  assert.equal(allowed.status, 0, allowed.stderr);
  assert.match(allowed.stdout, /Access:  ALLOWED/);
  assert.match(allowed.stdout, /Secret:  AG_TEST_SECRET \(available\)/);
  assert.match(allowed.stdout, /512 bytes\/request/);
  assert.ok(!allowed.stdout.includes('real-secret-value'));

  const otherPath = spawnSync(
    process.execPath,
    [bin, 'check', '--policy', policyFile, 'GET', 'https://api.github.com/other'],
    { encoding: 'utf-8', env },
  );
  assert.equal(otherPath.status, 0, otherPath.stderr);
  assert.match(otherPath.stdout, /Secret:  AG_TEST_SECRET \(not allowed on this path\)/);

  const blocked = spawnSync(
    process.execPath,
    [bin, 'check', '--policy', policyFile, 'POST', 'https://api.github.com/user'],
    { encoding: 'utf-8', env },
  );
  assert.equal(blocked.status, 1);
  assert.match(blocked.stdout, /Access:  BLOCKED - POST \/user is not allowed/);

  const bad = spawnSync(process.execPath, [bin, 'check', '--policy', path.join(dir, 'missing.yaml')], {
    encoding: 'utf-8',
    env,
  });
  assert.equal(bad.status, 1);
  assert.match(bad.stderr, /AgentGuard:/);
});
