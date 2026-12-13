import { test } from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { loadPolicy, packageRoot, PolicySchema } from '../src/config/policy.js';
import { checkAccess, pathAllowed } from '../src/proxy/access.js';

const policy = loadPolicy(path.join(packageRoot, 'agentguard.yaml'));
const refused = (method: string, url: string, extra: { headers?: Record<string, string>; bodyLength?: number } = {}) =>
  checkAccess({ method, url, headers: {}, bodyLength: 0, ...extra }, new URL(url).hostname, policy) !== null;

test('read-only by default; clone and fetch work, push does not', () => {
  assert.equal(refused('GET', 'https://api.github.com/user'), false);
  for (const method of ['POST', 'PUT', 'PATCH', 'DELETE']) {
    assert.equal(refused(method, 'https://api.github.com/gists'), true, method);
  }
  assert.equal(refused('GET', 'https://github.com/a/b.git/info/refs?service=git-upload-pack'), false);
  assert.equal(refused('POST', 'https://github.com/a/b.git/git-upload-pack'), false);
  assert.equal(refused('POST', 'https://github.com/a/b.git/git-receive-pack'), true);
});

test('closes the obvious side doors', () => {
  const url = 'https://api.github.com/user';
  assert.equal(refused('GET', url, { bodyLength: 10 }), true);
  assert.equal(refused('GET', url, { headers: { 'x-http-method-override': 'DELETE' } }), true);
  assert.equal(refused('GET', `${url}?q=${'a'.repeat(3000)}`), true);
  assert.equal(refused('POST', 'https://github.com/a/b/x/../git-upload-pack'), true);
  assert.equal(refused('POST', 'https://github.com/a%2Fx/b/git-upload-pack'), true);
});

test('path patterns are anchored, per segment and case-sensitive', () => {
  assert.equal(pathAllowed('/repos/me/app/pulls', '/repos/me/app/pulls'), true);
  assert.equal(pathAllowed('/repos/me/app/pulls/1/merge', '/repos/me/app/pulls'), false);
  assert.equal(pathAllowed('/repos/me/other/pulls', '/repos/me/app/pulls'), false);
  assert.equal(pathAllowed('/repos/me/app/pulls', '/repos/*/pulls'), false);
  assert.equal(pathAllowed('/repos/me/app/pulls', '/repos/**/pulls'), true);
  assert.equal(pathAllowed('/Repos/x', '/repos/*'), false);
});

test('a host entry replaces the default for that host', () => {
  const custom = PolicySchema.parse({
    proxy: { allowlist: ['api.github.com'] },
    access: [{ host: 'api.github.com', allow: [{ methods: ['post'], paths: ['/repos/me/app/pulls'] }] }],
    firewall: {},
  });
  const check = (method: string, p: string) =>
    checkAccess({ method, url: `https://api.github.com${p}`, headers: {}, bodyLength: 0 }, 'api.github.com', custom);
  assert.equal(check('POST', '/repos/me/app/pulls'), null);
  assert.notEqual(check('GET', '/user'), null);
});
