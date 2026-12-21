import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import fs from 'node:fs';
import https from 'node:https';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import * as mockttp from 'mockttp';
import { getCA } from '../node_modules/mockttp/dist/util/certificates.js';
import { isLockedDown } from '../src/config/lockdown.js';
import { PolicySchema, resolvePaths } from '../src/config/policy.js';
import { agentEnv } from '../src/index.js';
import { startEgressProxy } from '../src/proxy/egress-proxy.js';

// Needs curl on PATH (bundled with Windows 10+, macOS and most Linux).
const curl = promisify(execFile);
const SECRET = 'ghp_REAL_secret_value_abc123';
const DUMMY = 'ag_dummy_test_token';
const HONEY = 'AKIA_HONEY_TEST_000';

test('egress proxy end to end', async (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ag-proxy-'));
  process.env.AG_TEST_SECRET = SECRET;
  delete process.env.AGENTGUARD_HOST;

  // Upstream "API": records what it received and echoes it back, gzipped on request.
  const ca = await mockttp.generateCACertificate();
  const received: string[] = [];
  const upstream = https.createServer({ key: ca.key, cert: ca.cert }, (req, res) => {
    const auth = req.headers.authorization ?? '';
    if (req.url?.startsWith('/repo.git') && !auth) {
      res.writeHead(401, { 'www-authenticate': 'Basic realm="x"' });
      return res.end();
    }
    received.push(auth);
    const reply = Buffer.from(`you sent: ${auth}`);
    if (req.url === '/gzip') {
      res.writeHead(200, { 'content-encoding': 'gzip', 'x-echo': auth });
      res.end(zlib.gzipSync(reply));
    } else res.end(reply);
  });
  await new Promise<void>((r) => upstream.listen(0, '127.0.0.1', r));
  const port = (upstream.address() as { port: number }).port;

  const policy = PolicySchema.parse({
    proxy: { port: 0, allowlist: ['localhost'] },
    secrets: [
      {
        dummy: DUMMY,
        targetHost: 'localhost',
        targetPort: port,
        targetPaths: ['/', '/gzip', '/repo.git/**'],
        source: 'env',
        envVar: 'AG_TEST_SECRET',
      },
    ],
    honeyTokens: [HONEY],
    firewall: {},
  });
  policy.proxy.port = 18899;
  const paths = resolvePaths(path.join(dir, 'agentguard.yaml'));
  const proxy = await startEgressProxy(policy, paths, { upstream: { ignoreHostHttpsErrors: ['localhost'] } });
  t.after(async () => {
    await proxy.stop();
    upstream.closeAllConnections();
    upstream.close();
  });

  const get = async (url: string, ...extra: string[]) => {
    const args = ['-sS', '--compressed', '-D', '-', '-x', 'http://127.0.0.1:18899', '--noproxy', '', '--cacert', path.join(paths.certDir, 'ca.pem')];
    if (process.platform === 'win32') args.push('--ssl-no-revoke');
    return (await curl('curl', [...args, ...extra, url], { timeout: 20000 })).stdout;
  };
  const api = `https://localhost:${port}`;

  await t.test('injects the real secret and scrubs it from the response', async () => {
    const out = await get(`${api}/`, '-H', `Authorization: Bearer ${DUMMY}`);
    assert.equal(received.at(-1), `Bearer ${SECRET}`);
    assert.match(out, /you sent: Bearer \[REDACTED_BY_AGENTGUARD\]/);
    assert.ok(!out.includes(SECRET));
  });

  await t.test('writes audit events without secrets or query strings', async () => {
    const logFile = path.join(paths.stateDir, 'audit.jsonl');
    const raw = fs.readFileSync(logFile, 'utf-8');
    assert.ok(!raw.includes(SECRET));
    assert.ok(!raw.includes(DUMMY));
    const events = raw.trim().split('\n').map((line) => JSON.parse(line));
    assert.ok(events.some((e) => e.layer === 'proxy' && e.action === 'request.allowed' && e.host === 'localhost'));
    assert.ok(events.some((e) => e.action === 'secret.injected' && e.secret === 'AG_TEST_SECRET'));
    assert.ok(events.some((e) => e.action === 'response.scrubbed' && e.path === '/'));

    await get(`${api}/?token=query-secret-value`, '-H', `Authorization: Bearer ${DUMMY}`);
    await get('http://not-allowed.invalid/?token=query-secret-value');
    const after = fs.readFileSync(logFile, 'utf-8');
    assert.ok(!after.includes('query-secret-value'));
    const blocked = after.trim().split('\n').map((line) => JSON.parse(line)).filter((e) => e.outcome === 'blocked');
    assert.ok(blocked.some((e) => e.status === 403 && /blocked by policy/.test(e.reason)));
  });

  await t.test('injects into HTTP Basic (git) and scrubs compressed bodies and headers', async () => {
    const out = await get(`${api}/gzip`, '-u', `x-access-token:${DUMMY}`);
    const real = Buffer.from(`x-access-token:${SECRET}`).toString('base64');
    assert.equal(received.at(-1), `Basic ${real}`);
    assert.match(out, /REDACTED_BY_AGENTGUARD/);
    assert.ok(!out.includes(real) && !out.includes(SECRET));
  });

  await t.test('keeps scrubbing on every later request', async () => {
    for (let i = 0; i < 3; i++) {
      const out = await get(`${api}/`, '-H', `Authorization: Bearer ${DUMMY}`);
      assert.ok(!out.includes(SECRET));
    }
  });

  await t.test('refused requests never reach the server, and carry no real token', async () => {
    const before = received.length;
    const auth = ['-H', `Authorization: Bearer ${DUMMY}`];
    assert.match(await get(`${api}/gists`, '-X', 'POST', '-d', 'stolen=data', ...auth), /is not allowed/);
    assert.match(await get(`${api}/x`, '-X', 'DELETE', ...auth), /is not allowed/);
    assert.match(await get(`${api}/x`, '-X', 'GET', '-d', 'hidden', ...auth), /may not carry a body/);
    assert.match(await get(`${api}/a/../b`, '--path-as-is', ...auth), /segments/);
    assert.equal(received.length, before);
  });

  await t.test('blocks hosts that are not on the allowlist', async () => {
    const out = await get('http://not-allowed.invalid/');
    assert.match(out, /403/);
    assert.match(out, /blocked by policy/);
  });

  await t.test('rejects a spoofed Host header', async () => {
    const before = received.length;
    const out = await get('http://not-allowed.invalid/', '-H', 'Host: localhost');
    assert.match(out, /403/);
    assert.equal(received.length, before);
  });

  await t.test('does not send the secret to a different port', async () => {
    const seen: string[] = [];
    const other = https.createServer({ key: ca.key, cert: ca.cert }, (req, res) => {
      seen.push(req.headers.authorization ?? '');
      res.end('ok');
    });
    await new Promise<void>((r) => other.listen(0, '127.0.0.1', r));
    const otherPort = (other.address() as { port: number }).port;
    const out = await get(`https://localhost:${otherPort}/`, '-H', `Authorization: Bearer ${DUMMY}`);
    other.closeAllConnections();
    other.close();
    assert.match(out, /403/);
    assert.match(out, /pinned API endpoint/);
    assert.deepEqual(seen, []);
  });

  await t.test('refuses a dummy credential on a path outside its pinned API endpoint', async () => {
    const before = received.length;
    const out = await get(`${api}/other`, '-H', `Authorization: Bearer ${DUMMY}`);
    assert.match(out, /403/);
    assert.match(out, /not allowed on localhost\/other/);
    assert.equal(received.length, before);
  });

  await t.test('only listens on loopback', async () => {
    const external = Object.values(os.networkInterfaces()).flat().find((i) => i && !i.internal && i.family === 'IPv4');
    if (!external) return;
    await assert.rejects(curl('curl', ['-sS', '--noproxy', '*', '--connect-timeout', '3', `http://${external.address}:18899/`]));
  });

  await t.test('git receives the dummy and the upstream receives the real token', async () => {
    const env = { ...process.env, ...agentEnv({ ...policy, secrets: [{ ...policy.secrets[0], gitCredential: true }] }, paths) };
    assert.equal(env.https_proxy, env.HTTPS_PROXY);
    env.HTTPS_PROXY = env.https_proxy = 'http://127.0.0.1:18899';
    env.NO_PROXY = env.no_proxy = '';
    env.GIT_TERMINAL_PROMPT = '0';
    // The fake upstream is not a git server, so ls-remote fails after authenticating.
    await curl('git', ['ls-remote', `${api}/repo.git`], { env, timeout: 20000 }).catch(() => {});
    assert.equal(received.at(-1), `Basic ${Buffer.from(`x-access-token:${SECRET}`).toString('base64')}`);
  });

  await t.test('passthrough hosts are tunnelled without inspection', async () => {
    const tunnelled = await startEgressProxy(
      { ...policy, proxy: { ...policy.proxy, port: 18898, passthrough: ['localhost'] } },
      paths,
    );
    t.after(() => tunnelled.stop());
    const args = ['-sSkv', '-x', 'http://127.0.0.1:18898', '--noproxy', '', '-H', `X-Test: ${HONEY}`];
    const { stderr } = await curl('curl', [...args, `${api}/`], { timeout: 20000 });
    // The upstream's own certificate, not one minted by AgentGuard.
    if (process.platform !== 'win32') assert.ok(!stderr.includes('AgentGuard Local Root CA'), stderr);
    assert.equal(isLockedDown(paths.stateDir), false);
  });

  await t.test('trusts a private upstream CA only when the policy lists it', async (tt) => {
    const root = await mockttp.generateCACertificate();
    const leaf = await (await getCA({ key: root.key, cert: root.cert })).generateCertificate('localhost');
    const internal = https.createServer({ key: leaf.key, cert: leaf.cert }, (_req, res) => res.end('internal ok'));
    await new Promise<void>((r) => internal.listen(0, '127.0.0.1', r));
    const url = `https://localhost:${(internal.address() as { port: number }).port}/`;
    const caFile = path.join(dir, 'internal-ca.pem');
    fs.writeFileSync(caFile, root.cert);
    tt.after(() => (internal.closeAllConnections(), internal.close()));

    for (const [port, upstreamCAs, trusted] of [[18897, [], false], [18896, [caFile], true]] as const) {
      const p = await startEgressProxy({ ...policy, proxy: { ...policy.proxy, port, upstreamCAs: [...upstreamCAs] } }, paths);
      const args = ['-sS', '-x', `http://127.0.0.1:${port}`, '--noproxy', '', '--cacert', path.join(paths.certDir, 'ca.pem')];
      if (process.platform === 'win32') args.push('--ssl-no-revoke');
      const { stdout } = await curl('curl', [...args, url], { timeout: 20000 }).finally(() => p.stop());
      assert.equal(stdout === 'internal ok', trusted, stdout);
    }
  });

  await t.test('honey token locks all egress', async () => {
    const encoded = Buffer.from(`user:${HONEY}`).toString('base64');
    assert.match(await get(`${api}/`, '-H', `Authorization: Basic ${encoded}`), /honey token detected/);
    assert.ok(isLockedDown(paths.stateDir));
    assert.match(await get(`${api}/`), /locked down/);
    const actions = fs
      .readFileSync(path.join(paths.stateDir, 'audit.jsonl'), 'utf-8')
      .trim()
      .split('\n')
      .map((line) => JSON.parse(line).action);
    assert.ok(actions.includes('honey.detected'));
    assert.ok(actions.includes('lockdown'));
  });
});

test('per-host request limits cap body size and rate', async (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ag-limits-'));
  delete process.env.AGENTGUARD_HOST;
  const ca = await mockttp.generateCACertificate();
  let hits = 0;
  const upstream = https.createServer({ key: ca.key, cert: ca.cert }, (_req, res) => {
    hits++;
    res.end('ok');
  });
  await new Promise<void>((r) => upstream.listen(0, '127.0.0.1', r));
  const port = (upstream.address() as { port: number }).port;
  const policy = PolicySchema.parse({
    proxy: { port: 18895, allowlist: ['localhost'], maxBodyBytes: 100, maxRequestsPerMinute: 0 },
    access: [{ host: 'localhost', allow: [{ methods: ['GET', 'POST'], paths: ['/**'] }] }],
    limits: [{ host: 'localhost', maxRequestsPerMinute: 4 }],
    firewall: {},
  });
  const paths = resolvePaths(path.join(dir, 'agentguard.yaml'));
  const proxy = await startEgressProxy(policy, paths, { upstream: { ignoreHostHttpsErrors: ['localhost'] } });
  t.after(async () => {
    await proxy.stop();
    upstream.closeAllConnections();
    upstream.close();
  });

  const run = async (...extra: string[]) => {
    const args = ['-sS', '-i', '-x', 'http://127.0.0.1:18895', '--noproxy', '', '--cacert', path.join(paths.certDir, 'ca.pem')];
    if (process.platform === 'win32') args.push('--ssl-no-revoke');
    return (await curl('curl', [...args, ...extra], { timeout: 20000 })).stdout;
  };
  const api = `https://localhost:${port}/`;

  // Declared Content-Length over the cap is refused before reaching the upstream.
  assert.match(await run(api, '-X', 'POST', '-d', 'x'.repeat(200)), /413/);
  // Compressed body under the declared cap but over the decoded cap is refused too.
  const gz = path.join(dir, 'big.gz');
  fs.writeFileSync(gz, zlib.gzipSync('x'.repeat(1000)));
  assert.match(
    await run(api, '-X', 'POST', '-H', 'Content-Encoding: gzip', '--data-binary', `@${gz}`),
    /413/,
  );
  assert.equal(hits, 0);

  // One slot was used by the compressed request; three allowed requests remain this minute.
  assert.match(await run(api, '-X', 'POST', '-d', 'ok'), /200/);
  assert.match(await run(api), /200/);
  assert.match(await run(api), /200/);
  assert.equal(hits, 3);

  const limited = await run(api);
  assert.match(limited, /429/);
  assert.match(limited, /retry-after: 60/i);
  assert.match(limited, /rate limit exceeded for localhost/);
  assert.equal(hits, 3);

  const auditEvents = fs
    .readFileSync(path.join(paths.stateDir, 'audit.jsonl'), 'utf-8')
    .trim()
    .split('\n')
    .map((line) => JSON.parse(line));
  assert.ok(auditEvents.some((e) => e.action === 'request.blocked' && e.status === 413));
  assert.ok(auditEvents.some((e) => e.action === 'request.blocked' && e.status === 429));
});
