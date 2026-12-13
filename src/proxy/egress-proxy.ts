import fs from 'node:fs';
import path from 'node:path';
import tls from 'node:tls';
import * as mockttp from 'mockttp';
import { ignoreInGit, isLockedDown, lockDown } from '../config/lockdown.js';
import { AgentGuardPolicy, hostMatches, normalizeHost, Paths, SecretRule } from '../config/policy.js';
import { resolveSecret } from '../secrets/vault.js';
import { checkAccess } from './access.js';

const REDACTED = '[REDACTED_BY_AGENTGUARD]';
type Headers = Record<string, string | string[] | undefined>;

export async function ensureCertificates(certDir: string) {
  const keyPath = path.join(certDir, 'ca.key');
  const certPath = path.join(certDir, 'ca.pem');
  const bundlePath = path.join(certDir, 'bundle.pem');
  fs.mkdirSync(certDir, { recursive: true });
  ignoreInGit(certDir);

  if (!fs.existsSync(keyPath) || !fs.existsSync(certPath)) {
    const ca = await mockttp.generateCACertificate({
      subject: { commonName: 'AgentGuard Local Root CA', organizationName: 'AgentGuard' },
    });
    fs.writeFileSync(keyPath, ca.key, { mode: 0o600 });
    fs.writeFileSync(certPath, ca.cert);
    console.log(`[Init] Generated Root CA at ${certPath}`);
  }
  // Public roots + ours, for tools whose CA setting replaces the default list
  // (needed for passthrough hosts, which present their real certificates).
  fs.writeFileSync(bundlePath, [fs.readFileSync(certPath, 'utf-8'), ...tls.rootCertificates].join('\n'));
  return { keyPath, certPath, bundlePath };
}

/** Header values as sent, plus the decoded form of any HTTP Basic credential. */
function headerTexts(headers: Headers): string[] {
  const texts: string[] = [];
  for (const value of Object.values(headers).flat()) {
    if (typeof value !== 'string') continue;
    texts.push(value);
    const basic = /^basic\s+([a-z0-9+/=]+)$/i.exec(value);
    if (basic) texts.push(Buffer.from(basic[1], 'base64').toString('utf-8'));
  }
  return texts;
}

/** Swap a dummy for the real value, including inside HTTP Basic (used by git). */
function injectInto(value: string, dummy: string, real: string): string {
  const basic = /^(basic\s+)([a-z0-9+/=]+)$/i.exec(value);
  if (basic) {
    const decoded = Buffer.from(basic[2], 'base64').toString('utf-8');
    if (!decoded.includes(dummy)) return value;
    return basic[1] + Buffer.from(decoded.split(dummy).join(real)).toString('base64');
  }
  return value.split(dummy).join(real);
}

function scrubTargets(secret: string): string[] {
  // Raw, plus the base64 forms a server might echo from a Basic header.
  return [secret, ...['', 'x-access-token:', 'oauth2:'].map((p) => Buffer.from(p + secret).toString('base64'))];
}

export interface ProxyOptions {
  /** Extra options for the upstream connection (used by tests). */
  upstream?: mockttp.requestSteps.PassThroughStepOptions;
}

export async function startEgressProxy(policy: AgentGuardPolicy, paths: Paths, options: ProxyOptions = {}) {
  const { keyPath, certPath } = await ensureCertificates(paths.certDir);
  const listenHost = process.env.AGENTGUARD_HOST ?? policy.proxy.host;

  const server = mockttp.getLocal({
    https: {
      keyPath,
      certPath,
      tlsPassthrough: policy.proxy.passthrough.map((hostname) => ({ hostname })),
    },
    recordTraffic: false, // otherwise every request, with real tokens, is kept in memory
  });
  bindTo(server, listenHost);

  const block = (statusCode: number, message: string) => ({
    response: {
      statusCode,
      headers: { 'content-type': 'text/plain' },
      body: `AgentGuard: ${message}\n`,
    },
  });

  const rulesFor = (url: URL): SecretRule[] =>
    url.protocol === 'https:'
      ? policy.secrets.filter(
          (r) => r.targetHost === normalizeHost(url.hostname) && r.targetPort === Number(url.port || 443),
        )
      : [];

  // Runs on every request before it leaves the machine.
  const beforeRequest = async (req: mockttp.CompletedRequest) => {
    // The real destination of the connection, never the client-supplied Host header.
    const url = new URL(req.url);
    const host = normalizeHost(url.hostname);

    if (isLockedDown(paths.stateDir)) return block(403, 'locked down. Run "agentguard-proxy unlock".');

    // 1. Honey-token tripwire (before the allowlist, so attempts to anywhere count)
    const body = (await req.body.getText()) ?? '';
    let target = req.url;
    try {
      target += decodeURIComponent(req.url);
    } catch {
      /* malformed escapes: the raw URL is still checked */
    }
    const haystack = [target, body, ...headerTexts(req.headers)];
    if (policy.honeyTokens.some((honey) => haystack.some((text) => text.includes(honey)))) {
      console.error(`[CRITICAL ALERT] Honey token detected in request to ${host}! Locking down.`);
      lockDown(paths.stateDir, `proxy: honey token in request to ${host}`);
      return block(403, 'honey token detected. All egress is now locked.');
    }

    // 2. Domain allowlist
    if (!hostMatches(host, [...policy.proxy.allowlist, ...policy.proxy.passthrough])) {
      console.warn(`[BLOCKED EGRESS] Unauthorized host: ${host}`);
      return block(403, `egress to ${host} is blocked by policy.`);
    }
    const hostHeader = req.headers.host ?? req.headers[':authority'];
    if (typeof hostHeader === 'string' && normalizeHost(hostHeader) !== host) {
      console.warn(`[BLOCKED EGRESS] Host header "${hostHeader}" does not match ${host}`);
      return block(403, 'Host header does not match the destination.');
    }

    // 3. Method and path rules (passthrough hosts are never inspected)
    const bodyLength = (await req.body.getDecodedBuffer())?.length ?? req.body.buffer.length;
    const refused = checkAccess({ method: req.method, url: req.url, headers: req.headers, bodyLength }, host, policy);
    if (refused) {
      console.warn(`[BLOCKED REQUEST] ${req.method} ${host}: ${refused}`);
      return block(403, refused);
    }

    // 4. Blind secret injection (dummy -> real), only on the rule's own HTTPS host
    const headers: Headers = { ...req.headers };
    let changed = false;
    for (const rule of rulesFor(url)) {
      for (const [key, value] of Object.entries(headers)) {
        if (typeof value !== 'string' || !headerTexts({ [key]: value }).some((t) => t.includes(rule.dummy))) continue;
        const real = resolveSecret(rule);
        if (!real) {
          return block(502, `no secret stored for ${rule.keyringAccount ?? rule.envVar}.`);
        }
        headers[key] = injectInto(value, rule.dummy, real);
        changed = true;
        console.log(`[INJECTED] ${req.method} ${host}: dummy -> real credential`);
      }
    }
    return changed ? { headers } : {};
  };

  // 5. Response scrubber: real secrets must never come back to the agent
  const beforeResponse = async (res: mockttp.requestSteps.PassThroughResponse, req: mockttp.CompletedRequest) => {
    const secrets = rulesFor(new URL(req.url)).map(resolveSecret).filter((s): s is string => !!s);
    if (secrets.length === 0) return {};
    const targets = secrets.flatMap(scrubTargets);
    const scrub = (text: string) => targets.reduce((out, t) => out.split(t).join(REDACTED), text);

    const decoded = await res.body.getDecodedBuffer();
    // Fail closed: an unreadable body cannot be proven free of secrets.
    if (!decoded) return { statusCode: 502, body: 'AgentGuard: could not decode response.\n' };

    let dirty = false;
    const headers: Headers = {};
    for (const [key, value] of Object.entries(res.headers)) {
      const next = Array.isArray(value) ? value.map(scrub) : typeof value === 'string' ? scrub(value) : value;
      if (JSON.stringify(next) !== JSON.stringify(value)) dirty = true;
      headers[key] = next;
    }
    // latin1 maps bytes one-to-one, so binary bodies (git packs) survive intact.
    const binary = decoded.toString('latin1');
    const clean = scrub(binary);
    if (clean === binary && !dirty) return {};

    delete headers['content-encoding'];
    delete headers['transfer-encoding'];
    delete headers[':status'];
    const body = Buffer.from(clean, 'latin1');
    headers['content-length'] = String(body.length);
    console.warn(`[SCRUBBED] Removed a real credential from a response`);
    return { headers, rawBody: body };
  };

  // Read now so that a missing file stops startup with a clear error.
  const additionalTrustedCAs = policy.proxy.upstreamCAs.map((file) => ({ cert: fs.readFileSync(file, 'utf-8') }));
  const upstream = { additionalTrustedCAs, ...options.upstream };
  // Buffer and rewrite responses only for hosts that receive secrets.
  await server
    .forAnyRequest()
    .matching((req) => rulesFor(new URL(req.url)).length > 0)
    .always() // without this mockttp uses the rule once, then skips the scrubber
    .thenPassThrough({ ...upstream, beforeRequest, beforeResponse });
  await server.forAnyRequest().always().thenPassThrough({ ...upstream, beforeRequest });

  await server.start(policy.proxy.port);
  console.log(`[AgentGuard] HTTPS Egress Proxy running on http://${listenHost}:${server.port}`);
  return server;
}

/**
 * mockttp always listens on every interface, which would let anyone on the LAN
 * use your credentials. Force the listen address.
 */
function bindTo(server: mockttp.Mockttp, host: string): void {
  const internal = server as unknown as { listen?: (s: any, port: unknown) => Promise<number> };
  const original = internal.listen;
  if (typeof original !== 'function') {
    throw new Error('Unsupported mockttp version: cannot restrict the listen address');
  }
  internal.listen = function (netServer: any, port: unknown) {
    const listen = netServer.listen.bind(netServer);
    netServer.listen = (p: number) => listen(p, host);
    return original.call(this, netServer, port);
  };
}
