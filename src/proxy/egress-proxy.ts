import fs from 'node:fs';
import path from 'node:path';
import tls from 'node:tls';
import * as mockttp from 'mockttp';
import { audit } from '../audit/log.js';
import { ignoreInGit, isLockedDown, lockDown } from '../config/lockdown.js';
import { AgentGuardPolicy, hostMatches, normalizeHost, Paths, SecretRule } from '../config/policy.js';
import { resolveSecret } from '../secrets/vault.js';
import { checkAccess, pathAllowed } from './access.js';
import { limitsFor, RateLimiter } from './limits.js';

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

  const block = (statusCode: number, message: string, extraHeaders: Record<string, string> = {}) => ({
    response: {
      statusCode,
      headers: { 'content-type': 'text/plain', ...extraHeaders },
      body: `AgentGuard: ${message}\n`,
    },
  });

  const limits = limitsFor.bind(null, policy);
  const rateLimiter = new RateLimiter();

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
    const reqPath = url.pathname;
    const limit = limits(host);
    const refuse = (statusCode: number, message: string, extraHeaders?: Record<string, string>) => {
      audit(paths.stateDir, {
        layer: 'proxy',
        action: 'request.blocked',
        outcome: 'blocked',
        host,
        method: req.method,
        path: reqPath,
        status: statusCode,
        reason: message,
      });
      return block(statusCode, message, extraHeaders);
    };

    if (isLockedDown(paths.stateDir)) {
      return refuse(403, 'locked down. Run "agentguard-proxy unlock".');
    }

    // Reject an oversized declared body before buffering it (for any host).
    const declaredLength = Number(req.headers['content-length']);
    if (limit.maxBodyBytes > 0 && Number.isFinite(declaredLength) && declaredLength > limit.maxBodyBytes) {
      console.warn(`[BLOCKED REQUEST] ${req.method} ${host}: request body exceeds ${limit.maxBodyBytes} bytes`);
      return refuse(413, `request body is larger than ${limit.maxBodyBytes} bytes allowed on ${host}.`);
    }

    // 1. Honey-token tripwire (before the allowlist, so attempts to anywhere count)
    const body = (await req.body.getText()) ?? '';
    let target = req.url;
    try {
      target += decodeURIComponent(req.url);
    } catch {
      /* malformed escapes: the raw URL is still checked */
    }
    const headerValues = headerTexts(req.headers);
    const haystack = [target, body, ...headerValues];
    if (policy.honeyTokens.some((honey) => haystack.some((text) => text.includes(honey)))) {
      console.error(`[CRITICAL ALERT] Honey token detected in request to ${host}! Locking down.`);
      lockDown(paths.stateDir, `proxy: honey token in request to ${host}`);
      audit(paths.stateDir, {
        layer: 'proxy',
        action: 'honey.detected',
        outcome: 'blocked',
        host,
        method: req.method,
        path: reqPath,
        reason: `honey token in request to ${host}`,
      });
      audit(paths.stateDir, {
        layer: 'proxy',
        action: 'lockdown',
        host,
        reason: `honey token in request to ${host}`,
      });
      return refuse(403, 'honey token detected. All egress is now locked.');
    }

    // 2. Domain allowlist
    if (!hostMatches(host, [...policy.proxy.allowlist, ...policy.proxy.passthrough])) {
      console.warn(`[BLOCKED EGRESS] Unauthorized host: ${host}`);
      return refuse(403, `egress to ${host} is blocked by policy.`);
    }
    const hostHeader = req.headers.host ?? req.headers[':authority'];
    if (typeof hostHeader === 'string' && normalizeHost(hostHeader) !== host) {
      console.warn(`[BLOCKED EGRESS] Host header "${hostHeader}" does not match ${host}`);
      return refuse(403, 'Host header does not match the destination.');
    }

    // 3. Per-host rate limit
    if (!rateLimiter.allow(host, limit.maxRequestsPerMinute)) {
      console.warn(`[BLOCKED REQUEST] ${req.method} ${host}: rate limit exceeded`);
      return refuse(
        429,
        `rate limit exceeded for ${host}: at most ${limit.maxRequestsPerMinute} requests per minute.`,
        { 'retry-after': '60' },
      );
    }

    // 4. Method and path rules (passthrough hosts are never inspected)
    const bodyLength = (await req.body.getDecodedBuffer())?.length ?? req.body.buffer.length;
    if (limit.maxBodyBytes > 0 && bodyLength > limit.maxBodyBytes) {
      console.warn(`[BLOCKED REQUEST] ${req.method} ${host}: request body exceeds ${limit.maxBodyBytes} bytes`);
      return refuse(413, `request body is larger than ${limit.maxBodyBytes} bytes allowed on ${host}.`);
    }
    const refused = checkAccess({ method: req.method, url: req.url, headers: req.headers, bodyLength }, host, policy);
    if (refused) {
      console.warn(`[BLOCKED REQUEST] ${req.method} ${host}: ${refused}`);
      return refuse(403, refused);
    }

    // 5. Pin dummy credentials to their exact HTTPS host, port and API paths.
    // A changed base URL or endpoint must never receive a real credential.
    const presentedDummies = new Set<string>();
    for (const text of headerValues) {
      for (const rule of policy.secrets) {
        if (text.includes(rule.dummy)) presentedDummies.add(rule.dummy);
      }
    }
    if (presentedDummies.size > 0) {
      const targetRules = rulesFor(url);
      for (const dummy of presentedDummies) {
        const rulesWithDummy = policy.secrets.filter((rule) => rule.dummy === dummy);
        const usable = rulesWithDummy.some(
          (rule) =>
            targetRules.includes(rule) &&
            rule.targetPaths.some((pattern) => pathAllowed(reqPath, pattern)),
        );
        if (!usable) {
          const name = rulesWithDummy[0].keyringAccount ?? rulesWithDummy[0].envVar ?? 'secret';
          console.warn(`[BLOCKED REQUEST] ${req.method} ${host}: dummy credential for ${name} is not allowed on ${reqPath}`);
          return refuse(
            403,
            `dummy credential for ${name} is not allowed on ${host}${reqPath}. Use its pinned API endpoint.`,
          );
        }
      }
    }

    // 6. Blind secret injection (dummy -> real), only on the rule's own HTTPS host and pinned paths
    const headers: Headers = { ...req.headers };
    let changed = false;
    for (const rule of rulesFor(url)) {
      if (!rule.targetPaths.some((pattern) => pathAllowed(reqPath, pattern))) continue;
      for (const [key, value] of Object.entries(headers)) {
        if (typeof value !== 'string' || !headerTexts({ [key]: value }).some((t) => t.includes(rule.dummy))) continue;
        const real = resolveSecret(rule);
        if (!real) {
          return refuse(502, `no secret stored for ${rule.keyringAccount ?? rule.envVar}.`);
        }
        headers[key] = injectInto(value, rule.dummy, real);
        changed = true;
        console.log(`[INJECTED] ${req.method} ${host}: dummy -> real credential`);
        audit(paths.stateDir, {
          layer: 'proxy',
          action: 'secret.injected',
          outcome: 'allowed',
          host,
          method: req.method,
          path: reqPath,
          secret: rule.keyringAccount ?? rule.envVar,
        });
      }
    }
    audit(paths.stateDir, {
      layer: 'proxy',
      action: 'request.allowed',
      outcome: 'allowed',
      host,
      method: req.method,
      path: reqPath,
    });
    return changed ? { headers } : {};
  };

  // 7. Response scrubber: real secrets must never come back to the agent
  const beforeResponse = async (res: mockttp.requestSteps.PassThroughResponse, req: mockttp.CompletedRequest) => {
    const reqUrl = new URL(req.url);
    const secrets = rulesFor(reqUrl).map(resolveSecret).filter((s): s is string => !!s);
    if (secrets.length === 0) return {};
    const targets = secrets.flatMap(scrubTargets);
    const scrub = (text: string) => targets.reduce((out, t) => out.split(t).join(REDACTED), text);

    const decoded = await res.body.getDecodedBuffer();
    // Fail closed: an unreadable body cannot be proven free of secrets.
    if (!decoded) {
      audit(paths.stateDir, {
        layer: 'proxy',
        action: 'response.blocked',
        outcome: 'blocked',
        host: normalizeHost(reqUrl.hostname),
        method: req.method,
        path: reqUrl.pathname,
        status: 502,
        reason: 'could not decode response',
      });
      return { statusCode: 502, body: 'AgentGuard: could not decode response.\n' };
    }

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
    audit(paths.stateDir, {
      layer: 'proxy',
      action: 'response.scrubbed',
      outcome: 'allowed',
      host: normalizeHost(reqUrl.hostname),
      method: req.method,
      path: reqUrl.pathname,
    });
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
