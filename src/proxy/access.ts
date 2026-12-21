/** Which methods and paths the agent may use on each host. Deny by default. */
import { AgentGuardPolicy, hostMatches } from '../config/policy.js';

const BODYLESS = ['GET', 'HEAD', 'OPTIONS'];
const OVERRIDE_HEADERS = ['x-http-method-override', 'x-http-method', 'x-method-override'];

/** `*` matches within one path segment; a `**` segment matches any number. */
export function pathAllowed(path: string, pattern: string): boolean {
  if (pattern === '/**') return true;
  // An encoded slash could be decoded upstream into a different path.
  if (/%2f|%5c|\\/i.test(path)) return false;
  const have = path.split('/');
  const want = pattern.split('/');
  const match = (p: number, w: number): boolean => {
    if (w === want.length) return p === have.length;
    if (want[w] === '**') return match(p, w + 1) || (p < have.length && match(p + 1, w));
    if (p === have.length) return false;
    const segment = want[w].split('*').map((s) => s.replace(/[.+?^${}()|[\]\\]/g, '\\$&')).join('.*');
    // A wildcard never matches an empty segment.
    if (want[w] === '*' && have[p] === '') return false;
    return new RegExp(`^${segment}$`).test(have[p]) && match(p + 1, w + 1);
  };
  return match(0, 0);
}

export interface OutboundRequest {
  method: string;
  /** Exactly as received, before any normalisation. */
  url: string;
  headers: Record<string, unknown>;
  bodyLength: number;
}

/** Returns why the request is refused, or null if it may be sent. */
export function checkAccess(request: OutboundRequest, host: string, policy: AgentGuardPolicy): string | null {
  const method = request.method.toUpperCase();
  if (request.url.length > policy.proxy.maxUrlLength) {
    return `URL is longer than ${policy.proxy.maxUrlLength} characters.`;
  }
  if (OVERRIDE_HEADERS.some((h) => h in request.headers)) return 'method override headers are not allowed.';
  if (BODYLESS.includes(method) && request.bodyLength > 0) return `${method} requests may not carry a body.`;

  const rawPath = request.url.replace(/^[a-z]+:\/\/[^/?#]*/i, '').split(/[?#]/)[0] || '/';
  const path = new URL(request.url).pathname;
  if (rawPath !== path && /(^|\/)(\.|%2e){1,2}(\/|$)/i.test(rawPath)) return 'path contains "." or ".." segments.';

  const entries = policy.access.filter((a) => hostMatches(host, [a.host]));
  const allowed = entries.length
    ? entries.some((entry) =>
        entry.allow.some(
          (rule) =>
            (rule.methods.includes(method) || rule.methods.includes('*')) &&
            rule.paths.some((pattern) => pathAllowed(path, pattern)),
        ),
      )
    : policy.proxy.defaultMethods.includes(method) || policy.proxy.defaultMethods.includes('*');
  return allowed ? null : `${method} ${path} is not allowed on ${host}. Add it under "access" in the policy.`;
}
