/** Dry-run policy checks used by `agentguard-proxy check`. */
import { checkAccess, pathAllowed } from '../proxy/access.js';
import { HostLimits, limitsFor } from '../proxy/limits.js';
import { resolveSecret } from '../secrets/vault.js';
import { isLockedDown } from './lockdown.js';
import { AgentGuardPolicy, hostMatches, normalizeHost, Paths } from './policy.js';

export interface RequestCheck {
  method: string;
  url: string;
  host: string;
  path: string;
  allowed: boolean;
  reason?: string;
  passthrough: boolean;
  requestLimit: HostLimits;
  secret?: { name: string; available: boolean; pathAllowed: boolean };
  lockedDown: boolean;
}

export function checkRequest(
  policy: AgentGuardPolicy,
  paths: Paths,
  methodInput: string,
  urlInput: string,
): RequestCheck {
  if (!/^[A-Za-z]+$/.test(methodInput)) throw new Error(`Invalid HTTP method "${methodInput}".`);
  let url: URL;
  try {
    url = new URL(urlInput);
  } catch {
    throw new Error(`Invalid URL "${urlInput}". Include https:// (for example https://api.github.com/user).`);
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw new Error(`Unsupported URL protocol "${url.protocol}". Use http:// or https://.`);
  }

  const method = methodInput.toUpperCase();
  const host = normalizeHost(url.hostname);
  const requestPath = url.pathname;
  const result: RequestCheck = {
    method,
    url: urlInput,
    host,
    path: requestPath,
    allowed: false,
    passthrough: hostMatches(host, policy.proxy.passthrough),
    requestLimit: limitsFor(policy, host),
    lockedDown: isLockedDown(paths.stateDir),
  };

  // Only HTTPS requests to the rule's host and port can receive a secret.
  if (url.protocol === 'https:' && !result.passthrough) {
    const rule = policy.secrets.find(
      (r) => r.targetHost === host && r.targetPort === Number(url.port || 443),
    );
    if (rule) {
      result.secret = {
        name: rule.keyringAccount ?? rule.envVar!,
        available: !!resolveSecret(rule),
        pathAllowed: rule.targetPaths.some((pattern) => pathAllowed(requestPath, pattern)),
      };
    }
  }

  // Passthrough hosts are tunnelled untouched, even during lockdown (see Security model).
  if (result.passthrough) {
    result.allowed = true;
    return result;
  }
  if (result.lockedDown) {
    result.reason = 'AgentGuard is locked down. Run "agentguard-proxy unlock".';
    return result;
  }
  if (!hostMatches(host, [...policy.proxy.allowlist, ...policy.proxy.passthrough])) {
    result.reason = `egress to ${host} is blocked by policy.`;
    return result;
  }
  const refused = checkAccess({ method, url: urlInput, headers: {}, bodyLength: 0 }, host, policy);
  if (refused) {
    result.reason = refused;
    return result;
  }
  result.allowed = true;
  return result;
}

export function summarizePolicy(policy: AgentGuardPolicy, paths: Paths) {
  return {
    policyFile: paths.policyFile,
    allowlist: policy.proxy.allowlist.length,
    passthrough: policy.proxy.passthrough.length,
    accessHosts: policy.access.length,
    limitHosts: policy.limits.length,
    defaultBodyLimit: policy.proxy.maxBodyBytes,
    defaultRateLimit: policy.proxy.maxRequestsPerMinute,
    secrets: {
      total: policy.secrets.length,
      available: policy.secrets.filter((rule) => !!resolveSecret(rule)).length,
    },
    lockedDown: isLockedDown(paths.stateDir),
  };
}
