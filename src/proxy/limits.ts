/** Per-host request body size and rate limits. */
import { AgentGuardPolicy, hostMatches } from '../config/policy.js';

export interface HostLimits {
  maxBodyBytes: number;
  maxRequestsPerMinute: number;
}

/** First matching `limits` entry replaces the proxy defaults for that host. */
export function limitsFor(policy: AgentGuardPolicy, host: string): HostLimits {
  const entry = policy.limits.find((limit) => hostMatches(host, [limit.host]));
  return {
    maxBodyBytes: entry?.maxBodyBytes ?? policy.proxy.maxBodyBytes,
    maxRequestsPerMinute: entry?.maxRequestsPerMinute ?? policy.proxy.maxRequestsPerMinute,
  };
}

/** In-memory sliding one-minute window per host. 0 means no limit. */
export class RateLimiter {
  private hits = new Map<string, number[]>();

  allow(host: string, perMinute: number, now = Date.now()): boolean {
    if (perMinute <= 0) return true;
    const cutoff = now - 60_000;
    const recent = (this.hits.get(host) ?? []).filter((t) => t > cutoff);
    if (recent.length >= perMinute) {
      this.hits.set(host, recent);
      return false;
    }
    recent.push(now);
    this.hits.set(host, recent);
    return true;
  }
}
