import { test } from 'node:test';
import assert from 'node:assert/strict';
import { PolicySchema } from '../src/config/policy.js';
import { limitsFor, RateLimiter } from '../src/proxy/limits.js';

test('limits use defaults and the first matching per-host override', () => {
  const policy = PolicySchema.parse({
    proxy: {
      allowlist: ['api.github.com'],
      maxBodyBytes: 1000,
      maxRequestsPerMinute: 20,
    },
    limits: [
      { host: '*.github.com', maxBodyBytes: 500 },
      { host: 'api.github.com', maxRequestsPerMinute: 5 },
    ],
    firewall: {},
  });
  // First match wins: *.github.com replaces both defaults, even for api.github.com.
  assert.deepEqual(limitsFor(policy, 'api.github.com'), { maxBodyBytes: 500, maxRequestsPerMinute: 20 });
  assert.deepEqual(limitsFor(policy, 'github.com'), { maxBodyBytes: 1000, maxRequestsPerMinute: 20 });

  const exact = PolicySchema.parse({
    proxy: { allowlist: ['api.github.com'] },
    limits: [{ host: 'api.github.com', maxRequestsPerMinute: 5 }],
    firewall: {},
  });
  assert.deepEqual(limitsFor(exact, 'api.github.com'), { maxBodyBytes: 10485760, maxRequestsPerMinute: 5 });
});

test('rate limiter allows up to the limit per minute and resets after the window', () => {
  const limiter = new RateLimiter();
  const start = 1_000_000;
  assert.equal(limiter.allow('a.test', 2, start), true);
  assert.equal(limiter.allow('a.test', 2, start + 1000), true);
  assert.equal(limiter.allow('a.test', 2, start + 2000), false);
  assert.equal(limiter.allow('b.test', 2, start + 2000), true);
  assert.equal(limiter.allow('a.test', 2, start + 61_000), true);
  assert.equal(limiter.allow('a.test', 0, start), true);
});

test('policy rejects negative limits', () => {
  assert.throws(() =>
    PolicySchema.parse({ proxy: { allowlist: [], maxBodyBytes: -1, maxRequestsPerMinute: 0 }, firewall: {} }),
  );
  assert.throws(() =>
    PolicySchema.parse({ proxy: { allowlist: [] }, limits: [{ host: 'a.test', maxRequestsPerMinute: -2 }], firewall: {} }),
  );
});
