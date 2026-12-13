import { loadPolicy } from './config/policy.js';
import { startEgressProxy } from './proxy/egress-proxy.js';

async function main() {
  const policy = loadPolicy();
  await startEgressProxy(policy);
}

main().catch((err) => {
  console.error('AgentGuard failed to start:', err);
  process.exit(1);
});
