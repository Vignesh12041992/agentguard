#!/usr/bin/env node
try {
  const { main } = await import('../dist/index.js');
  await main();
} catch (err) {
  console.error(`AgentGuard: ${err instanceof Error ? err.message : err}`);
  process.exit(1);
}
