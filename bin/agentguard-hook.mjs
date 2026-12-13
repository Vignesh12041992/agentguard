#!/usr/bin/env node
// Zero-dependency launcher: if anything fails to load, BLOCK (exit 2).
try {
  const { runHook } = await import('../dist/firewall/hook-guard.js');
  runHook();
} catch (err) {
  console.error(`BLOCKED by AgentGuard (failing closed): ${err.message}\nRun "npm install" in the AgentGuard folder.`);
  process.exitCode = 2;
}
