import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { audit, auditLogPath } from '../src/audit/log.js';

test('audit appends JSON lines and keeps state dir out of git', () => {
  const stateDir = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'ag-audit-')), '.agentguard');
  audit(stateDir, { layer: 'proxy', action: 'request.allowed', outcome: 'allowed', host: 'api.github.com', method: 'GET', path: '/user' });
  audit(stateDir, { layer: 'hook', action: 'tool.blocked', outcome: 'blocked', tool: 'Bash', reason: 'forbidden' });

  assert.equal(fs.readFileSync(path.join(stateDir, '.gitignore'), 'utf-8'), '*\n');
  const lines = fs.readFileSync(auditLogPath(stateDir), 'utf-8').trim().split('\n').map((line) => JSON.parse(line));
  assert.equal(lines.length, 2);
  assert.match(lines[0].time, /^\d{4}-\d{2}-\d{2}T/);
  assert.equal(lines[0].action, 'request.allowed');
  assert.equal(lines[0].secret, undefined);
  assert.equal(lines[1].tool, 'Bash');
  assert.equal(lines[1].reason, 'forbidden');
});

test('audit failures are swallowed so logging cannot break enforcement', () => {
  const file = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'ag-audit-bad-')), 'not-a-dir');
  fs.writeFileSync(file, 'x');
  assert.doesNotThrow(() => audit(file, { layer: 'mcp', action: 'tool.allowed' }));
});
