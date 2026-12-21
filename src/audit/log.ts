/** Append-only JSON lines log of policy decisions. Never pass real secrets. */
import fs from 'node:fs';
import path from 'node:path';
import { ignoreInGit } from '../config/lockdown.js';

export type AuditLayer = 'proxy' | 'hook' | 'mcp';

export interface AuditEvent {
  layer: AuditLayer;
  action: string;
  outcome?: 'allowed' | 'blocked';
  host?: string;
  method?: string;
  path?: string;
  tool?: string;
  status?: number;
  reason?: string;
  /** Name of a secret rule (account/env var), never its value. */
  secret?: string;
}

export const auditLogPath = (stateDir: string) => path.join(stateDir, 'audit.jsonl');

export function audit(stateDir: string, event: AuditEvent): void {
  try {
    fs.mkdirSync(stateDir, { recursive: true });
    ignoreInGit(stateDir);
    fs.appendFileSync(auditLogPath(stateDir), `${JSON.stringify({ time: new Date().toISOString(), ...event })}\n`);
  } catch {
    // Auditing must never break enforcement.
  }
}
