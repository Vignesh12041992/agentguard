import fs from 'node:fs';
import path from 'node:path';

/** Lockdown is a file, so the proxy, hook and MCP wrapper all see it. */
const lockFile = (stateDir: string) => path.join(stateDir, 'lockdown');

export function isLockedDown(stateDir: string): boolean {
  return fs.existsSync(lockFile(stateDir));
}

/** Keep generated files (including the CA key) out of the user's repository. */
export function ignoreInGit(dir: string): void {
  const file = path.join(dir, '.gitignore');
  if (!fs.existsSync(file)) fs.writeFileSync(file, '*\n');
}

export function lockDown(stateDir: string, reason: string): void {
  fs.mkdirSync(stateDir, { recursive: true });
  ignoreInGit(stateDir);
  fs.writeFileSync(lockFile(stateDir), `${new Date().toISOString()} ${reason}\n`, { flag: 'a' });
}

export function unlock(stateDir: string): void {
  fs.rmSync(lockFile(stateDir), { force: true });
}
