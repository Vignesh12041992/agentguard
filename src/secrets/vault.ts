import fs from 'node:fs';
import { createRequire } from 'node:module';
import type { SecretRule } from '../config/policy.js';

// Loaded lazily: containers and headless Linux often have no OS keychain.
// The CJS bundle has require directly; ESM source uses createRequire.
const loadModule =
  typeof require === 'function' ? require : createRequire(import.meta.url);
function entry(service: string, account: string) {
  const { Entry } = loadModule('@napi-rs/keyring') as typeof import('@napi-rs/keyring');
  return new Entry(service, account);
}

/** Windows Credential Manager, macOS Keychain or Linux Secret Service. */
export function setSecret(service: string, account: string, value: string): void {
  entry(service, account).setPassword(value);
}

export function deleteSecret(service: string, account: string): boolean {
  return entry(service, account).deletePassword();
}

export function getSecret(service: string, account: string): string | null {
  try {
    return entry(service, account).getPassword();
  } catch {
    return null;
  }
}

/** Resolve the real value behind a rule. `<VAR>_FILE` supports Docker secrets. */
export function resolveSecret(rule: SecretRule): string | null {
  if (rule.source === 'keyring') return getSecret(rule.keyringService, rule.keyringAccount!);
  const file = process.env[`${rule.envVar}_FILE`];
  if (file) {
    try {
      return fs.readFileSync(file, 'utf-8').trim() || null;
    } catch {
      return null;
    }
  }
  return process.env[rule.envVar!] || null;
}
