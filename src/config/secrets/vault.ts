import { Entry } from '@napi-rs/keyring';

export function setSecret(service: string, account: string, secretValue: string): void {
  const entry = new Entry(service, account);
  entry.setPassword(secretValue);
}

export function getSecret(service: string, account: string): string | null {
  try {
    const entry = new Entry(service, account);
    return entry.getPassword();
  } catch {
    return null;
  }
}
