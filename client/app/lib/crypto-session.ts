import { clearPrivateKeys, type AccountPrivateKeys } from './crypto';

let activePrivateKeys: AccountPrivateKeys | null = null;

export function setActivePrivateKeys(keys: AccountPrivateKeys): void {
  clearActivePrivateKeys();
  activePrivateKeys = keys;
}

export function getActivePrivateKeys(): AccountPrivateKeys | null {
  return activePrivateKeys;
}

export function clearActivePrivateKeys(): void {
  if (activePrivateKeys !== null) {
    clearPrivateKeys(activePrivateKeys);
    activePrivateKeys = null;
  }
}

if (typeof window !== 'undefined') {
  window.addEventListener('pagehide', clearActivePrivateKeys);
}
