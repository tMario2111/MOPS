import sodium from 'libsodium-wrappers-sumo';
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';

import {
  acceptContactKeys,
  contactKeyStatus,
  ContactKeyStoreError,
  loadContactKeys,
  matchesAccountKeys,
  rememberNewContacts,
  safetyNumber,
  saveContactKeys,
} from './contact-keys';

const alice = {
  id: 'alice-id',
  keys: { public_key: 'alice-x25519', signing_public_key: 'alice-ed' },
};
const bob = { id: 'bob-id', keys: { public_key: 'bob-x25519', signing_public_key: 'bob-ed' } };
const accountKey = new Uint8Array(32).fill(7);

// libsodium rejects jsdom's typed arrays, so these tests run in Node with an
// in-memory localStorage.
const storage = new Map<string, string>();
beforeAll(() => {
  vi.stubGlobal('window', {
    localStorage: {
      getItem: (key: string) => storage.get(key) ?? null,
      setItem: (key: string, value: string) => storage.set(key, value),
      clear: () => storage.clear(),
    },
  });
});
afterAll(() => {
  vi.unstubAllGlobals();
});

describe('contact key status', () => {
  it('moves from new to unverified, verified and changed', () => {
    expect(contactKeyStatus({}, bob.id, bob.keys)).toBe('new');

    const accepted = acceptContactKeys({}, bob.id, bob.keys, false);
    expect(contactKeyStatus(accepted, bob.id, bob.keys)).toBe('unverified');
    expect(
      contactKeyStatus(acceptContactKeys(accepted, bob.id, bob.keys, true), bob.id, bob.keys)
    ).toBe('verified');

    expect(contactKeyStatus(accepted, bob.id, { ...bob.keys, public_key: 'other' })).toBe(
      'changed'
    );
    expect(contactKeyStatus(accepted, bob.id, { ...bob.keys, signing_public_key: 'other' })).toBe(
      'changed'
    );
  });

  it('does not treat inherited object properties as contacts', () => {
    expect(contactKeyStatus({}, 'constructor', bob.keys)).toBe('new');
  });

  it('remembers only contacts it has not seen', () => {
    const verified = acceptContactKeys({}, bob.id, bob.keys, true);

    expect(rememberNewContacts(verified, [bob])).toBe(verified);
    expect(rememberNewContacts(verified, [{ ...bob, keys: alice.keys }])).toBe(verified);
    expect(rememberNewContacts(verified, [alice, bob])).toEqual({
      ...verified,
      [alice.id]: { ...alice.keys, verified: false },
    });
  });
});

describe('contact key storage', () => {
  afterEach(() => {
    window.localStorage.clear();
  });

  it('round-trips encrypted records per account', async () => {
    const records = acceptContactKeys({}, bob.id, bob.keys, true);

    expect(await loadContactKeys(alice.id, accountKey)).toEqual({});
    await saveContactKeys(alice.id, accountKey, records);

    const stored = window.localStorage.getItem(`mops/contact-keys/v1/${alice.id}`) ?? '';
    expect(stored).not.toContain(bob.id);
    expect(stored).not.toContain(bob.keys.public_key);
    expect(await loadContactKeys(alice.id, accountKey)).toEqual(records);
  });

  it('rejects records it cannot authenticate', async () => {
    await saveContactKeys(alice.id, accountKey, acceptContactKeys({}, bob.id, bob.keys, true));
    const stored = window.localStorage.getItem(`mops/contact-keys/v1/${alice.id}`) ?? '';

    await expect(loadContactKeys(alice.id, new Uint8Array(32).fill(8))).rejects.toBeInstanceOf(
      ContactKeyStoreError
    );

    // Records copied to another account do not decrypt there.
    window.localStorage.setItem(`mops/contact-keys/v1/${bob.id}`, stored);
    await expect(loadContactKeys(bob.id, accountKey)).rejects.toBeInstanceOf(ContactKeyStoreError);

    window.localStorage.setItem(`mops/contact-keys/v1/${alice.id}`, 'not json');
    await expect(loadContactKeys(alice.id, accountKey)).rejects.toBeInstanceOf(
      ContactKeyStoreError
    );
  });

  it.each([
    ['an array', []],
    ['a record with missing fields', { [bob.id]: { public_key: 'key' } }],
    ['a null record', { [bob.id]: null }],
  ])('rejects %s', async (_name, value) => {
    // Encrypt a valid envelope around a plaintext with the wrong shape.
    await saveContactKeys(
      alice.id,
      accountKey,
      value as unknown as Parameters<typeof saveContactKeys>[2]
    );
    await expect(loadContactKeys(alice.id, accountKey)).rejects.toBeInstanceOf(
      ContactKeyStoreError
    );
  });
});

describe('account key check', () => {
  async function account() {
    await sodium.ready;
    const box = sodium.crypto_box_keypair();
    const sign = sodium.crypto_sign_keypair();
    return {
      keys: {
        public_key: sodium.to_base64(box.publicKey, 7),
        signing_public_key: sodium.to_base64(sign.publicKey, 7),
      },
      privateKeys: { x25519PrivateKey: box.privateKey, ed25519PrivateKey: sign.privateKey },
    };
  }

  it('accepts the public keys of the unlocked private keys', async () => {
    const { keys, privateKeys } = await account();
    expect(await matchesAccountKeys(keys, privateKeys)).toBe(true);
  });

  it('rejects public keys that belong to another account', async () => {
    const mine = await account();
    const other = await account();

    expect(
      await matchesAccountKeys(
        { ...mine.keys, public_key: other.keys.public_key },
        mine.privateKeys
      )
    ).toBe(false);
    expect(
      await matchesAccountKeys(
        { ...mine.keys, signing_public_key: other.keys.signing_public_key },
        mine.privateKeys
      )
    ).toBe(false);
  });

  it('rejects malformed keys', async () => {
    const { keys, privateKeys } = await account();

    expect(await matchesAccountKeys({ ...keys, public_key: '***' }, privateKeys)).toBe(false);
    expect(await matchesAccountKeys({ ...keys, signing_public_key: 'AAAA' }, privateKeys)).toBe(
      false
    );
    expect(
      await matchesAccountKeys(keys, { ...privateKeys, x25519PrivateKey: new Uint8Array(4) })
    ).toBe(false);
  });
});

describe('safety number', () => {
  it('is the same for both users and has twelve groups of five digits', async () => {
    const forAlice = await safetyNumber(alice, bob);

    expect(await safetyNumber(bob, alice)).toBe(forAlice);
    expect(forAlice).toMatch(/^\d{5}( \d{5}){11}$/);
  });

  it('changes when either key changes', async () => {
    const original = await safetyNumber(alice, bob);

    expect(
      await safetyNumber(alice, { ...bob, keys: { ...bob.keys, public_key: 'new-x25519' } })
    ).not.toBe(original);
    expect(
      await safetyNumber(alice, { ...bob, keys: { ...bob.keys, signing_public_key: 'new-ed' } })
    ).not.toBe(original);
  });
});
