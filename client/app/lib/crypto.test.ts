// @vitest-environment node

import { describe, expect, it } from 'vitest';

import { decryptAccountKeys, generateAccountKeys, rewrapAccountKeys } from './crypto';

describe('account key wrapping', () => {
  it('re-wraps the same private keys under a new password', async () => {
    const original = await generateAccountKeys('the original password');
    const privateKeys = await decryptAccountKeys('the original password', original);

    const rewrapped = await rewrapAccountKeys(privateKeys, original, 'the brand new password');

    expect(rewrapped.publicX25519Key).toBe(original.publicX25519Key);
    expect(rewrapped.publicEd25519Key).toBe(original.publicEd25519Key);
    expect(rewrapped.keyWrapSalt).not.toBe(original.keyWrapSalt);
    expect(rewrapped.keyWrapNonce).not.toBe(original.keyWrapNonce);
    expect(rewrapped.wrappedX25519PrivateKey).not.toBe(original.wrappedX25519PrivateKey);

    const unlocked = await decryptAccountKeys('the brand new password', rewrapped);
    expect(Array.from(unlocked.x25519PrivateKey)).toEqual(Array.from(privateKeys.x25519PrivateKey));
    expect(Array.from(unlocked.ed25519PrivateKey)).toEqual(
      Array.from(privateKeys.ed25519PrivateKey)
    );
    await expect(decryptAccountKeys('the original password', rewrapped)).rejects.toThrow();
  }, 60_000);

  it('refuses an empty new password', async () => {
    const privateKeys = {
      x25519PrivateKey: new Uint8Array(32),
      ed25519PrivateKey: new Uint8Array(64),
    };
    await expect(
      rewrapAccountKeys(privateKeys, { publicX25519Key: 'x', publicEd25519Key: 'e' }, '')
    ).rejects.toThrow('Password must not be empty.');
  });
});
