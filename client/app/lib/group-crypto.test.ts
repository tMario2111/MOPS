import { describe, expect, it } from 'vitest';
import sodium from 'libsodium-wrappers-sumo';

import {
  decryptGroupInfo,
  encryptGroupInfo,
  normalizeGroupInfo,
  wrapGroupKey,
} from './group-crypto';
import { unwrapChatKey } from './message-crypto';

const BASE64_VARIANT = 7;
const CHAT_ID = '45b32770-ac7e-41e5-bf3d-b7f6d2e31cf4';
const ADMIN_ID = '67ab9e75-3784-4d41-a282-2ffddcb61af8';

async function setup() {
  await sodium.ready;
  const signer = sodium.crypto_sign_keypair();
  const chatKey = sodium.randombytes_buf(32);
  const signingPublicKey = sodium.to_base64(signer.publicKey, BASE64_VARIANT);
  const info = await encryptGroupInfo(
    { name: '  Book club ', description: 'Monthly reads' },
    CHAT_ID,
    3,
    ADMIN_ID,
    chatKey,
    signer.privateKey
  );
  return { signer, chatKey, signingPublicKey, info };
}

function flip(value: string): string {
  const bytes = sodium.from_base64(value, BASE64_VARIANT);
  bytes[0] ^= 1;
  return sodium.to_base64(bytes, BASE64_VARIANT);
}

describe('group crypto', () => {
  it('encrypts, signs, verifies and decrypts group info', async () => {
    const { chatKey, signingPublicKey, info } = await setup();

    expect(info.epoch).toBe(3);
    expect(info.updated_by).toBe(ADMIN_ID);
    expect(info.ciphertext).not.toContain('Book club');
    await expect(decryptGroupInfo(info, CHAT_ID, chatKey, signingPublicKey)).resolves.toEqual({
      name: 'Book club',
      description: 'Monthly reads',
    });
  });

  it('rejects tampered info, another epoch, another chat, a wrong key or signer', async () => {
    const { chatKey, signingPublicKey, info } = await setup();
    const otherSigner = sodium.crypto_sign_keypair();

    await expect(
      decryptGroupInfo(
        { ...info, ciphertext: flip(info.ciphertext) },
        CHAT_ID,
        chatKey,
        signingPublicKey
      )
    ).rejects.toThrow('verification failed');
    await expect(
      decryptGroupInfo({ ...info, epoch: 4 }, CHAT_ID, chatKey, signingPublicKey)
    ).rejects.toThrow('verification failed');
    await expect(
      decryptGroupInfo({ ...info, updated_by: CHAT_ID }, CHAT_ID, chatKey, signingPublicKey)
    ).rejects.toThrow('verification failed');
    await expect(decryptGroupInfo(info, ADMIN_ID, chatKey, signingPublicKey)).rejects.toThrow(
      'verification failed'
    );
    await expect(
      decryptGroupInfo(
        info,
        CHAT_ID,
        chatKey,
        sodium.to_base64(otherSigner.publicKey, BASE64_VARIANT)
      )
    ).rejects.toThrow('verification failed');
    await expect(
      decryptGroupInfo(info, CHAT_ID, sodium.randombytes_buf(32), signingPublicKey)
    ).rejects.toThrow('decryption failed');
  });

  it('decrypts info whose signer is gone, but only with the chat key', async () => {
    const { chatKey, info } = await setup();
    const unsigned = { ...info, updated_by: null };

    await expect(decryptGroupInfo(unsigned, CHAT_ID, chatKey, null)).resolves.toEqual({
      name: 'Book club',
      description: 'Monthly reads',
    });
    await expect(
      decryptGroupInfo({ ...unsigned, ciphertext: flip(info.ciphertext) }, CHAT_ID, chatKey, null)
    ).rejects.toThrow('decryption failed');
    await expect(
      decryptGroupInfo(unsigned, CHAT_ID, sodium.randombytes_buf(32), null)
    ).rejects.toThrow('decryption failed');
    // Info that names a signer is never accepted without their key.
    await expect(decryptGroupInfo(info, CHAT_ID, chatKey, null)).rejects.toThrow(
      'signer is unknown'
    );
  });

  it('validates names and descriptions', () => {
    expect(() => normalizeGroupInfo({ name: '   ', description: '' })).toThrow(
      'Enter a group name'
    );
    expect(() => normalizeGroupInfo({ name: 'x'.repeat(65), description: '' })).toThrow(
      'at most 64'
    );
    expect(() => normalizeGroupInfo({ name: 'ok', description: 'x'.repeat(501) })).toThrow(
      'at most 500'
    );
  });

  it('wraps the chat key for every member', async () => {
    await sodium.ready;
    const chatKey = sodium.randombytes_buf(32);
    const alice = sodium.crypto_box_keypair();
    const bob = sodium.crypto_box_keypair();
    const wrapped = await wrapGroupKey(chatKey, [
      { id: 'alice', public_key: sodium.to_base64(alice.publicKey, BASE64_VARIANT) },
      { id: 'bob', public_key: sodium.to_base64(bob.publicKey, BASE64_VARIANT) },
    ]);

    expect(wrapped.map((item) => item.user_id)).toEqual(['alice', 'bob']);
    const opened = await unwrapChatKey(
      wrapped[1].wrapped_key,
      sodium.to_base64(bob.publicKey, BASE64_VARIANT),
      bob.privateKey
    );
    expect(Array.from(opened)).toEqual(Array.from(chatKey));
  });
});
