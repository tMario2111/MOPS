import { describe, expect, it } from 'vitest';
import sodium from 'libsodium-wrappers-sumo';
import {
  decryptTextMessage,
  encryptTextMessage,
  unwrapChatKey,
  wrapChatKey,
} from './message-crypto';

const BASE64_VARIANT = 7;

describe('message crypto', () => {
  it('wraps chat keys and encrypts, signs, verifies, and decrypts text', async () => {
    await sodium.ready;
    const identity = sodium.crypto_box_keypair();
    const chatKey = sodium.randombytes_buf(32);
    const wrapped = await wrapChatKey(
      chatKey,
      sodium.to_base64(identity.publicKey, BASE64_VARIANT)
    );
    const unwrapped = await unwrapChatKey(
      wrapped,
      sodium.to_base64(identity.publicKey, BASE64_VARIANT),
      identity.privateKey
    );
    expect(Array.from(unwrapped)).toEqual(Array.from(chatKey));

    const signingIdentity = sodium.crypto_sign_keypair();
    const message = await encryptTextMessage(
      'hello from the client',
      '45b32770-ac7e-41e5-bf3d-b7f6d2e31cf4',
      1,
      '0d2df5f0-bf95-4c8f-b011-4544c0bbdcbb',
      '67ab9e75-3784-4d41-a282-2ffddcb61af8',
      chatKey,
      signingIdentity.privateKey
    );

    await expect(
      decryptTextMessage(
        message,
        '45b32770-ac7e-41e5-bf3d-b7f6d2e31cf4',
        chatKey,
        sodium.to_base64(signingIdentity.publicKey, BASE64_VARIANT)
      )
    ).resolves.toBe('hello from the client');

    const ciphertext = sodium.from_base64(message.ciphertext, BASE64_VARIANT);
    ciphertext[0] ^= 1;
    const altered = { ...message, ciphertext: sodium.to_base64(ciphertext, BASE64_VARIANT) };
    await expect(
      decryptTextMessage(
        altered,
        '45b32770-ac7e-41e5-bf3d-b7f6d2e31cf4',
        chatKey,
        sodium.to_base64(signingIdentity.publicKey, BASE64_VARIANT)
      )
    ).rejects.toThrow('Message signature verification failed.');

    sodium.memzero(identity.privateKey);
    sodium.memzero(signingIdentity.privateKey);
    sodium.memzero(chatKey);
    sodium.memzero(unwrapped);
    sodium.memzero(ciphertext);
  });
});
