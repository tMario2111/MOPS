// @vitest-environment node

import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import sodium from 'libsodium-wrappers-sumo';
import {
  createSignedImageMessage,
  decryptImageBytes,
  decryptImageMetadata,
  decryptTextMessage,
  encryptImageBytes,
  encryptTextMessage,
  MAX_IMAGE_BYTES,
  MAX_IMAGE_LABEL,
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

  describe('image messages', () => {
    const chatId = '45b32770-ac7e-41e5-bf3d-b7f6d2e31cf4';
    const messageId = '0d2df5f0-bf95-4c8f-b011-4544c0bbdcbb';
    const senderId = '67ab9e75-3784-4d41-a282-2ffddcb61af8';
    const otherId = 'a788a286-982b-4efb-9709-78e7361f5a67';
    const epoch = 1;
    const blobId = '6e8d5eae-26a4-485e-8d42-e656b8f445c5';
    const blobUrl = `/api/chats/${chatId}/attachments/${blobId}`;
    const mimeType = 'image/png';
    const clientTimestamp = '2026-11-28T12:30:00.000Z';
    const originalBytes = Uint8Array.of(0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a);
    let chatKey: Uint8Array;
    let signingIdentity: { publicKey: Uint8Array; privateKey: Uint8Array };

    beforeEach(async () => {
      await sodium.ready;
      chatKey = sodium.randombytes_buf(32);
      signingIdentity = sodium.crypto_sign_keypair();
    });

    afterEach(() => {
      sodium.memzero(chatKey);
      sodium.memzero(signingIdentity.privateKey);
    });

    async function createImageFixture() {
      const file = new File([originalBytes], 'test.png', { type: mimeType });
      const { encryptedBytes, fileNonce } = await encryptImageBytes(
        file,
        chatId,
        epoch,
        messageId,
        senderId,
        chatKey
      );
      const envelope = await createSignedImageMessage({
        messageId,
        chatId,
        epoch,
        senderId,
        blobUrl,
        mimeType,
        fileNonce,
        chatKey,
        signingPrivateKey: signingIdentity.privateKey,
        clientTimestamp,
      });
      const signingPublicKey = sodium.to_base64(signingIdentity.publicKey, BASE64_VARIANT);
      return { encryptedBytes, fileNonce, envelope, signingPublicKey };
    }

    it('encrypts the image and its metadata and recovers the original bytes', async () => {
      const { encryptedBytes, fileNonce, envelope, signingPublicKey } = await createImageFixture();

      expect(encryptedBytes).not.toEqual(originalBytes);
      expect(envelope).toMatchObject({
        id: messageId,
        epoch,
        sender_id: senderId,
        type: 'image',
        client_timestamp: clientTimestamp,
      });
      expect(JSON.stringify(envelope)).not.toContain(blobUrl);
      expect(JSON.stringify(envelope)).not.toContain(mimeType);

      const metadata = await decryptImageMetadata(envelope, chatId, chatKey, signingPublicKey);
      expect(metadata).toEqual({ blobUrl, mimeType, fileNonce });

      const image = await decryptImageBytes(encryptedBytes, metadata, envelope, chatId, chatKey);
      expect(image.type).toBe(mimeType);
      expect(new Uint8Array(await image.arrayBuffer())).toEqual(originalBytes);
    });

    it('rejects tampered encrypted metadata during signature verification', async () => {
      const { envelope, signingPublicKey } = await createImageFixture();
      const ciphertext = sodium.from_base64(envelope.ciphertext, BASE64_VARIANT);
      ciphertext[0] ^= 1;
      const altered = { ...envelope, ciphertext: sodium.to_base64(ciphertext, BASE64_VARIANT) };

      await expect(
        decryptImageMetadata(altered, chatId, chatKey, signingPublicKey)
      ).rejects.toThrow(/message signature verification failed/i);
    });

    it('rejects metadata when it is verified with a different signing key', async () => {
      const { envelope } = await createImageFixture();
      const otherIdentity = sodium.crypto_sign_keypair();
      const otherPublicKey = sodium.to_base64(otherIdentity.publicKey, BASE64_VARIANT);
      sodium.memzero(otherIdentity.privateKey);

      await expect(decryptImageMetadata(envelope, chatId, chatKey, otherPublicKey)).rejects.toThrow(
        /message signature verification failed/i
      );
    });

    it('rejects tampering with the encrypted attachment bytes', async () => {
      const { encryptedBytes, envelope, signingPublicKey } = await createImageFixture();
      const metadata = await decryptImageMetadata(envelope, chatId, chatKey, signingPublicKey);
      const altered = new Uint8Array(encryptedBytes);
      altered[0] ^= 1;

      await expect(decryptImageBytes(altered, metadata, envelope, chatId, chatKey)).rejects.toThrow(
        /image decryption failed/i
      );
    });

    it.each([
      ['conversation', otherId, messageId],
      ['message', chatId, otherId],
    ] as const)(
      'rejects attachment bytes reused in a different %s',
      async (_label, targetChatId, targetMessageId) => {
        const { encryptedBytes, envelope, signingPublicKey } = await createImageFixture();
        const metadata = await decryptImageMetadata(envelope, chatId, chatKey, signingPublicKey);
        const targetEnvelope = { ...envelope, id: targetMessageId };

        await expect(
          decryptImageBytes(encryptedBytes, metadata, targetEnvelope, targetChatId, chatKey)
        ).rejects.toThrow(/image decryption failed/i);
      }
    );

    it.each([
      {
        name: 'non-image file',
        type: 'text/plain',
        size: 1,
        error: 'Selected file must be an image',
      },
      { name: 'empty image', type: mimeType, size: 0, error: MAX_IMAGE_LABEL },
      {
        name: 'oversized image',
        type: mimeType,
        size: MAX_IMAGE_BYTES + 1,
        error: MAX_IMAGE_LABEL,
      },
    ])('rejects a $name before encryption', async ({ type, size, error }) => {
      const file = new File([new Uint8Array(size)], 'test-file', { type });

      await expect(
        encryptImageBytes(file, chatId, epoch, messageId, senderId, chatKey)
      ).rejects.toThrow(error);
    });
  });
});
