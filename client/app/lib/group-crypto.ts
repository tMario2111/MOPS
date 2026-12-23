import sodium from 'libsodium-wrappers-sumo';

import { MessageCryptoError, wrapChatKey } from './message-crypto';

const BASE64_VARIANT = 7;
const CHAT_KEY_BYTES = 32;
const NONCE_BYTES = 24;
const SIGNATURE_BYTES = 64;
/** Group names are short labels; descriptions are a few lines at most. */
export const MAX_GROUP_NAME_LENGTH = 64;
export const MAX_GROUP_DESCRIPTION_LENGTH = 500;

/** The group name and description, as members see them. */
export interface GroupInfo {
  name: string;
  description: string;
}

/** Group info as the server stores it: encrypted under the epoch's chat key and signed. */
export interface EncryptedGroupInfo {
  ciphertext: string;
  nonce: string;
  signature: string;
  epoch: number;
  /**
   * The member who signed the info, or null when that member's signing key is
   * gone because they deleted their account or reset their password.
   */
  updated_by: string | null;
}

export interface GroupKeyRecipient {
  id: string;
  public_key: string;
}

function encode(bytes: Uint8Array): string {
  return sodium.to_base64(bytes, BASE64_VARIANT);
}

function decode(value: string, field: string): Uint8Array {
  try {
    const bytes = sodium.from_base64(value, BASE64_VARIANT);
    if (bytes.length === 0) {
      throw new Error('empty value');
    }
    return bytes;
  } catch {
    throw new MessageCryptoError(`${field} is invalid.`);
  }
}

/** Trims the info and checks that it fits the limits shown in the forms. */
export function normalizeGroupInfo(info: GroupInfo): GroupInfo {
  const name = info.name.trim();
  const description = info.description.trim();
  if (name === '') {
    throw new MessageCryptoError('Enter a group name.');
  }
  if (name.length > MAX_GROUP_NAME_LENGTH) {
    throw new MessageCryptoError(`Group names can be at most ${MAX_GROUP_NAME_LENGTH} characters.`);
  }
  if (description.length > MAX_GROUP_DESCRIPTION_LENGTH) {
    throw new MessageCryptoError(
      `Descriptions can be at most ${MAX_GROUP_DESCRIPTION_LENGTH} characters.`
    );
  }
  return { name, description };
}

// The info key is separate from message keys so that the two can never share
// a key and nonce.
async function deriveInfoKey(chatKey: Uint8Array, chatId: string, epoch: number) {
  const rawKey = new Uint8Array(chatKey.length);
  rawKey.set(chatKey);
  const key = await crypto.subtle.importKey('raw', rawKey, 'HKDF', false, ['deriveBits']);
  try {
    const bits = await crypto.subtle.deriveBits(
      {
        name: 'HKDF',
        hash: 'SHA-256',
        salt: new TextEncoder().encode(String(epoch)),
        info: new TextEncoder().encode(`mops/group-info/v1/${chatId}`),
      },
      key,
      CHAT_KEY_BYTES * 8
    );
    return new Uint8Array(bits);
  } finally {
    sodium.memzero(rawKey);
  }
}

function associatedData(chatId: string, epoch: number): Uint8Array {
  return new TextEncoder().encode(JSON.stringify([chatId, epoch]));
}

function signatureData(
  chatId: string,
  epoch: number,
  updatedBy: string,
  nonce: string,
  ciphertext: string
): Uint8Array {
  return new TextEncoder().encode(
    JSON.stringify(['mops/group-info/v1', chatId, epoch, updatedBy, nonce, ciphertext])
  );
}

/** Encrypts the group info for one epoch and signs it as `updatedBy`. */
export async function encryptGroupInfo(
  info: GroupInfo,
  chatId: string,
  epoch: number,
  updatedBy: string,
  chatKey: Uint8Array,
  signingPrivateKey: Uint8Array
): Promise<EncryptedGroupInfo> {
  await sodium.ready;
  const normalized = normalizeGroupInfo(info);
  if (chatKey.length !== CHAT_KEY_BYTES) {
    throw new MessageCryptoError('Conversation key is invalid.');
  }
  if (signingPrivateKey.length !== sodium.crypto_sign_SECRETKEYBYTES) {
    throw new MessageCryptoError('Signing key has an invalid length.');
  }
  const key = await deriveInfoKey(chatKey, chatId, epoch);
  const nonceBytes = sodium.randombytes_buf(NONCE_BYTES);
  try {
    const ciphertext = encode(
      sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(
        new TextEncoder().encode(JSON.stringify(normalized)),
        associatedData(chatId, epoch),
        null,
        nonceBytes,
        key
      )
    );
    const nonce = encode(nonceBytes);
    const signature = encode(
      sodium.crypto_sign_detached(
        signatureData(chatId, epoch, updatedBy, nonce, ciphertext),
        signingPrivateKey
      )
    );
    return { ciphertext, nonce, signature, epoch, updated_by: updatedBy };
  } finally {
    sodium.memzero(key);
    sodium.memzero(nonceBytes);
  }
}

/**
 * Verifies and decrypts group info. `chatKey` must be the key of `info.epoch`
 * and `signingPublicKey` the key of the member named in `info.updated_by`.
 *
 * Info without a signer is only checked by its authenticated encryption: it
 * was written by someone who had the chat key, which the server does not have,
 * but nobody can say which member. The next key rotation signs it again.
 */
export async function decryptGroupInfo(
  info: EncryptedGroupInfo,
  chatId: string,
  chatKey: Uint8Array,
  signingPublicKey: string | null
): Promise<GroupInfo> {
  await sodium.ready;
  if (info.updated_by !== null) {
    if (signingPublicKey === null) {
      throw new MessageCryptoError('Group info signer is unknown.');
    }
    const signature = decode(info.signature, 'Group info signature');
    const publicKey = decode(signingPublicKey, 'Signing public key');
    if (
      signature.length !== SIGNATURE_BYTES ||
      publicKey.length !== sodium.crypto_sign_PUBLICKEYBYTES
    ) {
      throw new MessageCryptoError('Group info signature is invalid.');
    }
    const signed = signatureData(chatId, info.epoch, info.updated_by, info.nonce, info.ciphertext);
    if (!sodium.crypto_sign_verify_detached(signature, signed, publicKey)) {
      throw new MessageCryptoError('Group info signature verification failed.');
    }
  }
  const nonce = decode(info.nonce, 'Group info nonce');
  if (nonce.length !== NONCE_BYTES) {
    throw new MessageCryptoError('Group info nonce has an invalid length.');
  }
  const key = await deriveInfoKey(chatKey, chatId, info.epoch);
  try {
    const plaintext = sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(
      null,
      decode(info.ciphertext, 'Group info ciphertext'),
      associatedData(chatId, info.epoch),
      nonce,
      key
    );
    const parsed = JSON.parse(new TextDecoder().decode(plaintext)) as Partial<GroupInfo>;
    if (typeof parsed.name !== 'string' || typeof parsed.description !== 'string') {
      throw new Error('missing fields');
    }
    return { name: parsed.name, description: parsed.description };
  } catch {
    throw new MessageCryptoError('Group info decryption failed.');
  } finally {
    sodium.memzero(key);
  }
}

/** Seals one copy of the chat key to every member, in the server's request format. */
export async function wrapGroupKey(
  chatKey: Uint8Array,
  members: GroupKeyRecipient[]
): Promise<Array<{ user_id: string; wrapped_key: string }>> {
  return Promise.all(
    members.map(async (member) => ({
      user_id: member.id,
      wrapped_key: await wrapChatKey(chatKey, member.public_key),
    }))
  );
}
