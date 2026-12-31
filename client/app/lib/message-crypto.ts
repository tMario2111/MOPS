import sodium from 'libsodium-wrappers-sumo';

const BASE64_VARIANT = 7;
const CHAT_KEY_BYTES = 32;
const MESSAGE_NONCE_BYTES = 24;
const SIGNATURE_BYTES = 64;
export const MAX_IMAGE_BYTES = 5 * 1024 * 1024;
export const MAX_IMAGE_LABEL = '5 MB';

export interface EncryptedTextMessage {
  id: string;
  epoch: number;
  sender_id: string;
  type: 'text';
  ciphertext: string;
  nonce: string;
  signature: string;
  client_timestamp: string;
}

export interface EncryptedImageMessage {
  id: string;
  epoch: number;
  sender_id: string;
  type: 'image';
  ciphertext: string;
  nonce: string;
  signature: string;
  client_timestamp: string;
}

export interface encryptedImagePayload {
  encryptedBytes: Uint8Array;
  fileNonce: string;
}

export interface DecryptedImageMetadata {
  replyToId?: string;
  blobUrl: string;
  mimeType: string;
  fileNonce: string;
}

interface SignableMessage {
  id: string;
  epoch: number;
  sender_id: string;
  type: 'text' | 'image';
  nonce: string;
  ciphertext: string;
}

export class MessageCryptoError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'MessageCryptoError';
  }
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

export async function createChatKey(): Promise<Uint8Array> {
  await sodium.ready;
  return sodium.randombytes_buf(CHAT_KEY_BYTES);
}

export function clearChatKey(chatKey: Uint8Array): void {
  sodium.memzero(chatKey);
}

export async function wrapChatKey(chatKey: Uint8Array, publicKey: string): Promise<string> {
  await sodium.ready;
  if (chatKey.length !== CHAT_KEY_BYTES) {
    throw new MessageCryptoError('Chat key has an invalid length.');
  }

  const decodedPublicKey = decode(publicKey, 'Public key');
  if (decodedPublicKey.length !== sodium.crypto_box_PUBLICKEYBYTES) {
    throw new MessageCryptoError('Public key has an invalid length.');
  }
  return encode(sodium.crypto_box_seal(chatKey, decodedPublicKey));
}

export async function unwrapChatKey(
  wrappedChatKey: string,
  publicKey: string,
  privateKey: Uint8Array
): Promise<Uint8Array> {
  await sodium.ready;
  const sealed = decode(wrappedChatKey, 'Wrapped chat key');
  const decodedPublicKey = decode(publicKey, 'Public key');
  if (
    sealed.length !== CHAT_KEY_BYTES + sodium.crypto_box_SEALBYTES ||
    decodedPublicKey.length !== sodium.crypto_box_PUBLICKEYBYTES ||
    privateKey.length !== sodium.crypto_box_SECRETKEYBYTES
  ) {
    throw new MessageCryptoError('Wrapped chat key has an invalid length.');
  }

  try {
    return sodium.crypto_box_seal_open(sealed, decodedPublicKey, privateKey);
  } catch {
    throw new MessageCryptoError('Could not unwrap the conversation key.');
  }
}

async function deriveMessageKey(
  chatKey: Uint8Array,
  epoch: number,
  messageId: string,
  senderId: string
): Promise<Uint8Array> {
  const rawKey = new Uint8Array(chatKey.length);
  rawKey.set(chatKey);
  const key = await crypto.subtle.importKey('raw', rawKey, 'HKDF', false, ['deriveBits']);
  const info = new TextEncoder().encode(`mops/message/v1/${messageId}/${senderId}`);
  const salt = new TextEncoder().encode(String(epoch));
  try {
    const bits = await crypto.subtle.deriveBits(
      { name: 'HKDF', hash: 'SHA-256', salt, info },
      key,
      CHAT_KEY_BYTES * 8
    );
    return new Uint8Array(bits);
  } finally {
    sodium.memzero(rawKey);
  }
}

function associatedData(
  chatId: string,
  epoch: number,
  messageId: string,
  senderId: string
): Uint8Array {
  return new TextEncoder().encode(JSON.stringify([chatId, epoch, messageId, senderId]));
}

function signatureData(message: SignableMessage, chatId: string): Uint8Array {
  return new TextEncoder().encode(
    JSON.stringify([
      'mops/message/v1',
      chatId,
      message.epoch,
      message.id,
      message.sender_id,
      message.type,
      message.nonce,
      message.ciphertext,
    ])
  );
}

export interface TextContent {
  text: string;
  replyToId?: string;
}

function replyId(value: unknown): string {
  if (
    typeof value !== 'string' ||
    !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(value)
  ) {
    throw new MessageCryptoError('Invalid repply reference');
  }
  return value.toLowerCase();
}

function encodeTextContent(text: string, replyToId?: string): Uint8Array {
  const encoder = new TextEncoder();
  if (replyToId === undefined) return encoder.encode(text);
  const bytes = encoder.encode(replyId(replyToId) + text);
  const framed = new Uint8Array(2 + bytes.length);
  framed.set([0xff, 1]);
  framed.set(bytes, 2);
  return framed;
}

function decodeTextContent(bytes: Uint8Array): TextContent {
  if (bytes[0] !== 0xff) return { text: new TextDecoder().decode(bytes) };
  if (bytes[1] !== 1 || bytes.length <= 38) {
    throw new MessageCryptoError('Invalid text reply');
  }
  const decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
  return {
    replyToId: replyId(decoder.decode(bytes.subarray(2, 38))),
    text: decoder.decode(bytes.subarray(38)),
  };
}

export async function encryptTextMessage(
  text: string,
  chatId: string,
  epoch: number,
  messageId: string,
  senderId: string,
  chatKey: Uint8Array,
  signingPrivateKey: Uint8Array,
  replyToId?: string
): Promise<EncryptedTextMessage> {
  await sodium.ready;
  if (text.trim() === '' || chatKey.length !== CHAT_KEY_BYTES) {
    throw new MessageCryptoError('Message or conversation key is invalid.');
  }
  if (signingPrivateKey.length !== sodium.crypto_sign_SECRETKEYBYTES) {
    throw new MessageCryptoError('Signing key has an invalid length.');
  }

  const key = await deriveMessageKey(chatKey, epoch, messageId, senderId);
  const nonce = sodium.randombytes_buf(MESSAGE_NONCE_BYTES);
  const message: EncryptedTextMessage = {
    id: messageId,
    epoch,
    sender_id: senderId,
    type: 'text',
    ciphertext: '',
    nonce: encode(nonce),
    signature: '',
    client_timestamp: new Date().toISOString(),
  };
  try {
    const encrypted = sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(
      encodeTextContent(text, replyToId),
      associatedData(chatId, epoch, messageId, senderId),
      null,
      nonce,
      key
    );
    message.ciphertext = encode(encrypted);
    message.signature = encode(
      sodium.crypto_sign_detached(signatureData(message, chatId), signingPrivateKey)
    );
    return message;
  } finally {
    sodium.memzero(key);
    sodium.memzero(nonce);
  }
}

export async function decryptTextMessage(
  message: EncryptedTextMessage,
  chatId: string,
  chatKey: Uint8Array,
  signingPublicKey: string
): Promise<string> {
  const content = await decryptTextContent(message, chatId, chatKey, signingPublicKey);
  return content.text;
}

export async function decryptTextContent(
  message: EncryptedTextMessage,
  chatId: string,
  chatKey: Uint8Array,
  signingPublicKey: string
): Promise<TextContent> {
  await sodium.ready;
  if (message.type !== 'text' || chatKey.length !== CHAT_KEY_BYTES) {
    throw new MessageCryptoError('Message or conversation key is invalid.');
  }

  const signature = decode(message.signature, 'Message signature');
  const publicKey = decode(signingPublicKey, 'Signing public key');
  if (
    signature.length !== SIGNATURE_BYTES ||
    publicKey.length !== sodium.crypto_sign_PUBLICKEYBYTES
  ) {
    throw new MessageCryptoError('Message signature is invalid.');
  }
  if (!sodium.crypto_sign_verify_detached(signature, signatureData(message, chatId), publicKey)) {
    throw new MessageCryptoError('Message signature verification failed.');
  }

  const nonce = decode(message.nonce, 'Message nonce');
  const ciphertext = decode(message.ciphertext, 'Message ciphertext');
  if (nonce.length !== MESSAGE_NONCE_BYTES) {
    throw new MessageCryptoError('Message nonce has an invalid length.');
  }

  const key = await deriveMessageKey(chatKey, message.epoch, message.id, message.sender_id);
  try {
    const plaintext = sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(
      null,
      ciphertext,
      associatedData(chatId, message.epoch, message.id, message.sender_id),
      nonce,
      key
    );
    return decodeTextContent(plaintext);
  } catch {
    throw new MessageCryptoError('Message decryption failed.');
  } finally {
    sodium.memzero(key);
    sodium.memzero(nonce);
    sodium.memzero(ciphertext);
    sodium.memzero(signature);
    sodium.memzero(publicKey);
  }
}

// ----------------------------------------------------------------------

function verifyMessageSignature(
  message: EncryptedImageMessage,
  chatId: string,
  signingPublicKey: string
): void {
  const signature = decode(message.signature, 'Message signature');
  const publicKey = decode(signingPublicKey, 'Signing public key');
  try {
    if (
      signature.length !== SIGNATURE_BYTES ||
      publicKey.length !== sodium.crypto_sign_PUBLICKEYBYTES
    ) {
      throw new MessageCryptoError('Message signature is invalid');
    }
    if (!sodium.crypto_sign_verify_detached(signature, signatureData(message, chatId), publicKey)) {
      throw new MessageCryptoError('Message signature verification failed');
    }
  } finally {
    sodium.memzero(signature);
    sodium.memzero(publicKey);
  }
}

// encrypts raw image file bytes before upload
export async function encryptImageBytes(
  file: File,
  chatId: string,
  epoch: number,
  messageId: string,
  senderId: string,
  chatKey: Uint8Array
): Promise<encryptedImagePayload> {
  await sodium.ready;
  if (!file.type.startsWith('image/')) {
    throw new MessageCryptoError('Selected file must be an image');
  }
  if (file.size <= 0 || file.size > MAX_IMAGE_BYTES) {
    throw new MessageCryptoError(`Selected file must be maximum ${MAX_IMAGE_LABEL} in size`);
  }
  if (chatKey.length !== CHAT_KEY_BYTES) {
    throw new MessageCryptoError('Conversation key is invalid');
  }

  const rawBytes = new Uint8Array(await file.arrayBuffer());
  const key = await deriveMessageKey(chatKey, epoch, messageId, senderId);
  const fileNonce = sodium.randombytes_buf(MESSAGE_NONCE_BYTES);
  try {
    const encryptedBytes = sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(
      rawBytes,
      associatedData(chatId, epoch, messageId, senderId),
      null,
      fileNonce,
      key
    );
    return {
      encryptedBytes,
      fileNonce: encode(fileNonce),
    };
  } catch {
    throw new MessageCryptoError('Could not encrypt image');
  } finally {
    sodium.memzero(key);
    sodium.memzero(fileNonce);
    rawBytes.fill(0);
  }
}
//  Encrypts image blob metadata and signs the resulting image message envelope.

export async function createSignedImageMessage(params: {
  messageId: string;
  chatId: string;
  epoch: number;
  senderId: string;
  blobUrl: string;
  mimeType: string;
  fileNonce: string;
  chatKey: Uint8Array;
  signingPrivateKey: Uint8Array;
  replyToId?: string;
  clientTimestamp?: string;
}): Promise<EncryptedImageMessage> {
  await sodium.ready;
  const {
    messageId,
    chatId,
    epoch,
    senderId,
    blobUrl,
    mimeType,
    fileNonce,
    chatKey,
    signingPrivateKey,
    clientTimestamp = new Date().toISOString(),
  } = params;
  if (!blobUrl || !mimeType.startsWith('image/')) {
    throw new MessageCryptoError('Image metadata is invalid');
  }
  if (chatKey.length !== CHAT_KEY_BYTES) {
    throw new MessageCryptoError('Conversation key is invalid');
  }
  if (signingPrivateKey.length !== sodium.crypto_sign_SECRETKEYBYTES) {
    throw new MessageCryptoError('Signing key has an invalid length.');
  }

  const decodedFileNonce = decode(fileNonce, 'Image file nonce');
  if (decodedFileNonce.length !== MESSAGE_NONCE_BYTES) {
    sodium.memzero(decodedFileNonce);
    throw new MessageCryptoError('Image file nonce has an invalid length');
  }
  sodium.memzero(decodedFileNonce);

  const key = await deriveMessageKey(chatKey, epoch, messageId, senderId);
  const nonce = sodium.randombytes_buf(MESSAGE_NONCE_BYTES);
  const imgMessage: EncryptedImageMessage = {
    id: messageId,
    epoch,
    sender_id: senderId,
    type: 'image',
    ciphertext: '',
    nonce: encode(nonce),
    signature: '',
    client_timestamp: clientTimestamp,
  };
  try {
    const metadata = new TextEncoder().encode(
      JSON.stringify({
        blob_url: blobUrl,
        mime_type: mimeType,
        file_nonce: fileNonce,
        ...(params.replyToId === undefined ? {} : { reply_to: replyId(params.replyToId) }),
      })
    );
    const encryptedMetadata = sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(
      metadata,
      associatedData(chatId, epoch, messageId, senderId),
      null,
      nonce,
      key
    );
    imgMessage.ciphertext = encode(encryptedMetadata);
    imgMessage.signature = encode(
      sodium.crypto_sign_detached(signatureData(imgMessage, chatId), signingPrivateKey)
    );
    return imgMessage;
  } catch {
    throw new MessageCryptoError('Could not encrypt or sign image message');
  } finally {
    sodium.memzero(key);
    sodium.memzero(nonce);
  }
}

export async function decryptImageMetadata(
  message: EncryptedImageMessage,
  chatId: string,
  chatKey: Uint8Array,
  publicSigningKey: string
): Promise<DecryptedImageMetadata> {
  await sodium.ready;
  if (message.type !== 'image' || chatKey.length !== CHAT_KEY_BYTES) {
    throw new MessageCryptoError('Image message or chat key is invalid');
  }

  verifyMessageSignature(message, chatId, publicSigningKey);
  const nonce = decode(message.nonce, 'Message nonce');
  const ciphertext = decode(message.ciphertext, 'Message ciphertext');
  if (nonce.length !== MESSAGE_NONCE_BYTES) {
    throw new MessageCryptoError('Message nonce has an invalid length.');
  }

  const key = await deriveMessageKey(chatKey, message.epoch, message.id, message.sender_id);
  try {
    const plainText = sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(
      null,
      ciphertext,
      associatedData(chatId, message.epoch, message.id, message.sender_id),
      nonce,
      key
    );
    const parsed = JSON.parse(new TextDecoder().decode(plainText)) as {
      blob_url?: unknown;
      mime_type?: unknown;
      file_nonce?: unknown;
      reply_to?: unknown;
    };
    if (
      typeof parsed.blob_url !== 'string' ||
      typeof parsed.mime_type !== 'string' ||
      typeof parsed.file_nonce !== 'string' ||
      !parsed.mime_type.startsWith('image/')
    ) {
      throw new MessageCryptoError('Decrypted image metadata is malformed.');
    }
    return {
      blobUrl: parsed.blob_url,
      mimeType: parsed.mime_type,
      fileNonce: parsed.file_nonce,
      ...(parsed.reply_to === undefined ? {} : { replyToId: replyId(parsed.reply_to) }),
    };
  } catch (err) {
    if (err instanceof MessageCryptoError) {
      throw err;
    }
    throw new MessageCryptoError('Image metadata encryption failed');
  } finally {
    sodium.memzero(key);
    sodium.memzero(nonce);
    sodium.memzero(ciphertext);
  }
}

/**
 * Decrypts downloaded encrypted image bytes into a `Blob` ready for `URL.createObjectURL`.
 */
export async function decryptImageBytes(
  encryptedBlobBytes: Uint8Array,
  metadata: DecryptedImageMetadata,
  message: Pick<EncryptedImageMessage, 'id' | 'epoch' | 'sender_id'>,
  chatId: string,
  chatKey: Uint8Array
): Promise<Blob> {
  await sodium.ready;
  if (chatKey.length !== CHAT_KEY_BYTES) {
    throw new MessageCryptoError('Conversation key is invalid');
  }
  const fileNonce = decode(metadata.fileNonce, 'Image file nonce');
  if (fileNonce.length !== MESSAGE_NONCE_BYTES) {
    sodium.memzero(fileNonce);
    throw new MessageCryptoError('Image file nonce has an invalid length.');
  }

  const key = await deriveMessageKey(chatKey, message.epoch, message.id, message.sender_id);
  try {
    const decryptedBytes = sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(
      null,
      encryptedBlobBytes,
      associatedData(chatId, message.epoch, message.id, message.sender_id),
      fileNonce,
      key
    );
    const safeBytes = new Uint8Array(decryptedBytes.byteLength);
    safeBytes.set(decryptedBytes);
    sodium.memzero(decryptedBytes);
    return new Blob([safeBytes], { type: metadata.mimeType });
  } catch {
    throw new MessageCryptoError('Image decryption failed');
  } finally {
    sodium.memzero(key);
    sodium.memzero(fileNonce);
  }
}
