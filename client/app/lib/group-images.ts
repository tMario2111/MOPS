import sodium from 'libsodium-wrappers-sumo';
import { ApiError, getApiBaseUrl } from './api';
import {
  createSignedImageMessage,
  decryptImageBytes,
  encryptImageBytes,
  MAX_IMAGE_BYTES,
  MAX_IMAGE_LABEL,
  type DecryptedImageMetadata,
  type EncryptedImageMessage,
} from './message-crypto';

export const GROUP_IMAGE_TYPES = 'image/jpeg,image/png,image/webp,image/gif,image/avif';
const allowedTypes = new Set(GROUP_IMAGE_TYPES.split(','));

export interface GroupPhoto {
  message: EncryptedImageMessage;
  metadata: DecryptedImageMetadata;
}

export function groupImagePath(groupId: string, messageId: string) {
  return `/api/groups/${encodeURIComponent(groupId)}/messages?image=${encodeURIComponent(messageId)}`;
}

export function checkGroupImageMetadata(
  groupId: string,
  messageId: string,
  metadata: DecryptedImageMetadata
) {
  if (
    metadata.blobUrl !== groupImagePath(groupId, messageId) ||
    !allowedTypes.has(metadata.mimeType)
  ) {
    throw new Error('Invalid group photo metadata.');
  }
}

export function validateGroupPhoto(file: File) {
  if (!allowedTypes.has(file.type)) {
    throw new Error('Choose a JPEG, PNG, WebP, GIF or AVIF image.');
  }
  if (file.size < 1 || file.size > MAX_IMAGE_BYTES) {
    throw new Error(`Choose a non-empty image of ${MAX_IMAGE_LABEL} or smaller.`);
  }
}

// Send both ciphertexts together. The server stores only the signed envelope
// in the message stream, so history, previews and WebSocket events stay small.
export async function encryptGroupPhoto(
  file: File,
  chatId: string,
  epoch: number,
  messageId: string,
  senderId: string,
  chatKey: Uint8Array,
  signingPrivateKey: Uint8Array,
  replyToId?: string
) {
  validateGroupPhoto(file);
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
    fileNonce,
    chatKey,
    signingPrivateKey,
    mimeType: file.type,
    blobUrl: groupImagePath(chatId, messageId),
    ...(replyToId && { replyToId }),
  });
  await sodium.ready;
  // Go's encoding/json reads []byte using standard padded Base64.
  return { envelope, encoded: sodium.to_base64(encryptedBytes, sodium.base64_variants.ORIGINAL) };
}

export type PhotoResult = { url: string } | { error: string };

async function downloadGroupPhoto(
  groupId: string,
  photo: GroupPhoto,
  key: Uint8Array,
  signal: AbortSignal
): Promise<PhotoResult> {
  const { message, metadata } = photo;
  checkGroupImageMetadata(groupId, message.id, metadata);
  // Construct the only allowed endpoint, even for metadata signed by a member.
  const path = groupImagePath(groupId, message.id);
  const response = await fetch(`${getApiBaseUrl()}${path}`, {
    credentials: 'include',
    cache: 'no-store',
    redirect: 'error',
    signal,
  });
  if (response.status === 401) throw new ApiError('Session expired.', 401);
  if (response.status === 404) return { error: 'This image is unavailable on the server.' };
  if (!response.ok) return { error: 'Could not download this image.' };
  const max = MAX_IMAGE_BYTES + 16;
  if (Number(response.headers.get('content-length')) > max) throw new Error('Image too large.');
  const bytes = new Uint8Array(await response.arrayBuffer());
  if (bytes.length <= 16 || bytes.length > max) throw new Error('Invalid image size.');
  const blob = await decryptImageBytes(bytes, metadata, message, groupId, key);
  signal.throwIfAborted();
  return { url: URL.createObjectURL(blob) };
}

// Each mounted group owns one queue. A live echo and the send confirmation
// share one download. Limit concurrent downloads when opening a long history.
export class GroupPhotoQueue {
  private readonly controller = new AbortController();
  private readonly seen = new Set<string>();
  private readonly urls: string[] = [];
  private readonly jobs: Array<() => Promise<void>> = [];
  private running = 0;

  add(
    groupId: string,
    photo: GroupPhoto,
    key: Uint8Array,
    finish: (result: PhotoResult) => void,
    unauthorized: () => void
  ) {
    const { signal } = this.controller;
    const id = photo.message.signature;
    if (signal.aborted || this.seen.has(id)) return;
    this.seen.add(id);
    this.jobs.push(async () => {
      try {
        const result = await downloadGroupPhoto(groupId, photo, key, signal);
        if ('url' in result) {
          if (signal.aborted) URL.revokeObjectURL(result.url);
          else this.urls.push(result.url);
        }
        if (!signal.aborted) finish(result);
      } catch (error) {
        if (signal.aborted) return;
        if (error instanceof ApiError && error.status === 401) unauthorized();
        else finish({ error: 'Unable to verify or decrypt this image' });
      } finally {
        this.running--;
        this.pump();
      }
    });
    this.pump();
  }

  private pump() {
    while (this.running < 3 && this.jobs.length) {
      this.running++;
      void this.jobs.shift()!();
    }
  }

  dispose() {
    this.controller.abort();
    this.jobs.length = 0;
    for (const url of this.urls) URL.revokeObjectURL(url);
    this.urls.length = 0;
    this.seen.clear();
  }
}
