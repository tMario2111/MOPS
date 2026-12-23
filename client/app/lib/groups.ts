import { apiRequest } from './api';
import { decryptGroupInfo, type EncryptedGroupInfo } from './group-crypto';
import { decryptTextMessage, unwrapChatKey, type EncryptedTextMessage } from './message-crypto';

export type GroupRole = 'admin' | 'member';

export interface GroupMessage extends EncryptedTextMessage {
  server_seq: number;
}

export interface GroupMember {
  id: string;
  username: string;
  public_key: string;
  signing_public_key: string;
  role: GroupRole;
  joined_epoch: number;
  joined_at: string;
}

/** A group as `GET /api/chats` lists it. */
export interface GroupListItem {
  type: 'group';
  id: string;
  current_epoch: number;
  rotation_required: boolean;
  role: GroupRole;
  member_count: number;
  info: EncryptedGroupInfo | null;
  latest_message: GroupMessage | null;
  activity_at?: string;
}

/** `GET /api/groups/:id`. */
export interface GroupDetail {
  id: string;
  current_epoch: number;
  rotation_required: boolean;
  role: GroupRole;
  joined_epoch: number;
  info: EncryptedGroupInfo | null;
  members: GroupMember[];
  former_members: GroupMember[];
}

/** A group with its info and latest message decrypted, ready to show. */
export interface GroupConversation extends GroupListItem {
  joined_epoch: number;
  members: GroupMember[];
  former_members: GroupMember[];
  name: string;
  description: string;
  preview: string;
}

export interface GroupViewer {
  id: string;
  public_key: string;
  signing_public_key: string;
}

export const UNREADABLE_MESSAGE = 'Unable to verify or decrypt this message';
export const UNREADABLE_GROUP_NAME = 'Unverified group';

function groupPath(chatID: string): string {
  return `/api/groups/${encodeURIComponent(chatID)}`;
}

/** Fetches and unwraps the group key for one epoch, caching it by chat and epoch. */
export async function getGroupKey(
  chatID: string,
  epoch: number,
  viewer: GroupViewer,
  privateKey: Uint8Array,
  cache: Map<string, Uint8Array>
): Promise<Uint8Array> {
  const cacheKey = `${chatID}:${epoch}`;
  const cached = cache.get(cacheKey);
  if (cached) {
    return cached;
  }
  const response = await apiRequest<{ epoch: number; wrapped_key: string }>(
    `${groupPath(chatID)}/key?epoch=${epoch}`,
    { method: 'GET' }
  );
  if (response.epoch !== epoch) {
    throw new Error('The server returned a key for the wrong group epoch.');
  }
  const key = await unwrapChatKey(response.wrapped_key, viewer.public_key, privateKey);
  cache.set(cacheKey, key);
  return key;
}

/** The signing key of a current or former member, or of the viewer. */
export function memberSigningKey(
  group: Pick<GroupConversation, 'members' | 'former_members'>,
  memberID: string,
  viewer: GroupViewer
): string | null {
  if (memberID === viewer.id) {
    return viewer.signing_public_key;
  }
  const member =
    group.members.find((item) => item.id === memberID) ??
    group.former_members.find((item) => item.id === memberID);
  return member?.signing_public_key ?? null;
}

export function memberName(
  group: Pick<GroupConversation, 'members' | 'former_members'>,
  memberID: string
): string {
  const member =
    group.members.find((item) => item.id === memberID) ??
    group.former_members.find((item) => item.id === memberID);
  return member?.username ?? 'Former member';
}

export async function decryptGroupMessage(
  message: GroupMessage,
  group: Pick<GroupConversation, 'id' | 'members' | 'former_members'>,
  viewer: GroupViewer,
  privateKey: Uint8Array,
  cache: Map<string, Uint8Array>
): Promise<string> {
  const signingKey = memberSigningKey(group, message.sender_id, viewer);
  if (!signingKey) {
    throw new Error('Message sender is not a member of this group.');
  }
  const key = await getGroupKey(group.id, message.epoch, viewer, privateKey, cache);
  return decryptTextMessage(message, group.id, key, signingKey);
}

/** Loads a group's members and decrypts its info and latest message. */
export async function loadGroup(
  item: GroupListItem,
  viewer: GroupViewer,
  privateKey: Uint8Array,
  cache: Map<string, Uint8Array>
): Promise<GroupConversation> {
  const detail = await apiRequest<GroupDetail>(groupPath(item.id), { method: 'GET' });
  const group: GroupConversation = {
    ...item,
    current_epoch: detail.current_epoch,
    rotation_required: detail.rotation_required,
    role: detail.role,
    info: detail.info,
    member_count: detail.members.length,
    joined_epoch: detail.joined_epoch,
    members: detail.members,
    former_members: detail.former_members,
    name: UNREADABLE_GROUP_NAME,
    description: '',
    preview: 'No messages yet',
  };
  if (detail.info) {
    const signedBy = detail.info.updated_by;
    // Info whose signer deleted their account or reset their password has no
    // signer until the next key rotation signs it again.
    const signer = signedBy === null ? null : memberSigningKey(group, signedBy, viewer);
    try {
      if (signedBy !== null && !signer) {
        throw new Error('Unknown group info signer.');
      }
      const key = await getGroupKey(item.id, detail.info.epoch, viewer, privateKey, cache);
      const info = await decryptGroupInfo(detail.info, item.id, key, signer);
      group.name = info.name;
      group.description = info.description;
    } catch {
      // Shown as an unverified group rather than hiding it.
    }
  }
  if (item.latest_message) {
    try {
      group.preview = await decryptGroupMessage(
        item.latest_message,
        group,
        viewer,
        privateKey,
        cache
      );
    } catch {
      group.preview = UNREADABLE_MESSAGE;
    }
  }
  return group;
}

export function groupMessagesPath(chatID: string): string {
  return `${groupPath(chatID)}/messages`;
}
