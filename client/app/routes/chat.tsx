import { useCallback, useEffect, useRef, useState } from 'react';
import type { FormEvent, KeyboardEvent, ChangeEvent } from 'react';
import { Link, useNavigate, useSearchParams } from 'react-router';
import {
  ContactKeyBadge,
  KeyChangedNotice,
  SafetyNumberDialog,
  type VerificationContact,
} from '../components/contact-verification';
import { GroupCreateDialog, type GroupCandidate } from '../components/group-create-dialog';
import { GroupInfoPanel } from '../components/group-info-panel';
import {
  GroupConversationPanel,
  groupInitials,
  type GroupMessageListener,
} from '../components/group-conversation';
import {
  MessageBubble,
  Quote,
  jumpToMessage,
  type RenderedMessage,
} from '../components/message-bubble';
import { ChatPhoto, PaperclipIcon } from '../components/chat-photo';
import { Sidebar } from '../components/sidebar';
import { ApiError, apiRequest, getApiBaseUrl } from '../lib/api';
import { catchUpCursor, mergeConversations, mergeMessages } from '../lib/chat-sync';
import {
  acceptContactKeys,
  contactKeyStatus,
  ContactKeyStoreError,
  loadContactKeys,
  matchesAccountKeys,
  rememberNewContacts,
  saveContactKeys,
  type ContactKeyRecords,
  type IdentityKeys,
} from '../lib/contact-keys';
import { clearActivePrivateKeys, getActivePrivateKeys } from '../lib/crypto-session';
import { encryptGroupInfo, wrapGroupKey, type GroupInfo } from '../lib/group-crypto';
import {
  decryptGroupMessage,
  getGroupKey,
  loadGroup,
  UNREADABLE_MESSAGE,
  type GroupConversation,
  type GroupListItem,
  type GroupMessage,
} from '../lib/groups';
import {
  clearChatKey,
  createChatKey,
  decryptTextContent,
  type TextContent,
  encryptTextMessage,
  unwrapChatKey,
  wrapChatKey,
  createSignedImageMessage,
  encryptImageBytes,
  decryptImageBytes,
  decryptImageMetadata,
  MAX_IMAGE_BYTES,
  MAX_IMAGE_LABEL,
  type EncryptedTextMessage,
  type EncryptedImageMessage,
} from '../lib/message-crypto';
import { connectRealtime, type RealtimeMessageEvent } from '../lib/realtime';

interface CurrentUser {
  id: string;
  username: string;
  email: string;
}

interface AccountPublicKeys {
  public_key: string;
  signing_public_key: string;
}

interface Friend {
  id: string;
  username: string;
  public_key: string;
  signing_public_key: string;
}

interface ChatMessage {
  id: string;
  epoch: number;
  sender_id: string;
  type: 'text' | 'image';
  ciphertext: string;
  nonce: string;
  signature: string;
  client_timestamp: string;
  server_seq: number;
}

type ChatInteractionStatus = 'allowed' | 'blocked_by_you' | 'blocked_you' | 'not_friends';

interface ChatConversation {
  type?: 'direct';
  id: string;
  peer_id: string;
  peer_username: string;
  peer_public_key: string;
  peer_signing_public_key: string;
  current_epoch: number;
  interaction_status: ChatInteractionStatus;
  latest_message: ChatMessage | null;
  activity_at?: string;
  preview: string;
}

type ChatConversationIdentity = Pick<
  ChatConversation,
  'id' | 'peer_id' | 'peer_signing_public_key'
>;

interface ChatListResponse {
  conversations: Array<Omit<ChatConversation, 'preview'> | GroupListItem>;
}

interface ConversationLists {
  direct: ChatConversation[];
  groups: GroupConversation[];
}

function isGroupItem(item: ChatListResponse['conversations'][number]): item is GroupListItem {
  return item.type === 'group';
}

/** When a conversation was last active, for ordering direct chats and groups together. */
function activityOf(conversation: {
  latest_message: { client_timestamp: string } | null;
  activity_at?: string;
}): string {
  const latest = conversation.latest_message?.client_timestamp;
  const activity = conversation.activity_at ?? '';
  return latest && latest > activity ? latest : activity;
}

interface ChatKeyResponse {
  epoch: number;
  wrapped_key: string;
}

interface UploadAttachmentResponse {
  blob_url: string;
}

/** The server's default page size for message history. */
const MESSAGE_PAGE_SIZE = 50;

async function getChatKey(
  chatID: string,
  epoch: number,
  publicKey: string,
  privateKey: Uint8Array,
  cache: Map<string, Uint8Array>
): Promise<Uint8Array> {
  const cacheKey = `${chatID}:${epoch}`;
  const existingKey = cache.get(cacheKey);
  if (existingKey) {
    return existingKey;
  }

  const response = await apiRequest<ChatKeyResponse>(
    `/api/chats/${encodeURIComponent(chatID)}/key?epoch=${epoch}`,
    { method: 'GET' }
  );
  if (response.epoch !== epoch) {
    throw new Error('The server returned a key for the wrong conversation epoch.');
  }
  const chatKey = await unwrapChatKey(response.wrapped_key, publicKey, privateKey);
  cache.set(cacheKey, chatKey);
  return chatKey;
}

function resolveSenderSigningKey(
  senderID: string,
  conversation: ChatConversationIdentity,
  user: CurrentUser,
  ownSigningPublicKey: string
): string {
  if (senderID === user.id) {
    return ownSigningPublicKey;
  } else if (senderID === conversation.peer_id) {
    return conversation.peer_signing_public_key;
  } else {
    throw new Error('Message sender is not a member of this conversation.');
  }
}

async function decryptMessage(
  message: ChatMessage,
  conversation: ChatConversationIdentity,
  user: CurrentUser,
  ownSigningPublicKey: string,
  accountPublicKey: string,
  accountPrivateKey: Uint8Array,
  keyCache: Map<string, Uint8Array>
): Promise<TextContent> {
  const senderSigningKey = resolveSenderSigningKey(
    message.sender_id,
    conversation,
    user,
    ownSigningPublicKey
  );
  const chatKey = await getChatKey(
    conversation.id,
    message.epoch,
    accountPublicKey,
    accountPrivateKey,
    keyCache
  );
  if (message.type === 'image') {
    await decryptImageMetadata(
      message as EncryptedImageMessage,
      conversation.id,
      chatKey,
      senderSigningKey
    );
    return { text: 'Sent a photo' };
  }
  return decryptTextContent(
    message as EncryptedTextMessage,
    conversation.id,
    chatKey,
    senderSigningKey
  );
}

// -----
async function fetchAndDecryptImageUrl(
  message: EncryptedImageMessage,
  conversation: ChatConversationIdentity,
  user: CurrentUser,
  accountKeys: AccountPublicKeys,
  accountPrivateKey: Uint8Array,
  keyCache: Map<string, Uint8Array>,
  objectUrls: Map<string, string>
): Promise<{ url: string; alt: string; replyToId?: string }> {
  const senderSigningKey = resolveSenderSigningKey(
    message.sender_id,
    conversation,
    user,
    accountKeys.signing_public_key
  );
  const chatKey = await getChatKey(
    conversation.id,
    message.epoch,
    accountKeys.public_key,
    accountPrivateKey,
    keyCache
  );
  const metadata = await decryptImageMetadata(message, conversation.id, chatKey, senderSigningKey);
  const response = await fetch(`${getApiBaseUrl()}${metadata.blobUrl}`, {
    credentials: 'include',
    cache: 'no-store',
  });
  if (!response.ok) {
    throw new Error('Could not download encrypted image.');
  }
  const encryptedBlobBytes = new Uint8Array(await response.arrayBuffer());
  const blob = await decryptImageBytes(
    encryptedBlobBytes,
    metadata,
    message,
    conversation.id,
    chatKey
  );
  const url = objectUrls.get(message.id) ?? URL.createObjectURL(blob);
  objectUrls.set(message.id, url);
  return {
    url,
    ...(metadata.replyToId && { replyToId: metadata.replyToId }),
    alt: `Encrypted image from ${message.sender_id === user.id ? 'you' : conversation.peer_id}`,
  };
}
// ---------

async function renderMessage(
  message: ChatMessage,
  conversation: ChatConversationIdentity,
  user: CurrentUser,
  accountKeys: AccountPublicKeys,
  accountPrivateKey: Uint8Array,
  keyCache: Map<string, Uint8Array>,
  objectUrls: Map<string, string>
): Promise<RenderedMessage> {
  if (message.type === 'image') {
    try {
      const image = await fetchAndDecryptImageUrl(
        message as EncryptedImageMessage,
        conversation,
        user,
        accountKeys,
        accountPrivateKey,
        keyCache,
        objectUrls
      );
      return {
        id: message.id,
        chat_id: conversation.id,
        sender_id: message.sender_id,
        kind: 'image',
        text: 'Sent a photo',
        imageUrl: image.url,
        imageAlt: image.alt,
        ...(image.replyToId && { replyToId: image.replyToId }),
        client_timestamp: message.client_timestamp,
        server_seq: message.server_seq,
      };
    } catch {
      return {
        id: message.id,
        chat_id: conversation.id,
        sender_id: message.sender_id,
        kind: 'text',
        text: 'Unable to verify or decrypt this image',
        unavailable: true,
        client_timestamp: message.client_timestamp,
        server_seq: message.server_seq,
      };
    }
  }
  let content: TextContent & { unavailable?: boolean };
  try {
    content = await decryptMessage(
      message,
      conversation,
      user,
      accountKeys.signing_public_key,
      accountKeys.public_key,
      accountPrivateKey,
      keyCache
    );
  } catch {
    content = { text: 'Unable to verify or decrypt this message', unavailable: true };
  }
  return {
    id: message.id,
    chat_id: conversation.id,
    sender_id: message.sender_id,
    kind: 'text',
    ...content,
    client_timestamp: message.client_timestamp,
    server_seq: message.server_seq,
  };
}

/** Updates a conversation's preview and moves it to the top if the message is newer. */
function withLatestMessage<
  T extends { id: string; latest_message: ChatMessage | null; preview: string },
>(conversations: T[], chatID: string, message: ChatMessage, preview: string): T[] {
  const target = conversations.find((conversation) => conversation.id === chatID);
  if (!target || message.server_seq <= (target.latest_message?.server_seq ?? 0)) {
    return conversations;
  }
  return [
    { ...target, preview, latest_message: message },
    ...conversations.filter((conversation) => conversation.id !== chatID),
  ];
}

/**
 * Applies a freshly loaded group list. Groups the user is no longer in drop
 * out; a newer message delivered while loading is kept.
 */
function mergeGroups(
  current: GroupConversation[],
  loaded: GroupConversation[]
): GroupConversation[] {
  const currentByID = new Map(current.map((group) => [group.id, group]));
  return loaded.map((group) => {
    const known = currentByID.get(group.id);
    return known &&
      (known.latest_message?.server_seq ?? 0) > (group.latest_message?.server_seq ?? 0)
      ? { ...group, latest_message: known.latest_message, preview: known.preview }
      : group;
  });
}

type ListEntry =
  { kind: 'direct'; conversation: ChatConversation } | { kind: 'group'; group: GroupConversation };

/** The group's epoch moved on while a change was being prepared. */
class GroupChangedError extends Error {
  constructor() {
    super('The group changed in the meantime. Try again.');
    this.name = 'GroupChangedError';
  }
}

/** Direct chats and groups together, most recently active first. */
function listEntries(direct: ChatConversation[], groups: GroupConversation[]): ListEntry[] {
  const entries: ListEntry[] = [
    ...direct.map((conversation) => ({ kind: 'direct' as const, conversation })),
    ...groups.map((group) => ({ kind: 'group' as const, group })),
  ];
  const activity = (entry: ListEntry) =>
    activityOf(entry.kind === 'direct' ? entry.conversation : entry.group);
  // A stable sort keeps the server's order for entries without timestamps.
  return entries.sort((a, b) =>
    activity(a) < activity(b) ? 1 : activity(a) > activity(b) ? -1 : 0
  );
}

function entryID(entry: ListEntry): string {
  return entry.kind === 'direct' ? entry.conversation.id : entry.group.id;
}

function friendContacts(friends: Friend[]): Array<{ id: string; keys: IdentityKeys }> {
  return friends.map((friend) => ({
    id: friend.id,
    keys: { public_key: friend.public_key, signing_public_key: friend.signing_public_key },
  }));
}

function groupContacts(
  groups: GroupConversation[],
  selfID: string
): Array<{ id: string; keys: IdentityKeys }> {
  return groups.flatMap((group) =>
    group.members
      .filter((member) => member.id !== selfID)
      .map((member) => ({
        id: member.id,
        keys: { public_key: member.public_key, signing_public_key: member.signing_public_key },
      }))
  );
}

function listContacts(lists: ConversationLists, selfID: string) {
  return [...conversationContacts(lists.direct), ...groupContacts(lists.groups, selfID)];
}

function conversationContacts(
  conversations: Array<Omit<ChatConversation, 'preview'>>
): Array<{ id: string; keys: IdentityKeys }> {
  return conversations.map((conversation) => ({
    id: conversation.peer_id,
    keys: {
      public_key: conversation.peer_public_key,
      signing_public_key: conversation.peer_signing_public_key,
    },
  }));
}

async function loadConversationList(
  user: CurrentUser,
  accountKeys: AccountPublicKeys,
  accountPrivateKey: Uint8Array,
  keyCache: Map<string, Uint8Array>
): Promise<ConversationLists> {
  const response = await apiRequest<ChatListResponse>('/api/chats', { method: 'GET' });
  const viewer = {
    id: user.id,
    public_key: accountKeys.public_key,
    signing_public_key: accountKeys.signing_public_key,
  };
  const groupsPromise = Promise.all(
    response.conversations
      .filter(isGroupItem)
      .map((item) => loadGroup(item, viewer, accountPrivateKey, keyCache))
  );
  const directPromise = Promise.all(
    response.conversations
      .filter((item) => !isGroupItem(item))
      .map(async (conversation) => {
        let preview = 'No messages yet';
        if (conversation.latest_message) {
          try {
            const content = await decryptMessage(
              conversation.latest_message,
              conversation,
              user,
              accountKeys.signing_public_key,
              accountKeys.public_key,
              accountPrivateKey,
              keyCache
            );
            preview = content.text;
          } catch {
            preview =
              conversation.latest_message.type === 'image'
                ? 'Unable to verify or decrypt this photo'
                : 'Unable to verify or decrypt this message';
          }
        }
        return { ...conversation, preview };
      })
  );
  const [direct, groups] = await Promise.all([directPromise, groupsPromise]);
  return { direct, groups };
}

async function createGroup(
  info: GroupInfo,
  members: Array<{ id: string; public_key: string }>,
  user: CurrentUser,
  accountKeys: AccountPublicKeys,
  signingPrivateKey: Uint8Array,
  keyCache: Map<string, Uint8Array>
): Promise<string> {
  const chatID = crypto.randomUUID();
  const chatKey = await createChatKey();
  let keepKey = false;
  try {
    const [encryptedInfo, wrappedKeys] = await Promise.all([
      encryptGroupInfo(info, chatID, 1, user.id, chatKey, signingPrivateKey),
      wrapGroupKey(chatKey, [{ id: user.id, public_key: accountKeys.public_key }, ...members]),
    ]);
    const result = await apiRequest<{ id: string }>('/api/groups', {
      body: {
        chat_id: chatID,
        member_ids: members.map((member) => member.id),
        wrapped_keys: wrappedKeys,
        info: {
          ciphertext: encryptedInfo.ciphertext,
          nonce: encryptedInfo.nonce,
          signature: encryptedInfo.signature,
        },
      },
    });
    keyCache.set(`${result.id}:1`, chatKey);
    keepKey = true;
    return result.id;
  } finally {
    if (!keepKey) {
      clearChatKey(chatKey);
    }
  }
}

async function openDirectConversation(
  friend: Friend,
  user: CurrentUser,
  accountKeys: AccountPublicKeys,
  keyCache: Map<string, Uint8Array>
): Promise<string> {
  const chatKey = await createChatKey();
  let cacheKeyAfterCreate = false;
  try {
    const wrappedKeys = await Promise.all([
      wrapChatKey(chatKey, accountKeys.public_key),
      wrapChatKey(chatKey, friend.public_key),
    ]);
    const result = await apiRequest<{ id: string; created: boolean }>('/api/chats/direct', {
      body: {
        peer_id: friend.id,
        chat_id: crypto.randomUUID(),
        wrapped_keys: [
          { user_id: user.id, wrapped_key: wrappedKeys[0] },
          { user_id: friend.id, wrapped_key: wrappedKeys[1] },
        ],
      },
    });
    if (result.created) {
      keyCache.set(`${result.id}:1`, chatKey);
      cacheKeyAfterCreate = true;
    }
    return result.id;
  } finally {
    if (!cacheKeyAfterCreate) {
      clearChatKey(chatKey);
    }
  }
}

export function meta() {
  return [{ title: 'Chats' }, { name: 'description', content: 'Your private conversations' }];
}

export default function Chat() {
  const navigate = useNavigate();
  const [searchParams, setSearchParams] = useSearchParams();
  const friendIDFromURL = searchParams.get('friend');
  const initialFriendID = useRef(friendIDFromURL);
  const [user, setUser] = useState<CurrentUser | null>(null);
  const [accountKeys, setAccountKeys] = useState<AccountPublicKeys | null>(null);
  const [friends, setFriends] = useState<Friend[]>([]);
  const [conversations, setConversations] = useState<ChatConversation[]>([]);
  const [groups, setGroups] = useState<GroupConversation[]>([]);
  const [isCreatingGroup, setIsCreatingGroup] = useState(false);
  // The group whose info panel is open.
  const [groupInfoID, setGroupInfoID] = useState<string | null>(null);
  // Changes whenever group history may have moved on without a live message.
  const [groupReloadToken, setGroupReloadToken] = useState(0);
  const [selectedConversationID, setSelectedConversationID] = useState<string | null>(null);
  const [messages, setMessages] = useState<RenderedMessage[]>([]);
  const [composer, setComposer] = useState<{
    chatId: string;
    text: string;
    replyToId?: string;
  } | null>(null);
  const composerRef = useRef<HTMLTextAreaElement>(null);
  const [loadingEarlier, setLoadingEarlier] = useState(false);
  const [reachedStart, setReachedStart] = useState(false);
  const historyRequest = useRef({ version: 0 });
  const pendingJump = useRef<string | null>(null);
  const [conversationQuery, setConversationQuery] = useState('');
  const [isLoading, setIsLoading] = useState(true);
  const [isLoadingMessages, setIsLoadingMessages] = useState(false);
  const [isSending, setIsSending] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [isReconnecting, setIsReconnecting] = useState(false);
  // Identity keys accepted on this device; null until loaded.
  const [contactKeys, setContactKeys] = useState<ContactKeyRecords | null>(null);
  const [verifyingContactID, setVerifyingContactID] = useState<string | null>(null);
  // Kept apart from `error`, which loading a conversation clears.
  const [contactKeyWarning, setContactKeyWarning] = useState<string | null>(null);
  const contactKeysRef = useRef<ContactKeyRecords | null>(null);
  const userIDRef = useRef<string | null>(null);
  const conversationsRef = useRef<ChatConversation[]>([]);
  const groupsRef = useRef<GroupConversation[]>([]);
  const groupListeners = useRef(new Map<string, Set<GroupMessageListener>>());
  // `chatID:epoch` of rotations already attempted on this page.
  const attemptedRotations = useRef(new Set<string>());
  const rotateSelectedGroup = useRef<() => Promise<void>>(() => Promise.resolve());
  const messagesRef = useRef<RenderedMessage[]>([]);
  // Unwrapped chat keys by `chatID:epoch`; the panel for groups shares them.
  const [chatKeys] = useState(() => new Map<string, Uint8Array>());
  const keyCache = useRef(chatKeys);
  const objectUrlsRef = useRef(new Map<string, string>());
  const openingFriendID = useRef<string | null>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);
  const messagesEndRef = useRef<HTMLDivElement>(null);
  const selectedConversationIDRef = useRef<string | null>(null);
  const urlConversationID = conversations.find(
    (conversation) => conversation.peer_id === friendIDFromURL
  )?.id;
  const selectedConversation = conversations.find(
    (conversation) => conversation.id === (selectedConversationID ?? urlConversationID)
  );
  const selectedGroup = selectedConversation
    ? undefined
    : groups.find((group) => group.id === selectedConversationID);
  const selectedID = selectedConversation?.id;
  const selectedPeerID = selectedConversation?.peer_id;
  const selectedPeerSigningKey = selectedConversation?.peer_signing_public_key;
  const visibleMessages = messages.filter((message) => message.chat_id === selectedID);
  const messagesById = new Map(visibleMessages.map((message) => [message.id, message] as const));
  const firstSequence = visibleMessages[0]?.server_seq;
  const lastMessageId = visibleMessages.at(-1)?.id;
  const activeComposer = composer?.chatId === selectedID ? composer : null;
  const draft = activeComposer?.text ?? '';
  const replyTo = activeComposer?.replyToId
    ? messagesById.get(activeComposer.replyToId)
    : undefined;
  const friendUnavailable =
    !isLoading &&
    friendIDFromURL !== null &&
    !friends.some((friend) => friend.id === friendIDFromURL) &&
    !conversations.some((conversation) => conversation.peer_id === friendIDFromURL);
  const visibleError =
    error ?? contactKeyWarning ?? (friendUnavailable ? 'That friend is not available.' : null);
  const contactsByID = new Map<string, VerificationContact>();
  for (const friend of friends) {
    contactsByID.set(friend.id, {
      id: friend.id,
      username: friend.username,
      keys: { public_key: friend.public_key, signing_public_key: friend.signing_public_key },
    });
  }
  // A conversation's keys are fetched more recently than the friend list.
  for (const conversation of conversations) {
    contactsByID.set(conversation.peer_id, {
      id: conversation.peer_id,
      username: conversation.peer_username,
      keys: {
        public_key: conversation.peer_public_key,
        signing_public_key: conversation.peer_signing_public_key,
      },
    });
  }
  for (const group of groups) {
    for (const member of group.members) {
      if (member.id !== user?.id && !contactsByID.has(member.id)) {
        contactsByID.set(member.id, {
          id: member.id,
          username: member.username,
          keys: { public_key: member.public_key, signing_public_key: member.signing_public_key },
        });
      }
    }
  }
  const keyStatusOf = (contact: VerificationContact | undefined) =>
    contact && contactKeys ? contactKeyStatus(contactKeys, contact.id, contact.keys) : null;
  const selectedContact = selectedPeerID ? contactsByID.get(selectedPeerID) : undefined;
  const selectedKeyStatus = keyStatusOf(selectedContact);
  const interactionNotice =
    selectedConversation?.interaction_status === 'blocked_by_you'
      ? 'Unblock this user to send a message.'
      : selectedConversation?.interaction_status === 'blocked_you'
        ? 'This user has blocked you.'
        : selectedConversation?.interaction_status === 'not_friends'
          ? 'You are no longer friends. Send them a friend request to message again.'
          : null;
  // Messages may only be sent to keys this device has accepted.
  const canSendToSelected =
    selectedConversation?.interaction_status === 'allowed' &&
    (selectedKeyStatus === 'verified' || selectedKeyStatus === 'unverified');
  const pendingFriend =
    !selectedConversation && friendIDFromURL ? contactsByID.get(friendIDFromURL) : undefined;
  const pendingFriendKeyStatus = keyStatusOf(pendingFriend);
  const verifyingContact = verifyingContactID ? contactsByID.get(verifyingContactID) : undefined;
  const allEntries = listEntries(conversations, groups);
  const filteredEntries = allEntries.filter((entry) =>
    (entry.kind === 'direct'
      ? `${entry.conversation.peer_username} ${entry.conversation.preview}`
      : `${entry.group.name} ${entry.group.preview}`
    )
      .toLowerCase()
      .includes(conversationQuery.trim().toLowerCase())
  );
  // Group members whose keys changed since this device accepted them.
  const selectedGroupChanged = selectedGroup
    ? selectedGroup.members
        .filter((member) => member.id !== user?.id)
        .map((member) => contactsByID.get(member.id))
        .filter(
          (contact): contact is VerificationContact =>
            contact !== undefined && keyStatusOf(contact) === 'changed'
        )
    : [];
  const groupCandidates: GroupCandidate[] = friends.map((friend) => {
    const status = keyStatusOf(contactsByID.get(friend.id));
    return {
      id: friend.id,
      username: friend.username,
      selectable: status === 'verified' || status === 'unverified',
    };
  });

  // After a member leaves, a remaining member's browser creates the next key.
  const pendingRotation =
    selectedGroup?.rotation_required && selectedGroupChanged.length === 0 && user && accountKeys
      ? `${selectedGroup.id}:${selectedGroup.current_epoch}`
      : null;
  const subscribeToGroup = useCallback((chatID: string, listener: GroupMessageListener) => {
    const listeners = groupListeners.current;
    const set = listeners.get(chatID) ?? new Set<GroupMessageListener>();
    set.add(listener);
    listeners.set(chatID, set);
    return () => {
      set.delete(listener);
      if (set.size === 0) listeners.delete(chatID);
    };
  }, []);

  // Saves the accepted keys; the refs let async callbacks use the latest values.
  const commitContactKeys = useCallback((records: ContactKeyRecords) => {
    contactKeysRef.current = records;
    setContactKeys(records);
    const privateKeys = getActivePrivateKeys();
    const userID = userIDRef.current;
    if (!userID || !privateKeys) {
      return;
    }
    saveContactKeys(userID, privateKeys.x25519PrivateKey, records).catch(() => {
      setContactKeyWarning('Could not save contact verification on this device.');
    });
  }, []);

  // Contacts seen for the first time are accepted as not verified, so that a
  // later change to their keys can be detected.
  const rememberContacts = useCallback(
    (contacts: Array<{ id: string; keys: IdentityKeys }>) => {
      const current = contactKeysRef.current;
      if (!current) {
        return;
      }
      const next = rememberNewContacts(current, contacts);
      if (next !== current) {
        commitContactKeys(next);
      }
    },
    [commitContactKeys]
  );

  useEffect(() => {
    let active = true;

    async function loadPage() {
      const privateKeys = getActivePrivateKeys();
      if (!privateKeys) {
        void navigate('/login', { replace: true });
        return;
      }

      try {
        const [currentUser, ownKeys, friendsResult] = await Promise.all([
          apiRequest<CurrentUser>('/api/auth/me', { method: 'GET' }),
          apiRequest<AccountPublicKeys>('/api/auth/keys', { method: 'GET' }),
          apiRequest<{ friends: Friend[] }>('/api/friends', { method: 'GET' }),
        ]);
        if (!active) {
          return;
        }
        // Everything below wraps keys to, or verifies signatures with, these
        // public keys, so they must belong to the unlocked private keys.
        if (!(await matchesAccountKeys(ownKeys, privateKeys))) {
          if (active) {
            setError(
              'The server returned public keys that do not match your account. Messaging is disabled to keep your conversations safe.'
            );
          }
          return;
        }
        const loadedConversations = await loadConversationList(
          currentUser,
          ownKeys,
          privateKeys.x25519PrivateKey,
          keyCache.current
        );
        if (!active) {
          return;
        }
        let acceptedKeys: ContactKeyRecords = {};
        try {
          acceptedKeys = await loadContactKeys(currentUser.id, privateKeys.x25519PrivateKey);
        } catch (storeError) {
          if (!(storeError instanceof ContactKeyStoreError)) {
            throw storeError;
          }
          setContactKeyWarning(
            'Saved contact verifications could not be read. Every contact is shown as not verified.'
          );
        }
        if (!active) {
          return;
        }
        userIDRef.current = currentUser.id;
        const remembered = rememberNewContacts(acceptedKeys, [
          ...friendContacts(friendsResult.friends || []),
          ...listContacts(loadedConversations, currentUser.id),
        ]);
        if (remembered === acceptedKeys) {
          contactKeysRef.current = acceptedKeys;
          setContactKeys(acceptedKeys);
        } else {
          commitContactKeys(remembered);
        }
        setUser(currentUser);
        setAccountKeys(ownKeys);
        setFriends(friendsResult.friends || []);
        setConversations(loadedConversations.direct);
        setGroups(loadedConversations.groups);
        if (!initialFriendID.current) {
          const first = listEntries(loadedConversations.direct, loadedConversations.groups)[0];
          selectedConversationIDRef.current = first ? entryID(first) : null;
          setSelectedConversationID(first ? entryID(first) : null);
        }
      } catch (loadError) {
        if (loadError instanceof ApiError && loadError.status === 401) {
          clearActivePrivateKeys();
          void navigate('/login', { replace: true });
          return;
        }
        setError(loadError instanceof Error ? loadError.message : 'Could not load conversations.');
      } finally {
        if (active) {
          setIsLoading(false);
        }
      }
    }

    void loadPage();
    return () => {
      active = false;
    };
  }, [commitContactKeys, navigate]);

  useEffect(
    () => () => {
      for (const chatKey of keyCache.current.values()) {
        clearChatKey(chatKey);
      }
      keyCache.current.clear();
      for (const objectUrl of objectUrlsRef.current.values()) {
        URL.revokeObjectURL(objectUrl);
      }
      objectUrlsRef.current.clear();
    },
    []
  );

  // Reset only the direct-chat UI when the resolved selection changes.
  const [previousID, setPreviousID] = useState(selectedID);
  if (previousID !== selectedID) {
    setPreviousID(selectedID);
    setComposer(null);
    setReachedStart(false);
    setLoadingEarlier(false);
  }

  useEffect(() => {
    selectedConversationIDRef.current = selectedID ?? null;
    pendingJump.current = null;
    const history = historyRequest.current;
    return () => {
      // Ignore outstanding requests even if we switch away and back to the same chat.
      history.version += 1;
    };
  }, [selectedID]);

  useEffect(() => {
    conversationsRef.current = conversations;
    groupsRef.current = groups;
    messagesRef.current = messages;
  }, [conversations, groups, messages]);

  function setContactVerification(contact: VerificationContact, verified: boolean) {
    const current = contactKeysRef.current;
    if (current) {
      commitContactKeys(acceptContactKeys(current, contact.id, contact.keys, verified));
    }
  }

  useEffect(() => {
    if (
      isLoading ||
      !friendIDFromURL ||
      !user ||
      !accountKeys ||
      !contactKeys ||
      openingFriendID.current === friendIDFromURL
    ) {
      return;
    }

    const existing = conversations.find((conversation) => conversation.peer_id === friendIDFromURL);
    if (existing) {
      selectedConversationIDRef.current = existing.id;
      return;
    }

    const friend = friends.find((candidate) => candidate.id === friendIDFromURL);
    if (!friend) {
      return;
    }
    // Opening a conversation wraps its key to the friend's public key, so it
    // waits until that key is accepted.
    const friendKeys = {
      public_key: friend.public_key,
      signing_public_key: friend.signing_public_key,
    };
    const friendKeyStatus = contactKeyStatus(contactKeys, friend.id, friendKeys);
    if (friendKeyStatus !== 'verified' && friendKeyStatus !== 'unverified') {
      return;
    }

    const privateKeys = getActivePrivateKeys();
    if (!privateKeys) {
      void navigate('/login', { replace: true });
      return;
    }
    openingFriendID.current = friend.id;
    void (async () => {
      try {
        const conversationID = await openDirectConversation(
          friend,
          user,
          accountKeys,
          keyCache.current
        );
        const refreshed = await loadConversationList(
          user,
          accountKeys,
          privateKeys.x25519PrivateKey,
          keyCache.current
        );
        rememberContacts(listContacts(refreshed, user.id));
        setConversations(refreshed.direct);
        setGroups((current) => mergeGroups(current, refreshed.groups));
        selectedConversationIDRef.current = conversationID;
        setSelectedConversationID(conversationID);
        setError(null);
      } catch (openError) {
        if (openError instanceof ApiError && openError.status === 401) {
          clearActivePrivateKeys();
          void navigate('/login', { replace: true });
          return;
        }
        setError(openError instanceof Error ? openError.message : 'Could not open conversation.');
      } finally {
        openingFriendID.current = null;
        setSearchParams({}, { replace: true });
      }
    })();
  }, [
    accountKeys,
    contactKeys,
    conversations,
    friends,
    friendIDFromURL,
    isLoading,
    navigate,
    rememberContacts,
    setSearchParams,
    user,
  ]);

  useEffect(() => {
    if (!selectedID || !selectedPeerID || !selectedPeerSigningKey || !user || !accountKeys) {
      return;
    }
    const conversation = {
      id: selectedID,
      peer_id: selectedPeerID,
      peer_signing_public_key: selectedPeerSigningKey,
    };
    const currentUser = user;
    const ownKeys = accountKeys;

    let active = true;
    const privateKeys = getActivePrivateKeys();
    if (!privateKeys) {
      void navigate('/login', { replace: true });
      return;
    }
    const unlockedPrivateKeys = privateKeys;

    async function loadMessages() {
      setIsLoadingMessages(true);
      setError(null);
      try {
        const response = await apiRequest<{ messages: ChatMessage[] }>(
          `/api/chats/${encodeURIComponent(conversation.id)}/messages`,
          { method: 'GET' }
        );
        const rendered = await Promise.all(
          response.messages.map((message) =>
            renderMessage(
              message,
              conversation,
              currentUser,
              ownKeys,
              unlockedPrivateKeys.x25519PrivateKey,
              keyCache.current,
              objectUrlsRef.current
            )
          )
        );
        if (active) {
          // Keep anything delivered live while the history was loading.
          setMessages((current) =>
            mergeMessages(
              current.filter((message) => message.chat_id === conversation.id),
              rendered
            )
          );
        }
      } catch (loadError) {
        if (loadError instanceof ApiError && loadError.status === 401) {
          clearActivePrivateKeys();
          void navigate('/login', { replace: true });
          return;
        }
        if (active) {
          setError(loadError instanceof Error ? loadError.message : 'Could not load messages.');
        }
      } finally {
        if (active) {
          setIsLoadingMessages(false);
        }
      }
    }

    void loadMessages();
    return () => {
      active = false;
    };
  }, [accountKeys, navigate, selectedID, selectedPeerID, selectedPeerSigningKey, user]);

  useEffect(() => {
    if (!user || !accountKeys) {
      return;
    }
    const currentUser = user;
    const ownKeys = accountKeys;
    let active = true;

    function leaveToLogin() {
      clearActivePrivateKeys();
      void navigate('/login', { replace: true });
    }

    function handleError(cause: unknown) {
      if (!active) {
        return;
      }
      if (cause instanceof ApiError && cause.status === 401) {
        leaveToLogin();
        return;
      }
      setError(cause instanceof Error ? cause.message : 'Could not receive new messages.');
    }

    async function refreshConversations(privateKey: Uint8Array) {
      const loaded = await loadConversationList(currentUser, ownKeys, privateKey, keyCache.current);
      if (active) {
        rememberContacts(listContacts(loaded, currentUser.id));
        setConversations((current) => mergeConversations(current, loaded.direct));
        setGroups((current) => mergeGroups(current, loaded.groups));
      }
      return loaded;
    }

    // Messages sent while disconnected are already stored on the server, so
    // catching up is a matter of fetching what is newer than what is shown.
    async function catchUp() {
      const privateKeys = getActivePrivateKeys();
      if (!privateKeys) {
        return;
      }
      const loaded = await refreshConversations(privateKeys.x25519PrivateKey);
      setGroupReloadToken((token) => token + 1);
      const conversation = loaded.direct.find(
        (item) => item.id === selectedConversationIDRef.current
      );
      if (!conversation) {
        return;
      }
      let cursor = catchUpCursor(
        messagesRef.current.filter((message) => message.chat_id === conversation.id)
      );
      let hasMore = true;
      while (active && hasMore) {
        const query = cursor === null ? '' : `?after=${cursor}`;
        const response = await apiRequest<{ messages: ChatMessage[] }>(
          `/api/chats/${encodeURIComponent(conversation.id)}/messages${query}`,
          { method: 'GET' }
        );
        const rendered = await Promise.all(
          response.messages.map((message) =>
            renderMessage(
              message,
              conversation,
              currentUser,
              ownKeys,
              privateKeys.x25519PrivateKey,
              keyCache.current,
              objectUrlsRef.current
            )
          )
        );
        if (!active || selectedConversationIDRef.current !== conversation.id) {
          return;
        }
        setMessages((current) => mergeMessages(current, rendered));
        hasMore = cursor !== null && response.messages.length === MESSAGE_PAGE_SIZE;
        cursor = response.messages.at(-1)?.server_seq ?? cursor;
      }
    }

    async function receive({ chat_id: chatID, message }: RealtimeMessageEvent) {
      const privateKeys = getActivePrivateKeys();
      if (!privateKeys) {
        return;
      }
      // A friend's first message arrives for a conversation not listed yet.
      let conversation = conversationsRef.current.find((item) => item.id === chatID);
      let group = groupsRef.current.find((item) => item.id === chatID);
      if (!conversation && !group) {
        const loaded = await refreshConversations(privateKeys.x25519PrivateKey);
        conversation = loaded.direct.find((item) => item.id === chatID);
        group = loaded.groups.find((item) => item.id === chatID);
      }
      if (group) {
        await receiveGroupMessage(group, message, privateKeys.x25519PrivateKey);
        return;
      }
      if (!conversation) {
        return;
      }
      const rendered = await renderMessage(
        message,
        conversation,
        currentUser,
        ownKeys,
        privateKeys.x25519PrivateKey,
        keyCache.current,
        objectUrlsRef.current
      );
      if (!active) {
        return;
      }
      if (selectedConversationIDRef.current === chatID) {
        setMessages((current) => mergeMessages(current, [rendered]));
      }
      setConversations((current) => withLatestMessage(current, chatID, message, rendered.text));
    }

    async function receiveGroupMessage(
      group: GroupConversation,
      message: GroupMessage,
      privateKey: Uint8Array
    ) {
      for (const listener of groupListeners.current.get(group.id) ?? []) {
        listener(message);
      }
      let preview: string;
      try {
        preview = await decryptGroupMessage(
          message,
          group,
          {
            id: currentUser.id,
            public_key: ownKeys.public_key,
            signing_public_key: ownKeys.signing_public_key,
          },
          privateKey,
          keyCache.current
        );
      } catch {
        preview = UNREADABLE_MESSAGE;
      }
      if (active) {
        setGroups((current) => withLatestMessage(current, group.id, message, preview));
      }
    }

    async function groupChanged() {
      const privateKeys = getActivePrivateKeys();
      if (!privateKeys) {
        return;
      }
      await refreshConversations(privateKeys.x25519PrivateKey);
      if (active) {
        setGroupReloadToken((token) => token + 1);
      }
    }

    const disconnect = connectRealtime({
      onConnected: () => {
        setIsReconnecting(false);
        void catchUp().catch(handleError);
      },
      onDisconnected: () => setIsReconnecting(true),
      onMessage: (event) => void receive(event).catch(handleError),
      onGroupChanged: () => void groupChanged().catch(handleError),
      onSessionEnded: leaveToLogin,
    });
    return () => {
      active = false;
      disconnect();
    };
  }, [accountKeys, navigate, rememberContacts, user]);

  useEffect(() => {
    if (!isLoadingMessages) {
      messagesEndRef.current?.scrollIntoView({ behavior: 'smooth', block: 'end' });
    }
  }, [selectedID, lastMessageId, isLoadingMessages]);

  useEffect(() => {
    if (pendingJump.current) {
      jumpToMessage(pendingJump.current);
      pendingJump.current = null;
    }
  }, [messages]);

  async function loadEarlier(targetId: string) {
    if (!selectedConversation || !user || !accountKeys || !firstSequence || loadingEarlier) return;
    const keys = getActivePrivateKeys();
    if (!keys) {
      void navigate('/login', { replace: true });
      return;
    }
    const conversation = selectedConversation;
    const viewer = user;
    const ownKeys = accountKeys;
    const history = historyRequest.current;
    const request = ++history.version;
    setLoadingEarlier(true);
    setError(null);
    try {
      // Page normally. No reply ID or quoted text goes into the HTTP request.
      const page = await apiRequest<{ messages: ChatMessage[] }>(
        `/api/chats/${encodeURIComponent(conversation.id)}/messages?before=${firstSequence}`,
        { method: 'GET' }
      );
      if (request !== history.version) return;
      const older = await Promise.all(
        page.messages.map((item) =>
          renderMessage(
            item,
            conversation,
            viewer,
            ownKeys,
            keys.x25519PrivateKey,
            keyCache.current,
            objectUrlsRef.current
          )
        )
      );
      if (request !== history.version || selectedConversationIDRef.current !== conversation.id) {
        return;
      }
      if (older.length < MESSAGE_PAGE_SIZE) setReachedStart(true);
      if (older.some((item) => item.id === targetId && !item.unavailable)) {
        pendingJump.current = targetId;
      }
      setMessages((current) => mergeMessages(current, older));
    } catch (err) {
      if (request !== history.version) return;
      if (err instanceof ApiError && err.status === 401) {
        clearActivePrivateKeys();
        void navigate('/login', { replace: true });
        return;
      }
      setError('Could not load earlier messages. Please try again.');
    } finally {
      if (request === history.version) setLoadingEarlier(false);
    }
  }

  async function sendMessage(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const text = draft.trim();
    if (
      isSending ||
      !text ||
      !selectedConversation ||
      !user ||
      !accountKeys ||
      !canSendToSelected
    ) {
      return;
    }
    const sourceConversationID = selectedConversation.id;
    const privateKeys = getActivePrivateKeys();
    if (!privateKeys) {
      void navigate('/login', { replace: true });
      return;
    }

    setIsSending(true);
    setError(null);
    try {
      const chatKey = await getChatKey(
        selectedConversation.id,
        selectedConversation.current_epoch,
        accountKeys.public_key,
        privateKeys.x25519PrivateKey,
        keyCache.current
      );
      const encrypted = await encryptTextMessage(
        text,
        selectedConversation.id,
        selectedConversation.current_epoch,
        crypto.randomUUID(),
        user.id,
        chatKey,
        privateKeys.ed25519PrivateKey,
        replyTo?.id
      );
      const saved = await apiRequest<ChatMessage>(
        `/api/chats/${encodeURIComponent(selectedConversation.id)}/messages`,
        {
          body: {
            id: encrypted.id,
            epoch: encrypted.epoch,
            type: encrypted.type,
            ciphertext: encrypted.ciphertext,
            nonce: encrypted.nonce,
            signature: encrypted.signature,
            client_timestamp: encrypted.client_timestamp,
          },
        }
      );
      const decrypted = await decryptTextContent(
        saved as EncryptedTextMessage,
        selectedConversation.id,
        chatKey,
        accountKeys.signing_public_key
      );
      const rendered: RenderedMessage = {
        id: saved.id,
        chat_id: sourceConversationID,
        sender_id: saved.sender_id,
        kind: 'text',
        ...decrypted,
        client_timestamp: saved.client_timestamp,
        server_seq: saved.server_seq,
      };
      if (selectedConversationIDRef.current === sourceConversationID) {
        setComposer((current) => (current === activeComposer ? null : current));
      }
      applySentMessage(sourceConversationID, saved, rendered);
    } catch (sendError) {
      if (sendError instanceof ApiError && sendError.status === 401) {
        clearActivePrivateKeys();
        void navigate('/login', { replace: true });
        return;
      }
      if (sendError instanceof ApiError && sendError.status === 403) {
        try {
          const response = await apiRequest<ChatListResponse>('/api/chats', { method: 'GET' });
          const refreshed = response.conversations.find(
            (conversation): conversation is Omit<ChatConversation, 'preview'> =>
              !isGroupItem(conversation) && conversation.id === sourceConversationID
          );
          const interactionStatus = refreshed?.interaction_status ?? 'not_friends';
          setConversations((current) =>
            current.map((conversation) =>
              conversation.id === sourceConversationID
                ? { ...conversation, interaction_status: interactionStatus }
                : conversation
            )
          );
        } catch (refreshError) {
          if (selectedConversationIDRef.current === sourceConversationID) {
            setError(
              refreshError instanceof Error
                ? refreshError.message
                : 'Could not refresh conversation permissions.'
            );
          }
          return;
        }
      }
      if (selectedConversationIDRef.current === sourceConversationID) {
        setError(sendError instanceof Error ? sendError.message : 'Could not send this message.');
      }
    } finally {
      setIsSending(false);
    }
  }

  function leaveToLogin() {
    clearActivePrivateKeys();
    void navigate('/login', { replace: true });
  }

  /** Reloads every conversation, e.g. after a group changed under the user. */
  async function reloadLists() {
    const privateKeys = getActivePrivateKeys();
    if (!user || !accountKeys || !privateKeys) {
      leaveToLogin();
      return;
    }
    try {
      const loaded = await loadConversationList(
        user,
        accountKeys,
        privateKeys.x25519PrivateKey,
        keyCache.current
      );
      rememberContacts(listContacts(loaded, user.id));
      setConversations((current) => mergeConversations(current, loaded.direct));
      setGroups((current) => mergeGroups(current, loaded.groups));
      setGroupReloadToken((token) => token + 1);
    } catch (reloadError) {
      if (reloadError instanceof ApiError && reloadError.status === 401) {
        leaveToLogin();
        return;
      }
      setError(reloadError instanceof Error ? reloadError.message : 'Could not reload groups.');
    }
  }

  async function handleUpdateGroupInfo(group: GroupConversation, info: GroupInfo) {
    const privateKeys = getActivePrivateKeys();
    if (!user || !accountKeys || !privateKeys) {
      leaveToLogin();
      return;
    }
    const viewer = {
      id: user.id,
      public_key: accountKeys.public_key,
      signing_public_key: accountKeys.signing_public_key,
    };
    try {
      const key = await getGroupKey(
        group.id,
        group.current_epoch,
        viewer,
        privateKeys.x25519PrivateKey,
        keyCache.current
      );
      const encrypted = await encryptGroupInfo(
        info,
        group.id,
        group.current_epoch,
        user.id,
        key,
        privateKeys.ed25519PrivateKey
      );
      await apiRequest(`/api/groups/${encodeURIComponent(group.id)}/info`, {
        method: 'PUT',
        body: {
          expected_epoch: group.current_epoch,
          info: {
            ciphertext: encrypted.ciphertext,
            nonce: encrypted.nonce,
            signature: encrypted.signature,
          },
        },
      });
      await reloadLists();
    } catch (updateError) {
      if (updateError instanceof ApiError && updateError.status === 401) {
        leaveToLogin();
        return;
      }
      if (updateError instanceof ApiError && updateError.status === 409) {
        await reloadLists();
        throw new Error('The group changed while you were editing. Try again.');
      }
      throw updateError;
    }
  }

  /**
   * Moves a group to a new epoch with a fresh key sealed to exactly
   * `memberIDs`, re-encrypting the info for it. `send` makes the request.
   */
  async function changeGroupEpoch(
    group: GroupConversation,
    memberIDs: string[],
    send: (body: Record<string, unknown>) => Promise<unknown>
  ) {
    const privateKeys = getActivePrivateKeys();
    if (!user || !accountKeys || !privateKeys) {
      leaveToLogin();
      return;
    }
    // Keys are only sealed to identity keys this device has accepted.
    const recipients = memberIDs.map((id) => {
      if (id === user.id) {
        return { id, public_key: accountKeys.public_key };
      }
      const contact = contactsByID.get(id);
      const status = keyStatusOf(contact);
      if (!contact || (status !== 'verified' && status !== 'unverified')) {
        throw new Error(
          `Accept the new keys of ${contact?.username ?? 'every member'} before changing the group.`
        );
      }
      return { id, public_key: contact.keys.public_key };
    });
    const epoch = group.current_epoch + 1;
    const chatKey = await createChatKey();
    let keepKey = false;
    try {
      const [info, wrappedKeys] = await Promise.all([
        encryptGroupInfo(
          { name: group.name, description: group.description },
          group.id,
          epoch,
          user.id,
          chatKey,
          privateKeys.ed25519PrivateKey
        ),
        wrapGroupKey(chatKey, recipients),
      ]);
      await send({
        expected_epoch: group.current_epoch,
        wrapped_keys: wrappedKeys,
        info: { ciphertext: info.ciphertext, nonce: info.nonce, signature: info.signature },
      });
      keyCache.current.set(`${group.id}:${epoch}`, chatKey);
      keepKey = true;
    } catch (changeError) {
      if (changeError instanceof ApiError && changeError.status === 401) {
        leaveToLogin();
        return;
      }
      if (changeError instanceof ApiError && changeError.status === 409) {
        await reloadLists();
        throw new GroupChangedError();
      }
      throw changeError;
    } finally {
      if (!keepKey) {
        clearChatKey(chatKey);
      }
    }
    await reloadLists();
  }

  async function handleAddMembers(group: GroupConversation, newMemberIDs: string[]) {
    await changeGroupEpoch(
      group,
      [...group.members.map((member) => member.id), ...newMemberIDs],
      (body) =>
        apiRequest(`/api/groups/${encodeURIComponent(group.id)}/members`, {
          body: { ...body, member_ids: newMemberIDs },
        })
    );
  }

  async function handleRemoveMember(group: GroupConversation, memberID: string) {
    await changeGroupEpoch(
      group,
      group.members.map((member) => member.id).filter((id) => id !== memberID),
      (body) =>
        apiRequest(
          `/api/groups/${encodeURIComponent(group.id)}/members/${encodeURIComponent(memberID)}`,
          { method: 'DELETE', body }
        )
    );
  }

  async function handleLeaveGroup(group: GroupConversation) {
    try {
      await apiRequest(`/api/groups/${encodeURIComponent(group.id)}/leave`, { method: 'POST' });
    } catch (leaveError) {
      if (leaveError instanceof ApiError && leaveError.status === 401) {
        leaveToLogin();
        return;
      }
      throw leaveError;
    }
    setGroupInfoID(null);
    if (selectedConversationIDRef.current === group.id) {
      selectedConversationIDRef.current = null;
      setSelectedConversationID(null);
    }
    setGroups((current) => current.filter((item) => item.id !== group.id));
    await reloadLists();
  }

  async function handleCreateGroup(info: GroupInfo, memberIDs: string[]) {
    const privateKeys = getActivePrivateKeys();
    if (!user || !accountKeys || !privateKeys) {
      leaveToLogin();
      return;
    }
    const members = memberIDs.map((id) => {
      const contact = contactsByID.get(id);
      const status = keyStatusOf(contact);
      if (!contact || (status !== 'verified' && status !== 'unverified')) {
        throw new Error('Accept the new keys of every member before creating the group.');
      }
      return { id, public_key: contact.keys.public_key };
    });
    try {
      const groupID = await createGroup(
        info,
        members,
        user,
        accountKeys,
        privateKeys.ed25519PrivateKey,
        keyCache.current
      );
      await reloadLists();
      selectedConversationIDRef.current = groupID;
      setSelectedConversationID(groupID);
      setIsCreatingGroup(false);
    } catch (createError) {
      if (createError instanceof ApiError && createError.status === 401) {
        leaveToLogin();
        return;
      }
      throw createError;
    }
  }

  useEffect(() => {
    rotateSelectedGroup.current = () =>
      selectedGroup
        ? changeGroupEpoch(
            selectedGroup,
            selectedGroup.members.map((member) => member.id),
            (body) =>
              apiRequest(`/api/groups/${encodeURIComponent(selectedGroup.id)}/rotate`, { body })
          )
        : Promise.resolve();
  });
  useEffect(() => {
    if (!pendingRotation || attemptedRotations.current.has(pendingRotation)) {
      return;
    }
    attemptedRotations.current.add(pendingRotation);
    rotateSelectedGroup.current().catch((rotationError: unknown) => {
      // Another member rotated first; the reload already picked that up.
      if (!(rotationError instanceof GroupChangedError)) {
        setError(
          rotationError instanceof Error ? rotationError.message : 'Could not update the group key.'
        );
      }
    });
  }, [pendingRotation]);

  function applySentMessage(conversationID: string, saved: ChatMessage, rendered: RenderedMessage) {
    if (selectedConversationIDRef.current === conversationID) {
      // The live connection may have delivered this message already.
      setMessages((current) => mergeMessages(current, [rendered]));
    }
    setConversations((current) => withLatestMessage(current, conversationID, saved, rendered.text));
  }

  async function handleImageSelected(event: ChangeEvent<HTMLInputElement>) {
    const file = event.currentTarget.files?.[0];
    event.currentTarget.value = '';
    if (
      isSending ||
      !file ||
      !selectedConversation ||
      !user ||
      !accountKeys ||
      !canSendToSelected
    ) {
      return;
    }
    // console.log(file.type);
    if (!file.type.startsWith('image/')) {
      setError('Please choose a valid image file.');
      return;
    }
    if (file.size <= 0 || file.size > MAX_IMAGE_BYTES) {
      setError(`Image size must be ${MAX_IMAGE_LABEL} or smaller.`);
      return;
    }

    const sourceConversation = selectedConversation;
    const sourceConversationID = sourceConversation.id;
    const sourceEpoch = sourceConversation.current_epoch;
    const privateKeys = getActivePrivateKeys();
    if (!privateKeys) {
      void navigate('/login', { replace: true });
      return;
    }

    setIsSending(true);
    setError(null);
    try {
      const messageID = crypto.randomUUID();
      const chatKey = await getChatKey(
        sourceConversationID,
        sourceEpoch,
        accountKeys.public_key,
        privateKeys.x25519PrivateKey,
        keyCache.current
      );
      const { encryptedBytes, fileNonce } = await encryptImageBytes(
        file,
        sourceConversationID,
        sourceEpoch,
        messageID,
        user.id,
        chatKey
      );

      const uploadResponse = await fetch(
        `${getApiBaseUrl()}/api/chats/${encodeURIComponent(sourceConversationID)}/attachments`,
        {
          method: 'POST',
          credentials: 'include',
          headers: { 'Content-Type': 'application/octet-stream' },
          body: new Uint8Array(encryptedBytes),
        }
      );
      if (uploadResponse.status === 401) {
        clearActivePrivateKeys();
        void navigate('/login', { replace: true });
        return;
      }
      if (!uploadResponse.ok) {
        const errBody = (await uploadResponse.json().catch(() => null)) as {
          error?: string;
        } | null;
        throw new Error(errBody?.error || 'Could not upload encrypted image.');
      }
      const { blob_url: blobUrl } = (await uploadResponse.json()) as UploadAttachmentResponse;

      const signedEnvelope = await createSignedImageMessage({
        messageId: messageID,
        chatId: sourceConversationID,
        epoch: sourceEpoch,
        senderId: user.id,
        blobUrl,
        mimeType: file.type,
        fileNonce,
        ...(replyTo && { replyToId: replyTo.id }),
        chatKey,
        signingPrivateKey: privateKeys.ed25519PrivateKey,
      });

      const saved = await apiRequest<ChatMessage>(
        `/api/chats/${encodeURIComponent(sourceConversationID)}/messages`,
        {
          body: {
            id: signedEnvelope.id,
            epoch: signedEnvelope.epoch,
            type: signedEnvelope.type,
            ciphertext: signedEnvelope.ciphertext,
            nonce: signedEnvelope.nonce,
            signature: signedEnvelope.signature,
            client_timestamp: signedEnvelope.client_timestamp,
          },
        }
      );

      const rendered = await renderMessage(
        saved,
        sourceConversation,
        user,
        accountKeys,
        privateKeys.x25519PrivateKey,
        keyCache.current,
        objectUrlsRef.current
      );
      applySentMessage(sourceConversationID, saved, rendered);
      if (replyTo) {
        setComposer((current) =>
          current === activeComposer ? { chatId: sourceConversationID, text: draft } : current
        );
      }
    } catch (uploadErr) {
      if (uploadErr instanceof ApiError && uploadErr.status === 401) {
        clearActivePrivateKeys();
        void navigate('/login', { replace: true });
        return;
      }
      if (selectedConversationIDRef.current === sourceConversationID) {
        setError(uploadErr instanceof Error ? uploadErr.message : 'Could not send image.');
      }
    } finally {
      setIsSending(false);
    }
  }

  function handleMessageKeyDown(event: KeyboardEvent<HTMLTextAreaElement>) {
    if (event.nativeEvent.isComposing) return;
    if (event.key === 'Escape' && replyTo) {
      event.preventDefault();
      setComposer({ chatId: replyTo.chat_id, text: draft });
      return;
    }
    if (event.key === 'Enter' && !event.shiftKey) {
      event.preventDefault();
      event.currentTarget.form?.requestSubmit();
    }
  }

  return (
    <main className="chat-screen flex h-dvh flex-col overflow-hidden bg-canvas text-fg lg:flex-row">
      <Sidebar currentUser={user} responsive />
      <div className="flex min-w-0 min-h-0 flex-1 p-3 sm:p-5">
        <section className="mx-auto flex min-h-0 w-full max-w-[1440px] overflow-hidden rounded-xl border border-line bg-card shadow-card">
          <aside
            className={`chat-list-panel w-full shrink-0 border-r border-line sm:w-[300px] lg:w-[344px] ${
              selectedConversation || selectedGroup ? 'hidden sm:flex' : 'flex'
            } flex-col`}
            aria-label="Conversations"
          >
            <header className="border-b border-line px-5 pb-4 pt-5">
              <p className="text-[9px] font-medium uppercase tracking-[0.14em] text-muted">
                Your private space
              </p>
              <div className="mt-1 flex items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <h1 className="text-2xl font-semibold tracking-tight">Chats</h1>
                  <span className="rounded-md bg-field px-1.5 py-0.5 text-[10px] text-muted">
                    {allEntries.length.toString().padStart(2, '0')}
                  </span>
                </div>
                <div className="flex items-center gap-1.5">
                  <button
                    type="button"
                    onClick={() => setIsCreatingGroup(true)}
                    className="flex h-8 items-center justify-center rounded-lg border border-line px-2.5 text-[11px] text-muted transition hover:bg-field hover:text-fg"
                    aria-label="New group"
                    title="New group"
                  >
                    New group
                  </button>
                  <button
                    type="button"
                    onClick={() => void navigate('/friends')}
                    className="flex size-8 items-center justify-center rounded-lg border border-line text-muted transition hover:bg-field hover:text-fg"
                    aria-label="Find a friend to start a conversation"
                    title="Find a friend to start a conversation"
                  >
                    <PlusIcon />
                  </button>
                </div>
              </div>
              <p className="mt-1 text-xs text-muted">Your conversations and groups</p>
              {isReconnecting && (
                <p className="mt-1 text-[11px] text-danger" role="status">
                  Reconnecting… new messages may be delayed.
                </p>
              )}
              <label className="relative mt-4 block">
                <span className="pointer-events-none absolute inset-y-0 left-3 flex items-center text-muted">
                  <SearchIcon />
                </span>
                <input
                  className="h-10 w-full rounded-lg border border-transparent bg-field pl-9 pr-3 text-xs text-fg outline-none placeholder:text-muted focus:border-accent"
                  type="search"
                  aria-label="Search conversations"
                  placeholder="Search conversations"
                  value={conversationQuery}
                  onChange={(event) => setConversationQuery(event.currentTarget.value)}
                />
              </label>
              <div className="mt-3 flex items-center gap-2 text-[11px]">
                <span className="rounded-md bg-card px-3 py-1.5 font-medium text-fg">
                  All messages
                </span>
                <span aria-disabled="true" className="px-2 py-1.5 text-muted/60">
                  Unread
                </span>
              </div>
            </header>
            {visibleError && (
              <p
                className="mx-4 mt-4 rounded-lg bg-danger/10 px-3 py-2 text-xs text-danger"
                role="alert"
              >
                {visibleError}
              </p>
            )}
            <div className="flex-1 overflow-y-auto px-2 py-3">
              {isLoading ? (
                <p className="px-3 py-5 text-sm text-muted">Loading conversations...</p>
              ) : allEntries.length === 0 ? (
                <p className="px-3 py-5 text-sm text-muted">
                  No conversations yet. Open a chat from your friends list.
                </p>
              ) : filteredEntries.length === 0 ? (
                <p className="px-3 py-5 text-sm text-muted">No conversations match your search.</p>
              ) : (
                <ul className="space-y-1">
                  {filteredEntries.map((entry) =>
                    entry.kind === 'group' ? (
                      <li key={entry.group.id}>
                        <button
                          type="button"
                          aria-pressed={selectedConversationID === entry.group.id}
                          onClick={() => {
                            setError(null);
                            setSearchParams({}, { replace: true });
                            selectedConversationIDRef.current = entry.group.id;
                            setSelectedConversationID(entry.group.id);
                          }}
                          className={`flex w-full items-center gap-3 rounded-lg px-3 py-3 text-left transition ${
                            selectedConversationID === entry.group.id
                              ? 'bg-accent-soft'
                              : 'hover:bg-field/70'
                          }`}
                        >
                          <span className="flex size-10 shrink-0 items-center justify-center rounded-xl bg-accent-soft text-xs font-semibold text-accent">
                            {groupInitials(entry.group.name)}
                          </span>
                          <span className="min-w-0 flex-1">
                            <span className="flex items-center gap-1.5">
                              <span className="truncate text-sm font-medium">
                                {entry.group.name}
                              </span>
                              <span className="shrink-0 rounded bg-field px-1 text-[9px] text-muted">
                                {entry.group.member_count}
                              </span>
                            </span>
                            <span className="mt-1 block truncate text-[11px] text-muted">
                              {entry.group.preview}
                            </span>
                          </span>
                          {entry.group.latest_message && (
                            <time className="self-start pt-0.5 text-[9px] text-muted">
                              {formatConversationTime(entry.group.latest_message.client_timestamp)}
                            </time>
                          )}
                        </button>
                      </li>
                    ) : (
                      <li key={entry.conversation.id}>
                        <button
                          type="button"
                          aria-pressed={
                            (selectedConversationID ?? urlConversationID) === entry.conversation.id
                          }
                          onClick={() => {
                            setError(null);
                            setSearchParams({}, { replace: true });
                            selectedConversationIDRef.current = entry.conversation.id;
                            setSelectedConversationID(entry.conversation.id);
                          }}
                          className={`flex w-full items-center gap-3 rounded-lg px-3 py-3 text-left transition ${
                            (selectedConversationID ?? urlConversationID) === entry.conversation.id
                              ? 'bg-accent-soft'
                              : 'hover:bg-field/70'
                          }`}
                        >
                          <span className="flex size-10 shrink-0 items-center justify-center rounded-full bg-accent-soft text-xs font-semibold text-accent">
                            {entry.conversation.peer_username.slice(0, 2).toUpperCase()}
                          </span>
                          <span className="min-w-0 flex-1">
                            <span className="block truncate text-sm font-medium">
                              {entry.conversation.peer_username}
                            </span>
                            <span className="mt-1 block truncate text-[11px] text-muted">
                              {entry.conversation.preview}
                            </span>
                          </span>
                          {entry.conversation.latest_message && (
                            <time className="self-start pt-0.5 text-[9px] text-muted">
                              {formatConversationTime(
                                entry.conversation.latest_message.client_timestamp
                              )}
                            </time>
                          )}
                        </button>
                      </li>
                    )
                  )}
                </ul>
              )}
            </div>
            <div className="flex items-center gap-2 border-t border-line px-4 py-3 text-[10px] text-muted">
              <LockIcon />
              Private conversations. Peace of mind.
            </div>
          </aside>

          <div
            className={`chat-conversation-panel min-w-0 flex-1 flex-col ${
              selectedConversation || selectedGroup ? 'flex' : 'hidden sm:flex'
            }`}
          >
            {selectedConversation ? (
              <>
                <header className="flex items-center gap-3 border-b border-line px-4 py-4 sm:px-7">
                  <button
                    className="rounded-lg px-2 py-1 text-sm text-muted hover:bg-field sm:hidden"
                    type="button"
                    onClick={() => {
                      selectedConversationIDRef.current = null;
                      setSelectedConversationID(null);
                      setSearchParams({}, { replace: true });
                    }}
                    aria-label="Back to conversations"
                  >
                    ←
                  </button>
                  <div className="flex size-10 shrink-0 items-center justify-center rounded-full bg-accent-soft text-xs font-semibold text-accent">
                    {selectedConversation.peer_username.slice(0, 2).toUpperCase()}
                  </div>
                  <div className="min-w-0 flex-1">
                    <h2 className="truncate text-sm font-semibold">
                      {selectedConversation.peer_username}
                    </h2>
                    {selectedContact && selectedKeyStatus && (
                      <div className="mt-1">
                        <ContactKeyBadge
                          status={selectedKeyStatus}
                          username={selectedContact.username}
                          onClick={() => setVerifyingContactID(selectedContact.id)}
                        />
                      </div>
                    )}
                  </div>
                  <span className="hidden items-center gap-1.5 rounded-full border border-line px-2.5 py-1.5 text-[10px] text-accent sm:inline-flex">
                    <LockIcon />
                    End-to-end encrypted
                  </span>
                  <div className="hidden items-center gap-1 border-l border-line pl-3 sm:flex">
                    <button
                      type="button"
                      disabled
                      aria-label="Search messages is unavailable"
                      className="flex size-8 items-center justify-center rounded-lg text-muted opacity-60"
                    >
                      <SearchIcon />
                    </button>
                    <button
                      type="button"
                      disabled
                      aria-label="More conversation actions are unavailable"
                      className="flex size-8 items-center justify-center rounded-lg text-muted opacity-60"
                    >
                      <MoreIcon />
                    </button>
                  </div>
                </header>

                <div className="flex-1 overflow-y-auto px-4 py-5 sm:px-10 sm:py-7">
                  {isLoadingMessages ? (
                    <p className="text-center text-xs text-muted">Loading messages...</p>
                  ) : visibleMessages.length === 0 ? (
                    <div className="flex h-full flex-col items-center justify-center px-6 text-center">
                      <div className="mb-4 flex size-16 items-center justify-center rounded-2xl border border-line bg-field text-accent">
                        <ShieldIcon />
                      </div>
                      <h3 className="text-lg font-medium">Your conversations stay yours.</h3>
                      {!interactionNotice && (
                        <p className="mt-2 max-w-sm text-sm leading-6 text-muted">
                          Send a message to start a private conversation with{' '}
                          {selectedConversation.peer_username}.
                        </p>
                      )}
                    </div>
                  ) : (
                    <>
                      {visibleMessages[0] && (
                        <div
                          className="mx-auto mb-5 flex max-w-3xl items-center gap-3"
                          aria-label={formatMessageDate(visibleMessages[0].client_timestamp)}
                        >
                          <span className="h-px flex-1 bg-line" />
                          <span className="text-[10px] text-muted">
                            {formatMessageDate(visibleMessages[0].client_timestamp)}
                          </span>
                          <span className="h-px flex-1 bg-line" />
                        </div>
                      )}
                      <div className="mx-auto mb-7 flex max-w-md items-start gap-2.5 rounded-lg border border-line/80 bg-field/60 px-3 py-2.5 text-[11px] leading-5 text-muted">
                        <LockIcon />
                        <span>
                          Messages are end-to-end encrypted, so the server stores only copies it
                          cannot read.{' '}
                          <Link to="/privacy" className="text-accent hover:underline">
                            What the server can see
                          </Link>
                        </span>
                      </div>
                      <ol
                        className="mx-auto max-w-3xl space-y-2"
                        aria-label="Conversation messages"
                      >
                        {visibleMessages.map((message, index) => {
                          const isOutgoing = message.sender_id === user?.id;
                          const reference = message.replyToId;
                          const original = reference ? messagesById.get(reference) : undefined;
                          const previous = visibleMessages[index - 1];
                          const startsNewDay =
                            previous !== undefined &&
                            getLocalDateKey(previous.client_timestamp) !==
                              getLocalDateKey(message.client_timestamp);
                          const startsNewGroup =
                            previous === undefined ||
                            startsNewDay ||
                            previous.sender_id !== message.sender_id;
                          const showAvatar = !isOutgoing && startsNewGroup;
                          const bubbleStyle = isOutgoing
                            ? `bg-[#214e49] text-[#e0f3ed] ${
                                startsNewGroup ? 'rounded-br-sm' : 'rounded-r-md'
                              }`
                            : `bg-[#1d2a36] text-fg ${
                                startsNewGroup ? 'rounded-bl-sm' : 'rounded-l-md'
                              }`;

                          return (
                            <li className={`${startsNewDay ? 'pt-4' : ''}`} key={message.id}>
                              {startsNewDay && (
                                <div
                                  className="mb-5 flex items-center gap-3"
                                  aria-label={formatMessageDate(message.client_timestamp)}
                                >
                                  <span className="h-px flex-1 bg-line" />
                                  <span className="text-[10px] text-muted">
                                    {formatMessageDate(message.client_timestamp)}
                                  </span>
                                  <span className="h-px flex-1 bg-line" />
                                </div>
                              )}
                              <div
                                className={`flex items-end gap-2.5 ${isOutgoing ? 'justify-end' : ''}`}
                              >
                                {!isOutgoing && (
                                  <span
                                    className={`flex size-7 shrink-0 items-center justify-center rounded-full bg-accent-soft text-[10px] font-semibold text-accent ${
                                      showAvatar ? '' : 'invisible'
                                    }`}
                                    aria-hidden="true"
                                  >
                                    {selectedConversation.peer_username.slice(0, 1).toUpperCase()}
                                  </span>
                                )}
                                <MessageBubble
                                  message={message}
                                  photo={
                                    message.kind === 'image' && message.imageUrl ? (
                                      <ChatPhoto src={message.imageUrl} bubbleStyle="" />
                                    ) : undefined
                                  }
                                  original={original}
                                  outgoing={isOutgoing}
                                  author={
                                    original?.sender_id === user?.id
                                      ? 'You'
                                      : selectedConversation.peer_username
                                  }
                                  bubbleStyle={bubbleStyle}
                                  onReply={
                                    canSendToSelected && !isSending && !message.unavailable
                                      ? () => {
                                          setComposer({
                                            chatId: message.chat_id,
                                            text: draft,
                                            replyToId: message.id,
                                          });
                                          composerRef.current?.focus({ preventScroll: true });
                                        }
                                      : undefined
                                  }
                                  onLoadEarlier={
                                    reference &&
                                    !original &&
                                    !reachedStart &&
                                    (firstSequence ?? 0) > 1
                                      ? () => void loadEarlier(reference)
                                      : undefined
                                  }
                                  loadingEarlier={loadingEarlier}
                                />
                              </div>
                            </li>
                          );
                        })}
                      </ol>
                    </>
                  )}
                  <div ref={messagesEndRef} />
                </div>

                <footer className="border-t border-line px-4 py-4 sm:px-7 sm:py-4">
                  {selectedContact && selectedKeyStatus === 'changed' && (
                    <div className="mb-3">
                      <KeyChangedNotice
                        username={selectedContact.username}
                        onReview={() => setVerifyingContactID(selectedContact.id)}
                        onAccept={() => setContactVerification(selectedContact, false)}
                      />
                    </div>
                  )}
                  <form onSubmit={(event) => void sendMessage(event)}>
                    {replyTo && !replyTo.unavailable && (
                      <div
                        className="mx-auto mb-2 flex max-w-3xl items-center gap-2"
                        role="group"
                        aria-label="Reply preview"
                      >
                        <Quote
                          original={replyTo}
                          author={
                            replyTo.sender_id === user?.id
                              ? 'yourself'
                              : selectedConversation.peer_username
                          }
                          composing
                        />
                        <button
                          type="button"
                          className="flex size-9 shrink-0 items-center justify-center rounded-full text-xl text-muted hover:bg-field hover:text-fg"
                          aria-label="Cancel reply"
                          title="Cancel reply"
                          disabled={isSending}
                          onClick={() => {
                            setComposer({ chatId: replyTo.chat_id, text: draft });
                            composerRef.current?.focus({ preventScroll: true });
                          }}
                        >
                          ×
                        </button>
                      </div>
                    )}
                    <input
                      ref={fileInputRef}
                      type="file"
                      accept="image/*"
                      className="hidden"
                      aria-label={`Attach image (max ${MAX_IMAGE_LABEL})`}
                      onChange={(event) => void handleImageSelected(event)}
                    />
                    <div
                      className={`mx-auto flex max-w-3xl items-center gap-2 rounded-xl border border-line p-2 ${
                        canSendToSelected ? 'bg-[#101820]' : 'bg-field opacity-70'
                      }`}
                    >
                      <button
                        className="flex size-8 shrink-0 items-center justify-center rounded-lg text-muted transition hover:bg-field hover:text-fg disabled:cursor-not-allowed disabled:opacity-50"
                        type="button"
                        aria-label={`Attach image (max ${MAX_IMAGE_LABEL})`}
                        title={`Attach image (max ${MAX_IMAGE_LABEL})`}
                        disabled={isSending || !canSendToSelected}
                        onClick={() => fileInputRef.current?.click()}
                      >
                        <PaperclipIcon />
                      </button>
                      <textarea
                        ref={composerRef}
                        className="min-h-9 flex-1 resize-none bg-transparent px-1 py-2 text-xs text-fg outline-none placeholder:text-muted"
                        aria-label="Message"
                        placeholder={interactionNotice ?? 'Write a message…'}
                        rows={1}
                        value={draft}
                        onChange={(event) =>
                          setComposer({
                            ...activeComposer,
                            chatId: selectedConversation.id,
                            text: event.currentTarget.value,
                          })
                        }
                        onKeyDown={handleMessageKeyDown}
                        disabled={isSending || !canSendToSelected}
                      />
                      <button
                        className="flex size-8 shrink-0 items-center justify-center rounded-lg bg-accent text-on-accent transition hover:bg-accent-hover disabled:cursor-not-allowed disabled:opacity-50"
                        type="submit"
                        aria-label="Send message"
                        disabled={!draft.trim() || isSending || !canSendToSelected}
                      >
                        <SendIcon />
                      </button>
                    </div>
                    <div className="mx-auto mt-2 flex max-w-3xl flex-wrap items-center justify-between gap-3 px-1 text-[9px] text-muted">
                      <Link
                        to="/privacy"
                        className="inline-flex items-center gap-1.5 hover:text-fg hover:underline"
                        aria-label="End-to-end encrypted. What the server can see"
                      >
                        <LockIcon />
                        End-to-end encrypted
                      </Link>
                      <span>
                        Max image size: {MAX_IMAGE_LABEL} · Enter to send · Shift + Enter for a new
                        line
                      </span>
                    </div>
                    {error && (
                      <p className="mx-auto mt-2 max-w-3xl text-xs text-danger" role="alert">
                        {error}
                      </p>
                    )}
                  </form>
                </footer>
              </>
            ) : selectedGroup && user && accountKeys ? (
              <GroupConversationPanel
                key={`${selectedGroup.id}:${user.id}:${selectedGroup.joined_epoch}`}
                group={selectedGroup}
                viewer={{
                  id: user.id,
                  public_key: accountKeys.public_key,
                  signing_public_key: accountKeys.signing_public_key,
                }}
                keyCache={chatKeys}
                subscribe={subscribeToGroup}
                reloadToken={groupReloadToken}
                canSend={selectedGroupChanged.length === 0 && !selectedGroup.rotation_required}
                notice={
                  selectedGroupChanged[0] ? (
                    <KeyChangedNotice
                      username={selectedGroupChanged[0].username}
                      onReview={() => setVerifyingContactID(selectedGroupChanged[0].id)}
                      onAccept={() => setContactVerification(selectedGroupChanged[0], false)}
                    />
                  ) : selectedGroup.rotation_required ? (
                    <p
                      className="mx-auto max-w-3xl text-center text-[11px] text-muted"
                      role="status"
                    >
                      Someone left the group. Updating the group key…
                    </p>
                  ) : null
                }
                onBack={() => {
                  selectedConversationIDRef.current = null;
                  setSelectedConversationID(null);
                }}
                onSent={(message, text) =>
                  setGroups((current) =>
                    withLatestMessage(current, selectedGroup.id, message, text)
                  )
                }
                onOpenInfo={() => setGroupInfoID(selectedGroup.id)}
                onStale={() => void reloadLists()}
                onUnauthorized={leaveToLogin}
              />
            ) : pendingFriend && pendingFriendKeyStatus === 'changed' ? (
              <div className="flex flex-1 items-center justify-center p-8">
                <KeyChangedNotice
                  username={pendingFriend.username}
                  onReview={() => setVerifyingContactID(pendingFriend.id)}
                  onAccept={() => setContactVerification(pendingFriend, false)}
                />
              </div>
            ) : (
              <div className="flex flex-1 items-center justify-center p-8 text-center">
                <div className="max-w-sm">
                  <div className="mx-auto mb-4 flex size-16 items-center justify-center rounded-2xl border border-line bg-field text-accent">
                    <ShieldIcon />
                  </div>
                  <h2 className="text-lg font-semibold">Your conversations stay yours.</h2>
                  <p className="mt-2 text-sm leading-6 text-muted">
                    Choose a conversation or open one from your friends list.
                  </p>
                </div>
              </div>
            )}
          </div>
        </section>
      </div>
      {selectedGroup && user && groupInfoID === selectedGroup.id && (
        <GroupInfoPanel
          group={selectedGroup}
          viewerID={user.id}
          keyStatusOf={(memberID) => keyStatusOf(contactsByID.get(memberID))}
          onVerify={setVerifyingContactID}
          onClose={() => setGroupInfoID(null)}
          onSaveInfo={(info) => handleUpdateGroupInfo(selectedGroup, info)}
          addCandidates={groupCandidates.filter(
            (candidate) => !selectedGroup.members.some((member) => member.id === candidate.id)
          )}
          onAddMembers={(ids) => handleAddMembers(selectedGroup, ids)}
          onRemoveMember={(id) => handleRemoveMember(selectedGroup, id)}
          onLeave={() => handleLeaveGroup(selectedGroup)}
        />
      )}
      {isCreatingGroup && (
        <GroupCreateDialog
          candidates={groupCandidates}
          onCreate={handleCreateGroup}
          onClose={() => setIsCreatingGroup(false)}
        />
      )}
      {verifyingContact && user && accountKeys && contactKeys && (
        <SafetyNumberDialog
          key={`${verifyingContact.id}:${verifyingContact.keys.public_key}:${verifyingContact.keys.signing_public_key}`}
          self={{ id: user.id, keys: accountKeys }}
          contact={verifyingContact}
          status={contactKeyStatus(contactKeys, verifyingContact.id, verifyingContact.keys)}
          onSetVerified={(verified) => {
            setContactVerification(verifyingContact, verified);
            setVerifyingContactID(null);
          }}
          onClose={() => setVerifyingContactID(null)}
        />
      )}
    </main>
  );
}

function formatConversationTime(value: string): string {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) {
    return '';
  }
  return date.toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' });
}

function getLocalDateKey(value: string): string {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) {
    return value;
  }
  return `${date.getFullYear()}-${date.getMonth()}-${date.getDate()}`;
}

function formatMessageDate(value: string): string {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) {
    return 'Date unavailable';
  }
  const today = new Date();
  if (getLocalDateKey(value) === getLocalDateKey(today.toISOString())) {
    return 'Today';
  }
  return date.toLocaleDateString([], { month: 'long', day: 'numeric', year: 'numeric' });
}

function LockIcon() {
  return (
    <svg
      className="size-3"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.8"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <rect x="5" y="10" width="14" height="11" rx="3" />
      <path d="M8 10V7a4 4 0 0 1 8 0v3" />
    </svg>
  );
}

function ShieldIcon() {
  return (
    <svg
      className="size-8"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.5"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <path d="M12 3 4 6v6c0 5 8 9 8 9s8-4 8-9V6l-8-3Z" />
      <path d="m8.5 12 2.5 2.5 4.5-5" />
    </svg>
  );
}

function SearchIcon() {
  return (
    <svg
      className="size-[17px]"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.7"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <circle cx="10.5" cy="10.5" r="6.5" />
      <path d="m16 16 4 4" />
    </svg>
  );
}

function MoreIcon() {
  return (
    <svg
      className="size-[18px]"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.8"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <circle cx="5" cy="12" r="1" />
      <circle cx="12" cy="12" r="1" />
      <circle cx="19" cy="12" r="1" />
    </svg>
  );
}

function PlusIcon() {
  return (
    <svg
      className="size-[17px]"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.8"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <path d="M12 5v14M5 12h14" />
    </svg>
  );
}

function SendIcon() {
  return (
    <svg
      className="size-[18px]"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.7"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <path d="m22 2-7 20-4-9-9-4Z" />
      <path d="M22 2 11 13" />
    </svg>
  );
}
