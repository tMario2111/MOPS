// @vitest-environment jsdom

import { act } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { ApiError } from '../lib/api';
import type { RealtimeHandlers, RealtimeMessageEvent } from '../lib/realtime';
import { cleanup, click, render, setInputValue, settle, submit } from '../../test/test-utils';
import Chat, { meta } from './chat';

const API_ORIGIN = 'https://api.chat.test';

const mocks = vi.hoisted(() => ({
  apiRequest: vi.fn(),
  navigate: vi.fn(),
  searchParams: '',
  setSearchParams: vi.fn(),
  getActivePrivateKeys: vi.fn(),
  clearActivePrivateKeys: vi.fn(),
  clearChatKey: vi.fn(),
  createChatKey: vi.fn(),
  decryptTextMessage: vi.fn(),
  encryptTextMessage: vi.fn(),
  encryptImageBytes: vi.fn(),
  createSignedImageMessage: vi.fn(),
  decryptImageMetadata: vi.fn(),
  decryptImageBytes: vi.fn(),
  unwrapChatKey: vi.fn(),
  wrapChatKey: vi.fn(),
  conversations: [] as Array<Record<string, unknown>>,
  messages: [] as Array<Record<string, unknown>>,
  friends: [] as Array<Record<string, unknown>>,
  failures: new Map<string, unknown>(),
  realtime: null as RealtimeHandlers | null,
  disconnect: vi.fn(),
  loadContactKeys: vi.fn(),
  saveContactKeys: vi.fn(),
  safetyNumber: vi.fn(),
  matchesAccountKeys: vi.fn(),
  encryptGroupInfo: vi.fn(),
  decryptGroupInfo: vi.fn(),
}));

vi.mock('../lib/group-crypto', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../lib/group-crypto')>();
  return {
    ...actual,
    encryptGroupInfo: mocks.encryptGroupInfo,
    decryptGroupInfo: mocks.decryptGroupInfo,
  };
});

vi.mock('../lib/contact-keys', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../lib/contact-keys')>();
  return {
    ...actual,
    loadContactKeys: mocks.loadContactKeys,
    saveContactKeys: mocks.saveContactKeys,
    safetyNumber: mocks.safetyNumber,
    matchesAccountKeys: mocks.matchesAccountKeys,
  };
});

vi.mock('../lib/realtime', () => ({
  connectRealtime: (handlers: RealtimeHandlers) => {
    mocks.realtime = handlers;
    return mocks.disconnect;
  },
}));

vi.mock('../lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../lib/api')>();
  return { ...actual, apiRequest: mocks.apiRequest, getApiBaseUrl: () => API_ORIGIN };
});

vi.mock('../lib/crypto-session', () => ({
  clearActivePrivateKeys: mocks.clearActivePrivateKeys,
  getActivePrivateKeys: mocks.getActivePrivateKeys,
}));

vi.mock('../lib/message-crypto', () => ({
  MessageCryptoError: class MessageCryptoError extends Error {},
  clearChatKey: mocks.clearChatKey,
  createChatKey: mocks.createChatKey,
  decryptTextMessage: mocks.decryptTextMessage,
  encryptTextMessage: mocks.encryptTextMessage,
  encryptImageBytes: mocks.encryptImageBytes,
  createSignedImageMessage: mocks.createSignedImageMessage,
  decryptImageMetadata: mocks.decryptImageMetadata,
  decryptImageBytes: mocks.decryptImageBytes,
  MAX_IMAGE_BYTES: 5 * 1024 * 1024,
  MAX_IMAGE_LABEL: '5 MB',
  unwrapChatKey: mocks.unwrapChatKey,
  wrapChatKey: mocks.wrapChatKey,
}));

vi.mock('../components/sidebar', () => ({
  Sidebar: () => null,
}));

vi.mock('react-router', async () => {
  const React = await import('react');
  return {
    Link: (props: { to: string; children: import('react').ReactNode; 'aria-label'?: string }) =>
      React.createElement(
        'a',
        { href: props.to, 'aria-label': props['aria-label'] },
        props.children
      ),
    useNavigate: () => mocks.navigate,
    useSearchParams: () => [new URLSearchParams(mocks.searchParams), mocks.setSearchParams],
  };
});

const SAFETY_NUMBER = Array.from({ length: 12 }, () => '12345').join(' ');
const currentUser = { id: 'user-1', username: 'test_user', email: 'test@example.com' };
const ownKeys = { public_key: 'own-public-key', signing_public_key: 'own-signing-key' };
const friend = {
  id: 'friend-1',
  username: 'friend_user',
  public_key: 'friend-public-key',
  signing_public_key: 'friend-signing-key',
};

function message(
  id: string,
  senderID: string,
  text: string,
  timestamp = '2026-11-27T12:30:00.000Z',
  sequence = 1
) {
  return {
    id,
    epoch: 1,
    sender_id: senderID,
    type: 'text',
    ciphertext: text,
    nonce: 'nonce',
    signature: 'signature',
    client_timestamp: timestamp,
    server_seq: sequence,
  };
}

function conversation(
  id = 'chat-1',
  peerID = friend.id,
  peerUsername = friend.username,
  latestMessage: ReturnType<typeof message> | null = null
) {
  return {
    id,
    peer_id: peerID,
    peer_username: peerUsername,
    peer_public_key: friend.public_key,
    peer_signing_public_key: friend.signing_public_key,
    current_epoch: 1,
    interaction_status: 'allowed',
    latest_message: latestMessage,
  };
}

describe('Chat', () => {
  let container: HTMLElement | undefined;
  let originalScrollIntoView: PropertyDescriptor | undefined;

  beforeEach(() => {
    originalScrollIntoView = Object.getOwnPropertyDescriptor(
      HTMLElement.prototype,
      'scrollIntoView'
    );
    Object.defineProperty(HTMLElement.prototype, 'scrollIntoView', {
      configurable: true,
      value: vi.fn(),
    });
    mocks.apiRequest.mockReset();
    mocks.navigate.mockReset();
    mocks.setSearchParams.mockReset();
    mocks.getActivePrivateKeys.mockReset().mockReturnValue({
      x25519PrivateKey: new Uint8Array(32),
      ed25519PrivateKey: new Uint8Array(64),
    });
    mocks.clearActivePrivateKeys.mockReset();
    mocks.clearChatKey.mockReset();
    mocks.createChatKey.mockReset().mockResolvedValue(new Uint8Array(32));
    mocks.decryptTextMessage
      .mockReset()
      .mockImplementation((item: { ciphertext: string }) => Promise.resolve(item.ciphertext));
    mocks.encryptTextMessage.mockReset().mockResolvedValue({
      id: 'message-new',
      epoch: 1,
      type: 'text',
      ciphertext: 'encrypted-text',
      nonce: 'nonce-new',
      signature: 'signature-new',
      client_timestamp: '2026-11-28T12:30:00.000Z',
    });
    mocks.unwrapChatKey.mockReset().mockResolvedValue(new Uint8Array(32));
    mocks.wrapChatKey
      .mockReset()
      .mockImplementation((_key: Uint8Array, key: string) => Promise.resolve(`wrapped-for-${key}`));
    mocks.conversations = [];
    mocks.messages = [];
    mocks.friends = [friend];
    mocks.failures.clear();
    mocks.realtime = null;
    mocks.disconnect.mockReset();
    mocks.loadContactKeys.mockReset().mockResolvedValue({});
    mocks.saveContactKeys.mockReset().mockResolvedValue(undefined);
    mocks.safetyNumber.mockReset().mockResolvedValue(SAFETY_NUMBER);
    mocks.matchesAccountKeys.mockReset().mockResolvedValue(true);
    mocks.encryptGroupInfo.mockReset().mockResolvedValue({
      ciphertext: 'info-ciphertext',
      nonce: 'info-nonce',
      signature: 'info-signature',
      epoch: 1,
      updated_by: currentUser.id,
    });
    mocks.decryptGroupInfo
      .mockReset()
      .mockImplementation((info: { ciphertext: string }) =>
        Promise.resolve({ name: info.ciphertext, description: 'Weekly plans' })
      );
    mocks.searchParams = '';
    mocks.apiRequest.mockImplementation((path: string) => {
      if (mocks.failures.has(path)) {
        const failure = mocks.failures.get(path);
        return Promise.reject(
          failure instanceof Error ? failure : new Error('The request failed.')
        );
      }
      if (path === '/api/auth/me') return Promise.resolve(currentUser);
      if (path === '/api/auth/keys') return Promise.resolve(ownKeys);
      if (path === '/api/friends') return Promise.resolve({ friends: mocks.friends });
      if (path === '/api/chats') {
        return Promise.resolve({ conversations: mocks.conversations });
      }
      if (path.endsWith('/key?epoch=1')) {
        return Promise.resolve({ epoch: 1, wrapped_key: 'wrapped-chat-key' });
      }
      if (path.endsWith('/messages')) return Promise.resolve({ messages: mocks.messages });
      if (path === '/api/chats/direct') {
        mocks.conversations = [conversation('chat-new')];
        return Promise.resolve({ id: 'chat-new', created: true });
      }
      return Promise.resolve(undefined);
    });
  });

  afterEach(() => {
    if (container) cleanup(container);
    container = undefined;
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
    if (originalScrollIntoView) {
      Object.defineProperty(HTMLElement.prototype, 'scrollIntoView', originalScrollIntoView);
    } else {
      Reflect.deleteProperty(HTMLElement.prototype, 'scrollIntoView');
    }
  });

  function mountChat() {
    const result = render(<Chat />);
    container = result.container;
    return container;
  }

  function button(label: string): HTMLButtonElement {
    const match = [...(container?.querySelectorAll('button') ?? [])].find(
      (item) => item.getAttribute('aria-label') === label || item.textContent?.trim() === label
    );
    if (!(match instanceof HTMLButtonElement)) throw new Error(`Missing button: ${label}`);
    return match;
  }

  function setMessageValue(element: HTMLTextAreaElement, value: string) {
    act(() => {
      Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value')?.set?.call(
        element,
        value
      );
      element.dispatchEvent(new Event('input', { bubbles: true }));
    });
  }

  it('redirects to login when the account keys are not unlocked', async () => {
    mocks.getActivePrivateKeys.mockReturnValue(null);
    mountChat();
    await settle();

    expect(mocks.navigate).toHaveBeenCalledWith('/login', { replace: true });
    expect(mocks.apiRequest).not.toHaveBeenCalled();
  });

  it('loads the conversation list and opens the first conversation', async () => {
    mocks.conversations = [
      conversation('chat-1', friend.id, friend.username, message('preview-1', friend.id, 'Hello')),
      conversation('chat-2', 'friend-2', 'another_friend'),
    ];
    mocks.messages = [
      message('message-1', friend.id, 'Hello', '2026-11-27T12:30:00.000Z', 1),
      message('message-2', currentUser.id, 'Hi back', '2026-11-27T12:31:00.000Z', 2),
      message('message-3', friend.id, 'Yesterday', '2026-11-26T12:30:00.000Z', 3),
    ];

    const root = mountChat();
    await settle();

    expect(root.textContent).toContain('Chats');
    expect(root.textContent).toContain('Hello');
    expect(root.textContent).toContain('Hi back');
    expect(root.textContent).toContain('End-to-end encrypted');
    expect(root.querySelector('[aria-label="Conversation messages"]')).not.toBeNull();
    expect(mocks.apiRequest).toHaveBeenCalledWith('/api/chats/chat-1/messages', {
      method: 'GET',
    });
    expect(root.querySelectorAll('ol[aria-label="Conversation messages"] li')).toHaveLength(3);

    const search = root.querySelector<HTMLInputElement>('[aria-label="Search conversations"]');
    if (!search) throw new Error('Missing conversation search');
    setInputValue(search, 'not-there');
    expect(root.textContent).toContain('No conversations match your search.');

    click(button('Find a friend to start a conversation'));
    expect(mocks.navigate).toHaveBeenCalledWith('/friends');
  });

  it('shows an empty state when no conversations are available', async () => {
    const root = mountChat();
    await settle();

    expect(root.textContent).toContain('No conversations yet.');
    expect(root.textContent).toContain('Choose a conversation or open one from your friends list.');
  });

  it('shows a message when the requested friend is not available', async () => {
    mocks.searchParams = 'friend=missing-friend';
    const root = mountChat();
    await settle();

    expect(root.textContent).toContain('That friend is not available.');
  });

  it('clears local keys and redirects when loading returns unauthorized', async () => {
    mocks.failures.set('/api/auth/me', new ApiError('unauthorized', 401));
    mountChat();
    await settle();

    expect(mocks.clearActivePrivateKeys).toHaveBeenCalled();
    expect(mocks.navigate).toHaveBeenCalledWith('/login', { replace: true });
  });

  it('opens a direct conversation requested in the URL', async () => {
    mocks.searchParams = `friend=${friend.id}`;
    vi.spyOn(crypto, 'randomUUID').mockReturnValue('00000000-0000-4000-8000-000000000001');
    const root = mountChat();
    await settle();

    expect(mocks.createChatKey).toHaveBeenCalled();
    expect(mocks.wrapChatKey).toHaveBeenCalledTimes(2);
    expect(mocks.apiRequest).toHaveBeenCalledWith('/api/chats/direct', {
      body: {
        peer_id: friend.id,
        chat_id: '00000000-0000-4000-8000-000000000001',
        wrapped_keys: [
          { user_id: currentUser.id, wrapped_key: 'wrapped-for-own-public-key' },
          { user_id: friend.id, wrapped_key: 'wrapped-for-friend-public-key' },
        ],
      },
    });
    expect(root.textContent).toContain(friend.username);
    expect(mocks.setSearchParams).toHaveBeenCalledWith({}, { replace: true });
  });

  it('sends an encrypted message and clears the draft', async () => {
    mocks.conversations = [conversation()];
    mocks.messages = [];
    const savedMessage = message('message-new', currentUser.id, 'Sent securely', undefined, 1);
    mocks.apiRequest.mockImplementation(
      (path: string, options?: { body?: Record<string, unknown> }) => {
        if (path.endsWith('/messages') && options?.body) return Promise.resolve(savedMessage);
        if (path.endsWith('/messages')) return Promise.resolve({ messages: [] });
        if (path === '/api/auth/me') return Promise.resolve(currentUser);
        if (path === '/api/auth/keys') return Promise.resolve(ownKeys);
        if (path === '/api/friends') return Promise.resolve({ friends: mocks.friends });
        if (path === '/api/chats') return Promise.resolve({ conversations: mocks.conversations });
        if (path.endsWith('/key?epoch=1')) {
          return Promise.resolve({ epoch: 1, wrapped_key: 'wrapped-chat-key' });
        }
        return Promise.resolve(undefined);
      }
    );

    const root = mountChat();
    await settle();
    const textarea = root.querySelector<HTMLTextAreaElement>('[aria-label="Message"]');
    if (!textarea) throw new Error('Missing message input');
    setMessageValue(textarea, '  Sent securely  ');
    await submit(textarea.form!);

    expect(mocks.encryptTextMessage).toHaveBeenCalledWith(
      'Sent securely',
      'chat-1',
      1,
      expect.any(String),
      currentUser.id,
      expect.any(Uint8Array),
      expect.any(Uint8Array)
    );
    expect(mocks.apiRequest).toHaveBeenCalledWith('/api/chats/chat-1/messages', {
      body: {
        id: 'message-new',
        epoch: 1,
        type: 'text',
        ciphertext: 'encrypted-text',
        nonce: 'nonce-new',
        signature: 'signature-new',
        client_timestamp: '2026-11-28T12:30:00.000Z',
      },
    });
    expect(root.textContent).toContain('Sent securely');
    expect(textarea.value).toBe('');
  });

  it('creates a new key for a conversation after a password reset', async () => {
    mocks.conversations = [{ ...conversation(), rotation_required: true }];
    mocks.apiRequest.mockImplementation((path: string) => {
      if (path === '/api/chats/chat-1/rotate') {
        mocks.conversations = [{ ...conversation(), current_epoch: 2, rotation_required: false }];
        return Promise.resolve({ current_epoch: 2 });
      }
      if (path === '/api/auth/me') return Promise.resolve(currentUser);
      if (path === '/api/auth/keys') return Promise.resolve(ownKeys);
      if (path === '/api/friends') return Promise.resolve({ friends: mocks.friends });
      if (path === '/api/chats') return Promise.resolve({ conversations: mocks.conversations });
      if (path.endsWith('/messages')) return Promise.resolve({ messages: [] });
      return Promise.resolve(undefined);
    });

    const root = mountChat();
    await settle();
    await settle();

    expect(mocks.createChatKey).toHaveBeenCalled();
    expect(mocks.apiRequest).toHaveBeenCalledWith('/api/chats/chat-1/rotate', {
      body: {
        expected_epoch: 1,
        wrapped_keys: [
          { user_id: currentUser.id, wrapped_key: 'wrapped-for-own-public-key' },
          { user_id: friend.id, wrapped_key: 'wrapped-for-friend-public-key' },
        ],
      },
    });
    expect(
      mocks.apiRequest.mock.calls.filter(([path]) => path === '/api/chats/chat-1/rotate')
    ).toHaveLength(1);
    const textarea = root.querySelector<HTMLTextAreaElement>('[aria-label="Message"]');
    expect(textarea?.disabled).toBe(false);
    expect(root.textContent).not.toContain('Updating the conversation key');
  });

  it('keeps the composer disabled while the conversation key is updated', async () => {
    mocks.conversations = [{ ...conversation(), rotation_required: true }];
    const baseImplementation = mocks.apiRequest.getMockImplementation();
    mocks.apiRequest.mockImplementation((path: string, options?: unknown): Promise<unknown> =>
      path === '/api/chats/chat-1/rotate'
        ? new Promise(() => undefined)
        : (baseImplementation?.(path, options) as Promise<unknown>)
    );

    const root = mountChat();
    await settle();
    await settle();

    const textarea = root.querySelector<HTMLTextAreaElement>('[aria-label="Message"]');
    expect(textarea?.disabled).toBe(true);
    expect(root.textContent).toContain('Updating the conversation key');
  });

  it('shows an error when sending a message fails', async () => {
    mocks.conversations = [conversation()];
    const root = mountChat();
    await settle();
    const textarea = root.querySelector<HTMLTextAreaElement>('[aria-label="Message"]');
    if (!textarea) throw new Error('Missing message input');
    setMessageValue(textarea, 'A message');
    mocks.failures.set('/api/chats/chat-1/messages', new Error('send failed'));
    await submit(textarea.form!);

    expect(root.textContent).toContain('send failed');
    expect(textarea.value).toBe('A message');
  });

  it('clears cached chat keys when the page unmounts', async () => {
    mocks.conversations = [
      conversation('chat-1', friend.id, friend.username, message('preview-1', friend.id, 'Hello')),
    ];
    const root = mountChat();
    await settle();

    cleanup(root);
    container = undefined;
    expect(mocks.clearChatKey).toHaveBeenCalled();
  });

  function realtime(): RealtimeHandlers {
    if (!mocks.realtime) throw new Error('The live connection was not opened');
    return mocks.realtime;
  }

  async function deliver(chatID: string, item: ReturnType<typeof message>) {
    await act(async () => {
      realtime().onMessage({
        type: 'message',
        chat_id: chatID,
        message: item,
      } as RealtimeMessageEvent);
      await Promise.resolve();
    });
    await settle();
  }

  function shownMessages(root: HTMLElement) {
    return [...root.querySelectorAll('ol[aria-label="Conversation messages"] li p')].map(
      (item) => item.textContent
    );
  }

  it('shows live messages once and disconnects on unmount', async () => {
    mocks.conversations = [conversation()];
    mocks.messages = [message('message-1', friend.id, 'First', undefined, 1)];
    const root = mountChat();
    await settle();

    const live = message('message-2', friend.id, 'Live hello', undefined, 2);
    await deliver('chat-1', live);
    await deliver('chat-1', live);

    expect(shownMessages(root)).toEqual(['First', 'Live hello']);
    expect(root.querySelector('aside')?.textContent).toContain('Live hello');

    cleanup(root);
    container = undefined;
    expect(mocks.disconnect).toHaveBeenCalled();
  });

  it('updates the list but not the open thread for another conversation', async () => {
    mocks.conversations = [conversation(), conversation('chat-2', 'friend-2', 'another_friend')];
    mocks.messages = [message('message-1', friend.id, 'First', undefined, 1)];
    const root = mountChat();
    await settle();

    await deliver('chat-2', message('message-9', 'friend-2', 'Elsewhere', undefined, 1));

    expect(shownMessages(root)).toEqual(['First']);
    expect(root.querySelector('aside li')?.textContent).toContain('Elsewhere');
  });

  it('drops a direct conversation whose other member deleted their account', async () => {
    mocks.conversations = [conversation(), conversation('chat-2', 'friend-2', 'another_friend')];
    const root = mountChat();
    await settle();
    expect(root.querySelector('aside')?.textContent).toContain('friend_user');

    mocks.conversations = [conversation('chat-2', 'friend-2', 'another_friend')];
    await act(async () => {
      realtime().onGroupChanged?.({ type: 'group_changed', chat_id: 'chat-1' });
      await Promise.resolve();
    });
    await settle();

    expect(root.querySelector('aside')?.textContent).not.toContain('friend_user');
    expect(root.querySelector('aside')?.textContent).toContain('another_friend');
    expect(root.textContent).toContain('Choose a conversation');
  });

  it('adds a conversation when its first message arrives', async () => {
    const root = mountChat();
    await settle();
    const first = message('message-1', friend.id, 'Nice to meet you');
    mocks.conversations = [conversation('chat-1', friend.id, friend.username, first)];

    await deliver('chat-1', first);

    expect(root.querySelector('aside li')?.textContent).toContain(friend.username);
    expect(root.querySelector('aside li')?.textContent).toContain('Nice to meet you');
  });

  it('fetches missed messages after reconnecting', async () => {
    mocks.conversations = [conversation()];
    mocks.messages = [message('message-1', friend.id, 'First', undefined, 1)];
    const root = mountChat();
    await settle();
    const fallback = mocks.apiRequest.getMockImplementation()!;
    mocks.apiRequest.mockImplementation((path: string) =>
      path.endsWith('/messages?after=1')
        ? Promise.resolve({ messages: [message('message-2', friend.id, 'Missed', undefined, 2)] })
        : (fallback(path) as Promise<unknown>)
    );

    act(() => realtime().onDisconnected());
    expect(root.querySelector('[role="status"]')?.textContent).toContain('Reconnecting');

    await act(async () => {
      realtime().onConnected();
      await Promise.resolve();
    });
    await settle();

    expect(root.querySelector('[role="status"]')).toBeNull();
    expect(shownMessages(root)).toEqual(['First', 'Missed']);
  });

  async function reconnect() {
    await act(async () => {
      realtime().onConnected();
      await Promise.resolve();
    });
    await settle();
  }

  /** Answers the given paths itself and leaves the rest to the default mock. */
  function respond(responses: Record<string, () => Promise<unknown>>) {
    const fallback = mocks.apiRequest.getMockImplementation()!;
    mocks.apiRequest.mockImplementation((path: string) =>
      path in responses ? responses[path]() : (fallback(path) as Promise<unknown>)
    );
  }

  function deferred() {
    let resolve: (value: unknown) => void = () => undefined;
    const promise = new Promise((done) => {
      resolve = done;
    });
    return { promise, resolve };
  }

  const messagesPath = '/api/chats/chat-1/messages';

  describe('image messages', () => {
    const attachmentPath = '/api/chats/chat-1/attachments';
    const blobPath = attachmentPath + '/blob-1';
    const imageID = '00000000-0000-4000-8000-000000000001';
    const objectUrl = 'blob:https://chat.test/rendered-image';
    const encryptedBytes = Uint8Array.of(0x00, 0xff, 0x80);
    const metadata = { blobUrl: blobPath, mimeType: 'image/png', fileNonce: 'file-nonce' };
    const envelope = {
      id: imageID,
      epoch: 1,
      type: 'image' as const,
      ciphertext: 'encrypted-image-metadata',
      nonce: 'metadata-nonce',
      signature: 'image-signature',
      client_timestamp: '2026-11-28T12:30:00.000Z',
    };
    const fetchAttachment = vi.fn<typeof fetch>();
    const createObjectURL = vi.fn(() => objectUrl);
    const revokeObjectURL = vi.fn();

    beforeEach(() => {
      mocks.conversations = [conversation()];
      mocks.encryptImageBytes.mockReset().mockResolvedValue({
        encryptedBytes,
        fileNonce: metadata.fileNonce,
      });
      mocks.createSignedImageMessage.mockReset().mockResolvedValue(envelope);
      mocks.decryptImageMetadata.mockReset().mockResolvedValue(metadata);
      mocks.decryptImageBytes
        .mockReset()
        .mockResolvedValue(new Blob(['decrypted image fixture'], { type: 'image/png' }));
      fetchAttachment.mockReset().mockRejectedValue(new Error('Unexpected attachment request'));
      createObjectURL.mockClear();
      revokeObjectURL.mockClear();
      vi.stubGlobal('fetch', fetchAttachment);
      vi.stubGlobal(
        'URL',
        class extends URL {
          static createObjectURL = createObjectURL;
          static revokeObjectURL = revokeObjectURL;
        }
      );
    });

    function expectImageDownload() {
      fetchAttachment.mockResolvedValueOnce(
        new Response(encryptedBytes, {
          headers: { 'Content-Type': 'application/octet-stream' },
        })
      );
    }

    async function selectImage(root: HTMLElement, file: File) {
      const input = root.querySelector<HTMLInputElement>('input[type="file"]');
      if (!input) throw new Error('Missing image input');
      const files = {
        0: file,
        length: 1,
        item: (index: number) => (index === 0 ? file : null),
      };
      Object.defineProperty(input, 'files', { configurable: true, value: files });
      act(() => {
        input.dispatchEvent(new Event('change', { bubbles: true }));
      });
      await settle();
    }

    function imageInThread(root: HTMLElement) {
      return root.querySelector<HTMLImageElement>('ol[aria-label="Conversation messages"] img');
    }

    function expectNoMessagePost() {
      const calls: unknown[][] = mocks.apiRequest.mock.calls;
      const posts = calls.filter(([path, options]) => {
        const isGet =
          typeof options === 'object' &&
          options !== null &&
          'method' in options &&
          options.method === 'GET';
        return path === messagesPath && !isGet;
      });
      expect(posts).toHaveLength(0);
    }

    it('encrypts the image, uploads raw bytes to the API, and sends the signed envelope', async () => {
      vi.spyOn(crypto, 'randomUUID').mockReturnValue(imageID);
      const saved = { ...envelope, sender_id: currentUser.id, server_seq: 1 };
      const fallback = mocks.apiRequest.getMockImplementation()!;
      mocks.apiRequest.mockImplementation(
        (path: string, options?: { method?: string; body?: unknown }) =>
          path === messagesPath && options?.body
            ? Promise.resolve(saved)
            : (fallback(path) as Promise<unknown>)
      );
      fetchAttachment.mockResolvedValueOnce(
        new Response(JSON.stringify({ blob_url: blobPath }), {
          status: 201,
          headers: { 'Content-Type': 'application/json' },
        })
      );
      expectImageDownload();

      const root = mountChat();
      await settle();
      const file = new File(['original image fixture'], 'photo.png', { type: 'image/png' });
      await selectImage(root, file);

      expect(mocks.encryptImageBytes).toHaveBeenCalledWith(
        file,
        'chat-1',
        1,
        imageID,
        currentUser.id,
        expect.any(Uint8Array)
      );
      expect(fetchAttachment).toHaveBeenNthCalledWith(1, API_ORIGIN + attachmentPath, {
        method: 'POST',
        credentials: 'include',
        headers: { 'Content-Type': 'application/octet-stream' },
        body: encryptedBytes,
      });
      expect(mocks.createSignedImageMessage).toHaveBeenCalledWith({
        messageId: imageID,
        chatId: 'chat-1',
        epoch: 1,
        senderId: currentUser.id,
        blobUrl: blobPath,
        mimeType: file.type,
        fileNonce: metadata.fileNonce,
        chatKey: expect.any(Uint8Array) as unknown,
        signingPrivateKey: expect.any(Uint8Array) as unknown,
      });
      expect(mocks.apiRequest).toHaveBeenCalledWith(messagesPath, { body: envelope });
      expect(fetchAttachment).toHaveBeenNthCalledWith(2, API_ORIGIN + blobPath, {
        credentials: 'include',
        cache: 'no-store',
      });
      expect(imageInThread(root)?.getAttribute('src')).toBe(objectUrl);
    });

    it.each(['history', 'realtime'] as const)(
      'downloads and renders a received image from %s',
      async (source) => {
        const incoming = { ...envelope, sender_id: friend.id, server_seq: 1 };
        expectImageDownload();
        if (source === 'history') {
          mocks.conversations = [conversation('chat-1', friend.id, friend.username, incoming)];
          mocks.messages = [incoming];
        }

        const root = mountChat();
        await settle();
        if (source === 'realtime') await deliver('chat-1', incoming);

        expect(mocks.decryptImageMetadata).toHaveBeenCalledWith(
          incoming,
          'chat-1',
          expect.any(Uint8Array),
          friend.signing_public_key
        );
        expect(fetchAttachment).toHaveBeenCalledTimes(1);
        expect(fetchAttachment).toHaveBeenCalledWith(API_ORIGIN + blobPath, {
          credentials: 'include',
          cache: 'no-store',
        });
        expect(mocks.decryptImageBytes).toHaveBeenCalledWith(
          encryptedBytes,
          metadata,
          incoming,
          'chat-1',
          expect.any(Uint8Array)
        );
        expect(createObjectURL).toHaveBeenCalledTimes(1);
        expect(imageInThread(root)?.getAttribute('src')).toBe(objectUrl);
        expect(root.querySelector('aside')?.textContent).toContain('Sent a photo');

        cleanup(root);
        container = undefined;
        expect(revokeObjectURL).toHaveBeenCalledWith(objectUrl);
      }
    );

    it('shows the server error on upload failure and skips sending the envelope', async () => {
      fetchAttachment.mockResolvedValueOnce(
        new Response(JSON.stringify({ error: 'could not store encrypted image' }), {
          status: 500,
          headers: { 'Content-Type': 'application/json' },
        })
      );
      const root = mountChat();
      await settle();

      await selectImage(root, new File(['image'], 'photo.png', { type: 'image/png' }));

      expect(root.textContent).toContain('could not store encrypted image');
      expect(mocks.createSignedImageMessage).not.toHaveBeenCalled();
      expectNoMessagePost();
      expect(imageInThread(root)).toBeNull();
    });

    it.each([
      ['non-image file', 'text/plain', 1, 'Please choose a valid image file.'],
      ['empty image', 'image/png', 0, 'Image size must be 5 MB or smaller.'],
      ['oversized image', 'image/png', 5 * 1024 * 1024 + 1, 'Image size must be 5 MB or smaller.'],
    ] as const)(
      'rejects a %s before encryption or upload',
      async (_label, mimeType, size, error) => {
        const root = mountChat();
        await settle();
        const file = new File(['file fixture'], 'attachment', { type: mimeType });
        Object.defineProperty(file, 'size', { value: size });

        await selectImage(root, file);

        expect(root.textContent).toContain(error);
        expect(mocks.encryptImageBytes).not.toHaveBeenCalled();
        expect(fetchAttachment).not.toHaveBeenCalled();
        expectNoMessagePost();
      }
    );

    it('does not request the attachment when verification fails', async () => {
      const incoming = { ...envelope, sender_id: friend.id, server_seq: 1 };
      mocks.decryptImageMetadata.mockRejectedValueOnce(new Error('bad signature'));
      const root = mountChat();
      await settle();

      await deliver('chat-1', incoming);

      expect(shownMessages(root)).toEqual(['Unable to verify or decrypt this image']);
      expect(fetchAttachment).not.toHaveBeenCalled();
      expect(mocks.decryptImageBytes).not.toHaveBeenCalled();
      expect(imageInThread(root)).toBeNull();
    });

    it('shows the image fallback when the attachment is missing', async () => {
      const incoming = { ...envelope, sender_id: friend.id, server_seq: 1 };
      fetchAttachment.mockResolvedValueOnce(new Response(null, { status: 404 }));
      const root = mountChat();
      await settle();

      await deliver('chat-1', incoming);

      expect(shownMessages(root)).toEqual(['Unable to verify or decrypt this image']);
      expect(mocks.decryptImageBytes).not.toHaveBeenCalled();
      expect(imageInThread(root)).toBeNull();
    });
  });

  it('keeps a live message that arrives while the history is loading', async () => {
    mocks.conversations = [conversation()];
    const history = deferred();
    respond({ [messagesPath]: () => history.promise });
    const root = mountChat();
    await settle();

    await deliver('chat-1', message('message-2', friend.id, 'Live', undefined, 2));
    await act(async () => {
      history.resolve({ messages: [message('message-1', friend.id, 'Old', undefined, 1)] });
      await Promise.resolve();
    });
    await settle();

    expect(shownMessages(root)).toEqual(['Old', 'Live']);
  });

  it('marks a live message that cannot be decrypted', async () => {
    mocks.conversations = [conversation()];
    const root = mountChat();
    await settle();
    mocks.decryptTextMessage.mockRejectedValueOnce(new Error('bad signature'));

    await deliver('chat-1', message('message-1', friend.id, 'Tampered'));

    expect(shownMessages(root)).toEqual(['Unable to verify or decrypt this message']);
  });

  it('loads the latest page on reconnect when nothing is shown yet', async () => {
    mocks.conversations = [conversation()];
    const root = mountChat();
    await settle();
    mocks.messages = [message('message-1', friend.id, 'While away')];

    await reconnect();

    expect(shownMessages(root)).toEqual(['While away']);
  });

  it('pages through everything missed while disconnected', async () => {
    mocks.conversations = [conversation()];
    mocks.messages = [message('message-1', friend.id, 'First', undefined, 1)];
    const root = mountChat();
    await settle();
    const fullPage = Array.from({ length: 50 }, (_, index) =>
      message(`message-${index + 2}`, friend.id, `Missed ${index + 2}`, undefined, index + 2)
    );
    respond({
      [`${messagesPath}?after=1`]: () => Promise.resolve({ messages: fullPage }),
      [`${messagesPath}?after=51`]: () =>
        Promise.resolve({ messages: [message('message-52', friend.id, 'Last', undefined, 52)] }),
    });

    await reconnect();
    await settle();

    expect(mocks.apiRequest).toHaveBeenCalledWith(`${messagesPath}?after=51`, { method: 'GET' });
    expect(shownMessages(root)).toHaveLength(52);
    expect(shownMessages(root).at(-1)).toBe('Last');
  });

  it('drops missed messages once another conversation is opened', async () => {
    mocks.conversations = [conversation(), conversation('chat-2', 'friend-2', 'another_friend')];
    mocks.messages = [message('message-1', friend.id, 'First', undefined, 1)];
    const root = mountChat();
    await settle();
    const missed = deferred();
    respond({
      [`${messagesPath}?after=1`]: () => missed.promise,
      '/api/chats/chat-2/messages': () => Promise.resolve({ messages: [] }),
    });
    await reconnect();

    const other = [...root.querySelectorAll<HTMLButtonElement>('aside li button')][1];
    click(other);
    await settle();
    await act(async () => {
      missed.resolve({ messages: [message('message-2', friend.id, 'Late', undefined, 2)] });
      await Promise.resolve();
    });
    await settle();

    expect(root.textContent).not.toContain('Late');
  });

  it('ignores live activity once the private keys are locked', async () => {
    mocks.conversations = [conversation()];
    const root = mountChat();
    await settle();
    mocks.getActivePrivateKeys.mockReturnValue(null);
    mocks.apiRequest.mockClear();

    await reconnect();
    await deliver('chat-1', message('message-1', friend.id, 'Secret'));

    expect(mocks.apiRequest).not.toHaveBeenCalled();
    expect(root.textContent).not.toContain('Secret');
  });

  it('ignores a message for a conversation the server does not list', async () => {
    const root = mountChat();
    await settle();

    await deliver('chat-unknown', message('message-1', friend.id, 'Stray'));

    expect(root.textContent).not.toContain('Stray');
  });

  it.each([
    ['an error message', new Error('sync failed'), 'sync failed'],
    ['a fallback message', 'unknown', 'Could not receive new messages.'],
  ])('shows %s when catching up fails', async (_name, failure, expected) => {
    mocks.conversations = [conversation()];
    const root = mountChat();
    await settle();
    respond({
      // eslint-disable-next-line @typescript-eslint/prefer-promise-reject-errors
      '/api/chats': () => Promise.reject(failure),
    });

    await reconnect();

    expect(root.textContent).toContain(expected);
  });

  it('returns to login when catching up is unauthorized', async () => {
    mountChat();
    await settle();
    mocks.failures.set('/api/chats', new ApiError('unauthorized', 401));

    await reconnect();

    expect(mocks.clearActivePrivateKeys).toHaveBeenCalled();
    expect(mocks.navigate).toHaveBeenCalledWith('/login', { replace: true });
  });

  it('ignores results that arrive after the page is closed', async () => {
    mocks.conversations = [conversation()];
    const root = mountChat();
    await settle();
    const list = deferred();
    const decryption = deferred();
    respond({ '/api/chats': () => list.promise });
    mocks.decryptTextMessage.mockReturnValue(decryption.promise);
    const handlers = realtime();
    await reconnect();
    await deliver('chat-1', message('message-1', friend.id, 'Late'));

    cleanup(root);
    container = undefined;
    await act(async () => {
      list.resolve({ conversations: [] });
      decryption.resolve('Late');
      await Promise.resolve();
    });
    await settle();
    mocks.failures.set('/api/chats', new ApiError('unauthorized', 401));
    await act(async () => {
      handlers.onConnected();
      await Promise.resolve();
    });
    await settle();

    expect(mocks.navigate).not.toHaveBeenCalled();
  });

  describe('contact key verification', () => {
    const otherKeys = { public_key: 'rotated-public-key', signing_public_key: 'rotated-signing' };
    const accepted = (keys = otherKeys, verified = false) => ({
      [friend.id]: { ...keys, verified },
    });

    function composer(root: HTMLElement) {
      const textarea = root.querySelector<HTMLTextAreaElement>('[aria-label="Message"]');
      if (!textarea) throw new Error('Missing message input');
      return textarea;
    }

    function dialog() {
      return document.querySelector('[role="dialog"]');
    }

    async function openDialog(label: RegExp) {
      const badge = [...(container?.querySelectorAll('button') ?? [])].find((item) =>
        label.test(item.getAttribute('aria-label') ?? '')
      );
      if (!badge) throw new Error('Missing verification badge');
      click(badge);
      await settle();
    }

    function dialogButton(label: string) {
      const match = [...(dialog()?.querySelectorAll('button') ?? [])].find(
        (item) => item.textContent?.trim() === label
      );
      if (!match) throw new Error(`Missing dialog button: ${label}`);
      return match;
    }

    it('remembers a new contact as not verified', async () => {
      mocks.conversations = [conversation()];
      const root = mountChat();
      await settle();

      expect(root.textContent).toContain('Not verified');
      expect(mocks.saveContactKeys).toHaveBeenCalledWith(currentUser.id, expect.any(Uint8Array), {
        [friend.id]: {
          public_key: friend.public_key,
          signing_public_key: friend.signing_public_key,
          verified: false,
        },
      });
      expect(composer(root).disabled).toBe(false);
    });

    it('shows the safety number and toggles verification', async () => {
      mocks.conversations = [conversation()];
      mountChat();
      await settle();

      await openDialog(/^Not verified/);
      expect(dialog()?.textContent).toContain(SAFETY_NUMBER);
      expect(dialog()?.textContent).toContain('is not verified on this device');
      expect(mocks.safetyNumber).toHaveBeenCalledWith(
        { id: currentUser.id, keys: ownKeys },
        {
          id: friend.id,
          keys: { public_key: friend.public_key, signing_public_key: friend.signing_public_key },
        }
      );

      click(dialogButton('Mark as verified'));
      await settle();
      expect(dialog()).toBeNull();
      expect(container?.textContent).toContain('Verified');
      expect(mocks.saveContactKeys).toHaveBeenLastCalledWith(
        currentUser.id,
        expect.any(Uint8Array),
        { [friend.id]: expect.objectContaining({ verified: true }) as unknown }
      );

      await openDialog(/^Verified/);
      expect(dialog()?.textContent).toContain('You marked friend_user as verified');
      click(dialogButton('Mark as not verified'));
      await settle();
      expect(container?.textContent).toContain('Not verified');
    });

    it('closes the dialog with the button or Escape', async () => {
      mocks.conversations = [conversation()];
      mountChat();
      await settle();

      await openDialog(/^Not verified/);
      click(dialogButton('Close'));
      expect(dialog()).toBeNull();

      await openDialog(/^Not verified/);
      act(() => {
        document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter' }));
      });
      expect(dialog()).not.toBeNull();
      act(() => {
        document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape' }));
      });
      expect(dialog()).toBeNull();
    });

    it('says when the safety number cannot be calculated', async () => {
      mocks.conversations = [conversation()];
      mocks.safetyNumber.mockRejectedValue(new Error('hash failed'));
      mountChat();
      await settle();

      await openDialog(/^Not verified/);

      expect(dialog()?.textContent).toContain('The safety number could not be calculated.');
      expect(dialogButton('Mark as verified').disabled).toBe(true);
    });

    it('blocks sending after a key change until the new key is accepted', async () => {
      mocks.conversations = [conversation()];
      mocks.loadContactKeys.mockResolvedValue(accepted(otherKeys, true));
      const root = mountChat();
      await settle();

      expect(root.textContent).toContain("friend_user's security key has changed.");
      expect(root.textContent).toContain('Key changed');
      expect(composer(root).disabled).toBe(true);
      expect(mocks.saveContactKeys).not.toHaveBeenCalled();

      setMessageValue(composer(root), 'Should not send');
      await submit(composer(root).form!);
      expect(mocks.encryptTextMessage).not.toHaveBeenCalled();

      click(button('Accept new key'));
      await settle();

      expect(root.textContent).not.toContain('security key has changed');
      expect(root.textContent).toContain('Not verified');
      expect(composer(root).disabled).toBe(false);
      expect(mocks.saveContactKeys).toHaveBeenLastCalledWith(
        currentUser.id,
        expect.any(Uint8Array),
        accepted({ public_key: friend.public_key, signing_public_key: friend.signing_public_key })
      );
    });

    it('lets a changed key be compared and verified in one step', async () => {
      mocks.conversations = [conversation()];
      mocks.loadContactKeys.mockResolvedValue(accepted());
      const root = mountChat();
      await settle();

      click(button('Compare safety number'));
      await settle();
      expect(dialog()?.textContent).toContain(
        "friend_user's key changed since you last accepted it."
      );
      click(dialogButton('Mark as verified'));
      await settle();

      expect(root.textContent).toContain('Verified');
      expect(composer(root).disabled).toBe(false);
    });

    it('does not open a conversation with a friend whose key changed', async () => {
      mocks.searchParams = `friend=${friend.id}`;
      mocks.loadContactKeys.mockResolvedValue(accepted());
      const root = mountChat();
      await settle();

      expect(root.textContent).toContain("friend_user's security key has changed.");
      expect(mocks.apiRequest).not.toHaveBeenCalledWith('/api/chats/direct', expect.anything());

      click(button('Compare safety number'));
      await settle();
      expect(dialog()).not.toBeNull();
      click(dialogButton('Close'));

      click(button('Accept new key'));
      await settle();
      expect(mocks.apiRequest).toHaveBeenCalledWith('/api/chats/direct', expect.anything());
    });

    it('starts over, with a warning, when saved verifications cannot be read', async () => {
      const { ContactKeyStoreError } =
        await vi.importActual<typeof import('../lib/contact-keys')>('../lib/contact-keys');
      mocks.conversations = [conversation()];
      mocks.loadContactKeys.mockRejectedValue(new ContactKeyStoreError('unreadable'));
      const root = mountChat();
      await settle();

      expect(root.textContent).toContain('Saved contact verifications could not be read.');
      expect(root.textContent).toContain('Not verified');
    });

    it('treats any other storage failure as a load error', async () => {
      mocks.loadContactKeys.mockRejectedValue(new Error('storage exploded'));
      const root = mountChat();
      await settle();

      expect(root.textContent).toContain('storage exploded');
    });

    it('remembers a contact first seen through a live message', async () => {
      mountChat();
      await settle();
      const stranger = {
        ...conversation('chat-2', 'friend-2', 'another_friend'),
        current_epoch: 1,
      };
      mocks.conversations = [stranger];

      await deliver('chat-2', message('message-1', 'friend-2', 'Hi there'));

      expect(mocks.saveContactKeys).toHaveBeenLastCalledWith(
        currentUser.id,
        expect.any(Uint8Array),
        expect.objectContaining({ 'friend-2': expect.anything() as unknown })
      );
    });

    it('does not save once the account keys are locked', async () => {
      mocks.conversations = [conversation()];
      mocks.loadContactKeys.mockResolvedValue(accepted());
      const root = mountChat();
      await settle();
      mocks.getActivePrivateKeys.mockReturnValue(null);

      click(button('Accept new key'));
      await settle();

      expect(root.textContent).toContain('Not verified');
      expect(mocks.saveContactKeys).not.toHaveBeenCalled();
    });

    it('handles a missing friend list and closing the page while loading', async () => {
      mocks.friends = null as unknown as Array<Record<string, unknown>>;
      let finishLoad: (records: object) => void = () => undefined;
      mocks.loadContactKeys.mockReturnValue(
        new Promise((resolve) => {
          finishLoad = resolve;
        })
      );
      const root = mountChat();
      await settle();

      cleanup(root);
      container = undefined;
      await act(async () => {
        finishLoad({});
        await Promise.resolve();
      });

      expect(mocks.saveContactKeys).not.toHaveBeenCalled();
    });

    it('ignores a safety number that arrives after the dialog closed', async () => {
      mocks.conversations = [conversation()];
      const results: Array<{ resolve: (value: string) => void; reject: (cause: Error) => void }> =
        [];
      mocks.safetyNumber.mockImplementation(
        () =>
          new Promise<string>((resolve, reject) => {
            results.push({ resolve, reject });
          })
      );
      mountChat();
      await settle();

      await openDialog(/^Not verified/);
      click(dialogButton('Close'));
      await openDialog(/^Not verified/);
      click(dialogButton('Close'));
      await act(async () => {
        results[0].resolve(SAFETY_NUMBER);
        results[1].reject(new Error('late failure'));
        await Promise.resolve();
      });

      expect(dialog()).toBeNull();
    });

    it('disables messaging when the server returns keys that are not the account’s', async () => {
      mocks.conversations = [conversation()];
      mocks.matchesAccountKeys.mockResolvedValue(false);
      const root = mountChat();
      await settle();

      expect(mocks.matchesAccountKeys).toHaveBeenCalledWith(ownKeys, {
        x25519PrivateKey: expect.any(Uint8Array) as unknown,
        ed25519PrivateKey: expect.any(Uint8Array) as unknown,
      });
      expect(root.textContent).toContain(
        'The server returned public keys that do not match your account.'
      );
      expect(mocks.apiRequest).not.toHaveBeenCalledWith('/api/chats', expect.anything());
      expect(root.querySelector('[aria-label="Message"]')).toBeNull();
      expect(mocks.realtime).toBeNull();
    });

    it('reports when a verification cannot be saved', async () => {
      mocks.conversations = [conversation()];
      mocks.saveContactKeys.mockRejectedValue(new Error('quota exceeded'));
      const root = mountChat();
      await settle();

      expect(root.textContent).toContain('Could not save contact verification on this device.');
    });
  });

  describe('groups', () => {
    const member = {
      id: friend.id,
      username: friend.username,
      public_key: friend.public_key,
      signing_public_key: friend.signing_public_key,
      role: 'member',
      joined_epoch: 1,
      joined_at: '2026-11-27T12:00:00.000Z',
    };
    const self = {
      ...member,
      id: currentUser.id,
      username: currentUser.username,
      public_key: ownKeys.public_key,
      signing_public_key: ownKeys.signing_public_key,
      role: 'admin',
    };

    function groupItem(
      id = 'group-1',
      name = 'Book club',
      latest: ReturnType<typeof message> | null = null,
      activity = '2026-11-27T12:00:00.000Z'
    ) {
      return {
        type: 'group',
        id,
        current_epoch: 1,
        rotation_required: false,
        role: 'admin',
        member_count: 2,
        info: {
          ciphertext: name,
          nonce: 'n',
          signature: 's',
          epoch: 1,
          updated_by: currentUser.id as string | null,
        },
        latest_message: latest,
        activity_at: activity,
      };
    }

    function groupDetail(id: string, name: string, members = [self, member]) {
      return {
        id,
        current_epoch: 1,
        rotation_required: false,
        role: 'admin',
        joined_epoch: 1,
        info: groupItem(id, name).info,
        members,
        former_members: [],
      };
    }

    let groupMessages: Array<ReturnType<typeof message>> = [];
    let groupDetails: Record<string, ReturnType<typeof groupDetail>> = {};

    beforeEach(() => {
      groupMessages = [];
      groupDetails = {};
      const base = mocks.apiRequest.getMockImplementation();
      mocks.apiRequest.mockImplementation(
        (path: string, options?: { body?: Record<string, unknown> }) => {
          const match = /^\/api\/groups\/([^/?]+)(.*)$/.exec(path);
          if (path === '/api/groups') {
            mocks.conversations = [...mocks.conversations, groupItem('group-new', 'Hikers')];
            groupDetails['group-new'] = groupDetail('group-new', 'Hikers');
            return Promise.resolve({ id: 'group-new' });
          }
          if (match) {
            const [, id, rest] = match;
            if (rest === '') return Promise.resolve(groupDetails[id]);
            if (rest.startsWith('/key')) {
              return Promise.resolve({ epoch: 1, wrapped_key: 'wrapped-group-key' });
            }
            if (rest === '/messages' && options?.body) {
              return Promise.resolve({
                ...message(String(options.body.id), currentUser.id, 'Hello group'),
                server_seq: 9,
              });
            }
            if (rest.startsWith('/messages')) return Promise.resolve({ messages: groupMessages });
          }
          return base?.(path, options) as Promise<unknown>;
        }
      );
    });

    it('lists groups with direct chats, newest first, and opens a group', async () => {
      mocks.conversations = [
        { ...conversation('chat-1'), activity_at: '2026-11-20T10:00:00.000Z' },
        groupItem(
          'group-1',
          'Book club',
          message('g-preview', friend.id, 'See you Friday', '2026-11-27T12:30:00.000Z', 2)
        ),
      ];
      groupDetails['group-1'] = groupDetail('group-1', 'Book club');
      groupMessages = [
        message('g-1', friend.id, 'Welcome', '2026-11-27T12:29:00.000Z', 1),
        message('g-2', currentUser.id, 'Thanks', '2026-11-27T12:30:00.000Z', 2),
      ];

      const root = mountChat();
      await settle();
      await settle();

      const names = [...root.querySelectorAll('aside li button .truncate.text-sm')].map(
        (item) => item.textContent
      );
      expect(names).toEqual(['Book club', friend.username]);
      expect(root.querySelector('aside')?.textContent).toContain('See you Friday');
      expect(mocks.apiRequest).toHaveBeenCalledWith('/api/groups/group-1', { method: 'GET' });
      expect(mocks.apiRequest).toHaveBeenCalledWith('/api/groups/group-1/messages', {
        method: 'GET',
      });
      const thread = root.querySelector('ol[aria-label="Group messages"]');
      expect(thread?.textContent).toContain(friend.username);
      expect(thread?.textContent).toContain('Welcome');
      expect(thread?.textContent).toContain('Thanks');
      expect(root.querySelector('h2')?.textContent).toBe('Book club');
      expect(root.textContent).toContain('2 members · Weekly plans');
    });

    it('reads group info whose signer deleted their account', async () => {
      const item = groupItem('group-1', 'Book club');
      const unsigned = { ...item.info, updated_by: null };
      mocks.conversations = [{ ...item, info: unsigned }];
      groupDetails['group-1'] = { ...groupDetail('group-1', 'Book club'), info: unsigned };

      const root = mountChat();
      await settle();
      await settle();

      expect(root.querySelector('h2')?.textContent).toBe('Book club');
      expect(mocks.decryptGroupInfo).toHaveBeenCalledWith(
        expect.objectContaining({ updated_by: null }),
        'group-1',
        expect.anything(),
        null
      );
    });

    it('shows a group whose info cannot be verified', async () => {
      mocks.conversations = [groupItem('group-1', 'Book club')];
      groupDetails['group-1'] = groupDetail('group-1', 'Book club');
      mocks.decryptGroupInfo.mockRejectedValue(new Error('bad signature'));

      const root = mountChat();
      await settle();
      await settle();

      expect(root.querySelector('aside')?.textContent).toContain('Unverified group');
    });

    it('sends an encrypted group message', async () => {
      mocks.conversations = [groupItem('group-1', 'Book club')];
      groupDetails['group-1'] = groupDetail('group-1', 'Book club');

      const root = mountChat();
      await settle();
      await settle();
      const textarea = root.querySelector<HTMLTextAreaElement>('[aria-label="Message"]');
      if (!textarea) throw new Error('Missing message input');
      setMessageValue(textarea, 'Hello group');
      await submit(textarea.form!);
      await settle();

      expect(mocks.encryptTextMessage).toHaveBeenCalledWith(
        'Hello group',
        'group-1',
        1,
        expect.any(String),
        currentUser.id,
        expect.any(Uint8Array),
        expect.any(Uint8Array)
      );
      expect(mocks.apiRequest).toHaveBeenCalledWith(
        '/api/groups/group-1/messages',
        expect.objectContaining({
          body: expect.objectContaining({ epoch: 1 }) as unknown,
        })
      );
      expect(root.querySelector('ol[aria-label="Group messages"]')?.textContent).toContain(
        'Hello group'
      );
      expect(textarea.value).toBe('');
    });

    it('reloads the group when a send is refused because the key changed', async () => {
      mocks.conversations = [groupItem('group-1', 'Book club')];
      groupDetails['group-1'] = groupDetail('group-1', 'Book club');
      const base = mocks.apiRequest.getMockImplementation();
      mocks.apiRequest.mockImplementation(
        (path: string, options?: { body?: Record<string, unknown> }) =>
          path === '/api/groups/group-1/messages' && options?.body
            ? Promise.reject(new ApiError('conversation key has changed', 409))
            : (base?.(path, options) as Promise<unknown>)
      );

      const root = mountChat();
      await settle();
      await settle();
      const detailCalls = () =>
        mocks.apiRequest.mock.calls.filter(([path]) => path === '/api/groups/group-1').length;
      const before = detailCalls();
      const textarea = root.querySelector<HTMLTextAreaElement>('[aria-label="Message"]');
      setMessageValue(textarea!, 'Hello group');
      await submit(textarea!.form!);
      await settle();

      expect(root.textContent).toContain('The group changed.');
      expect(detailCalls()).toBeGreaterThan(before);
    });

    it('delivers live group messages and refreshes on group changes', async () => {
      mocks.conversations = [groupItem('group-1', 'Book club')];
      groupDetails['group-1'] = groupDetail('group-1', 'Book club');
      const root = mountChat();
      await settle();
      await settle();

      await deliver('group-1', message('g-live', friend.id, 'Live in group', undefined, 3));
      expect(root.querySelector('ol[aria-label="Group messages"]')?.textContent).toContain(
        'Live in group'
      );
      expect(root.querySelector('aside')?.textContent).toContain('Live in group');

      groupDetails['group-1'] = groupDetail('group-1', 'Renamed club');
      mocks.conversations = [groupItem('group-1', 'Renamed club')];
      await act(async () => {
        realtime().onGroupChanged?.({ type: 'group_changed', chat_id: 'group-1' });
        await Promise.resolve();
      });
      await settle();
      await settle();
      expect(root.querySelector('h2')?.textContent).toBe('Renamed club');
    });

    it('drops a group the user was removed from', async () => {
      mocks.conversations = [groupItem('group-1', 'Book club')];
      groupDetails['group-1'] = groupDetail('group-1', 'Book club');
      const root = mountChat();
      await settle();
      await settle();

      mocks.conversations = [];
      await act(async () => {
        realtime().onGroupChanged?.({ type: 'group_changed', chat_id: 'group-1' });
        await Promise.resolve();
      });
      await settle();

      expect(root.querySelector('aside')?.textContent).not.toContain('Book club');
      expect(root.textContent).toContain('Choose a conversation');
    });

    it('shows members with roles and key status in the group info panel', async () => {
      const late = {
        ...member,
        id: 'friend-2',
        username: 'zoe_late',
        public_key: 'zoe-pk',
        signing_public_key: 'zoe-spk',
        joined_epoch: 2,
      };
      mocks.conversations = [groupItem('group-1', 'Book club')];
      groupDetails['group-1'] = groupDetail('group-1', 'Book club', [member, self, late]);
      const root = mountChat();
      await settle();
      await settle();

      // The group's name in the header opens its settings.
      const header = button('Group info');
      expect(header.parentElement?.querySelector('h2')?.textContent).toBe('Book club');
      expect(header.parentElement?.textContent).toContain('3 members');
      click(header);
      expect(root.ownerDocument.querySelector('[role="dialog"]')?.textContent).toContain(
        'Book club'
      );
      const panel = root.ownerDocument.querySelector('[aria-label="Group members"]');
      if (!panel) throw new Error('Missing member list');
      const rows = [...panel.querySelectorAll('li')].map((item) => item.textContent);
      expect(rows).toHaveLength(3);
      expect(rows[0]).toContain(currentUser.username);
      expect(rows[0]).toContain('(you)');
      expect(rows[0]).toContain('Admin');
      expect(rows[1]).toContain(friend.username);
      expect(rows[1]).toContain('Not verified');
      expect(rows[2]).toContain('zoe_late');
      expect(root.ownerDocument.body.textContent).toContain('Weekly plans');

      click(button(`Not verified. View the safety number for ${friend.username}`));
      await settle();
      expect(root.ownerDocument.body.textContent).toContain(
        `Safety number with ${friend.username}`
      );

      click(button('Close group info'));
      expect(root.ownerDocument.querySelector('[aria-label="Group members"]')).toBeNull();
    });

    async function openGroupInfo(role = 'admin') {
      mocks.conversations = [{ ...groupItem('group-1', 'Book club'), role }];
      groupDetails['group-1'] = { ...groupDetail('group-1', 'Book club'), role };
      const root = mountChat();
      await settle();
      await settle();
      click(button('Group info'));
      return root;
    }

    it('lets an admin edit the encrypted group info', async () => {
      const root = await openGroupInfo();
      click(button('Edit name and description'));
      const body = root.ownerDocument.body;
      const name = body.querySelector<HTMLInputElement>('aside [aria-label="Group name"]')!;
      setInputValue(name, '   ');
      await submit(name.form!);
      expect(body.textContent).toContain('Enter a group name.');

      setInputValue(name, 'Reading circle');
      mocks.conversations = [groupItem('group-1', 'Reading circle')];
      groupDetails['group-1'] = groupDetail('group-1', 'Reading circle');
      await submit(name.form!);
      await settle();
      await settle();

      expect(mocks.encryptGroupInfo).toHaveBeenLastCalledWith(
        { name: 'Reading circle', description: 'Weekly plans' },
        'group-1',
        1,
        currentUser.id,
        expect.any(Uint8Array),
        expect.any(Uint8Array)
      );
      expect(mocks.apiRequest).toHaveBeenCalledWith('/api/groups/group-1/info', {
        method: 'PUT',
        body: {
          expected_epoch: 1,
          info: { ciphertext: 'info-ciphertext', nonce: 'info-nonce', signature: 'info-signature' },
        },
      });
      expect(root.querySelector('h2')?.textContent).toBe('Reading circle');
      expect(body.querySelector('aside [aria-label="Group name"]')).toBeNull();
    });

    it('asks to retry when the group changed during an edit', async () => {
      const root = await openGroupInfo();
      const base = mocks.apiRequest.getMockImplementation();
      mocks.apiRequest.mockImplementation(
        (path: string, options?: { body?: Record<string, unknown> }) =>
          path === '/api/groups/group-1/info'
            ? Promise.reject(new ApiError('the group changed', 409))
            : (base?.(path, options) as Promise<unknown>)
      );
      click(button('Edit name and description'));
      const name = root.ownerDocument.body.querySelector<HTMLInputElement>(
        'aside [aria-label="Group name"]'
      )!;
      await submit(name.form!);
      await settle();

      expect(root.ownerDocument.body.textContent).toContain(
        'The group changed while you were editing.'
      );
    });

    it('does not offer editing to members', async () => {
      const root = await openGroupInfo('member');
      expect(root.ownerDocument.body.textContent).toContain('Only admins can change the group');
      expect(() => button('Edit name and description')).toThrow();
    });

    it('adds friends with a new key for every member', async () => {
      const friend2 = {
        id: 'friend-2',
        username: 'zoe_new',
        public_key: 'zoe-public-key',
        signing_public_key: 'zoe-signing-key',
      };
      mocks.friends = [friend, friend2];
      const root = await openGroupInfo();
      click(button('Add members'));
      const section = root.querySelector('[aria-label="Add members"]')!;
      expect(section.textContent).toContain('zoe_new');
      expect(section.textContent).not.toContain(friend.username);
      click(button('Add selected'));
      expect(section.textContent).toContain('Choose at least one friend.');

      click(section.querySelector<HTMLInputElement>('input[type="checkbox"]')!);
      await act(async () => {
        button('Add selected').click();
        await Promise.resolve();
      });
      await settle();
      await settle();

      expect(mocks.encryptGroupInfo).toHaveBeenLastCalledWith(
        { name: 'Book club', description: 'Weekly plans' },
        'group-1',
        2,
        currentUser.id,
        expect.any(Uint8Array),
        expect.any(Uint8Array)
      );
      expect(mocks.apiRequest).toHaveBeenCalledWith('/api/groups/group-1/members', {
        body: {
          expected_epoch: 1,
          wrapped_keys: [
            { user_id: currentUser.id, wrapped_key: 'wrapped-for-own-public-key' },
            { user_id: friend.id, wrapped_key: 'wrapped-for-friend-public-key' },
            { user_id: 'friend-2', wrapped_key: 'wrapped-for-zoe-public-key' },
          ],
          info: { ciphertext: 'info-ciphertext', nonce: 'info-nonce', signature: 'info-signature' },
          member_ids: ['friend-2'],
        },
      });
    });

    it('removes a member after confirmation and seals the key to the rest', async () => {
      const root = await openGroupInfo();
      click(button(`Remove ${friend.username}`));
      expect(mocks.apiRequest).not.toHaveBeenCalledWith(
        `/api/groups/group-1/members/${friend.id}`,
        expect.anything()
      );
      await act(async () => {
        button(`Confirm removing ${friend.username}`).click();
        await Promise.resolve();
      });
      await settle();
      await settle();

      expect(mocks.apiRequest).toHaveBeenCalledWith(`/api/groups/group-1/members/${friend.id}`, {
        method: 'DELETE',
        body: {
          expected_epoch: 1,
          wrapped_keys: [{ user_id: currentUser.id, wrapped_key: 'wrapped-for-own-public-key' }],
          info: { ciphertext: 'info-ciphertext', nonce: 'info-nonce', signature: 'info-signature' },
        },
      });
      expect(root.textContent).toContain('Book club');
    });

    it('asks to retry a removal when the group changed meanwhile', async () => {
      const root = await openGroupInfo();
      const base = mocks.apiRequest.getMockImplementation();
      mocks.apiRequest.mockImplementation(
        (path: string, options?: { body?: Record<string, unknown> }) =>
          path.startsWith('/api/groups/group-1/members/')
            ? Promise.reject(new ApiError('the group changed', 409))
            : (base?.(path, options) as Promise<unknown>)
      );
      click(button(`Remove ${friend.username}`));
      await act(async () => {
        button(`Confirm removing ${friend.username}`).click();
        await Promise.resolve();
      });
      await settle();
      expect(root.textContent).toContain('The group changed in the meantime. Try again.');
      expect(mocks.clearChatKey).toHaveBeenCalled();
    });

    it('hides member management from members', async () => {
      const root = await openGroupInfo('member');
      expect(() => button('Add members')).toThrow();
      expect(() => button(`Remove ${friend.username}`)).toThrow();
      expect(root.textContent).toContain(friend.username);
    });

    it('leaves a group after confirmation', async () => {
      const root = await openGroupInfo('member');
      click(button('Leave group'));
      expect(root.textContent).toContain('lose access to its history');
      click(button('Stay'));
      expect(() => button('Confirm leaving')).toThrow();

      click(button('Leave group'));
      mocks.conversations = [];
      await act(async () => {
        button('Confirm leaving').click();
        await Promise.resolve();
      });
      await settle();
      await settle();

      expect(mocks.apiRequest).toHaveBeenCalledWith('/api/groups/group-1/leave', {
        method: 'POST',
      });
      expect(root.querySelector('[aria-label="Group members"]')).toBeNull();
      expect(root.querySelector('aside')?.textContent).not.toContain('Book club');
    });

    it('warns the last admin that someone else becomes admin', async () => {
      const root = await openGroupInfo();
      click(button('Leave group'));
      expect(root.textContent).toContain('The longest-standing member becomes admin.');
    });

    it('shows why leaving failed', async () => {
      const root = await openGroupInfo('member');
      const base = mocks.apiRequest.getMockImplementation();
      mocks.apiRequest.mockImplementation(
        (path: string, options?: { body?: Record<string, unknown> }) =>
          path === '/api/groups/group-1/leave'
            ? Promise.reject(new Error('Could not reach the server.'))
            : (base?.(path, options) as Promise<unknown>)
      );
      click(button('Leave group'));
      await act(async () => {
        button('Confirm leaving').click();
        await Promise.resolve();
      });
      await settle();
      expect(root.textContent).toContain('Could not reach the server.');
      expect(button('Leave group')).toBeTruthy();
    });

    it('rotates the key once after a member left', async () => {
      mocks.conversations = [{ ...groupItem('group-1', 'Book club'), rotation_required: true }];
      groupDetails['group-1'] = { ...groupDetail('group-1', 'Book club'), rotation_required: true };
      const base = mocks.apiRequest.getMockImplementation();
      mocks.apiRequest.mockImplementation(
        (path: string, options?: { body?: Record<string, unknown> }) => {
          if (path === '/api/groups/group-1/rotate') {
            mocks.conversations = [{ ...groupItem('group-1', 'Book club'), current_epoch: 2 }];
            groupDetails['group-1'] = { ...groupDetail('group-1', 'Book club'), current_epoch: 2 };
            return Promise.resolve({ current_epoch: 2 });
          }
          return base?.(path, options) as Promise<unknown>;
        }
      );
      const root = mountChat();
      await settle();
      await settle();
      await settle();

      const rotations = mocks.apiRequest.mock.calls.filter(
        ([path]) => path === '/api/groups/group-1/rotate'
      );
      expect(rotations).toHaveLength(1);
      expect(rotations[0][1]).toEqual({
        body: {
          expected_epoch: 1,
          wrapped_keys: [
            { user_id: currentUser.id, wrapped_key: 'wrapped-for-own-public-key' },
            { user_id: friend.id, wrapped_key: 'wrapped-for-friend-public-key' },
          ],
          info: { ciphertext: 'info-ciphertext', nonce: 'info-nonce', signature: 'info-signature' },
        },
      });
      expect(mocks.encryptGroupInfo).toHaveBeenLastCalledWith(
        { name: 'Book club', description: 'Weekly plans' },
        'group-1',
        2,
        currentUser.id,
        expect.any(Uint8Array),
        expect.any(Uint8Array)
      );
      expect(root.textContent).not.toContain('Updating the group key');
      expect(root.querySelector<HTMLTextAreaElement>('[aria-label="Message"]')?.disabled).toBe(
        false
      );
    });

    it('accepts that another member rotated first', async () => {
      mocks.conversations = [{ ...groupItem('group-1', 'Book club'), rotation_required: true }];
      groupDetails['group-1'] = { ...groupDetail('group-1', 'Book club'), rotation_required: true };
      const base = mocks.apiRequest.getMockImplementation();
      mocks.apiRequest.mockImplementation(
        (path: string, options?: { body?: Record<string, unknown> }) =>
          path === '/api/groups/group-1/rotate'
            ? Promise.reject(new ApiError('the group key was already rotated', 409))
            : (base?.(path, options) as Promise<unknown>)
      );
      const root = mountChat();
      await settle();
      await settle();
      await settle();

      expect(root.textContent).toContain('Updating the group key');
      expect(root.textContent).not.toContain('Try again');
      expect(root.querySelector<HTMLTextAreaElement>('[aria-label="Message"]')?.disabled).toBe(
        true
      );
      expect(
        mocks.apiRequest.mock.calls.filter(([path]) => path === '/api/groups/group-1/rotate')
      ).toHaveLength(1);
    });

    it('creates a group with chosen friends and opens it', async () => {
      vi.spyOn(crypto, 'randomUUID').mockReturnValue('00000000-0000-4000-8000-0000000000aa');
      const root = mountChat();
      await settle();

      click(button('New group'));
      const dialog = root.ownerDocument.querySelector('[role="dialog"]');
      if (!dialog) throw new Error('Missing dialog');
      const create = [...dialog.querySelectorAll('button')].find(
        (item) => item.textContent === 'Create group'
      )!;
      await submit(create.form!);
      expect(dialog.textContent).toContain('Enter a group name.');

      setInputValue(dialog.querySelector<HTMLInputElement>('[aria-label="Group name"]')!, 'Hikers');
      await submit(create.form!);
      expect(dialog.textContent).toContain('Choose at least one friend.');

      click(dialog.querySelector<HTMLInputElement>('input[type="checkbox"]')!);
      await submit(create.form!);
      await settle();
      await settle();

      expect(mocks.encryptGroupInfo).toHaveBeenCalledWith(
        { name: 'Hikers', description: '' },
        '00000000-0000-4000-8000-0000000000aa',
        1,
        currentUser.id,
        expect.any(Uint8Array),
        expect.any(Uint8Array)
      );
      expect(mocks.apiRequest).toHaveBeenCalledWith('/api/groups', {
        body: {
          chat_id: '00000000-0000-4000-8000-0000000000aa',
          member_ids: [friend.id],
          wrapped_keys: [
            { user_id: currentUser.id, wrapped_key: 'wrapped-for-own-public-key' },
            { user_id: friend.id, wrapped_key: 'wrapped-for-friend-public-key' },
          ],
          info: { ciphertext: 'info-ciphertext', nonce: 'info-nonce', signature: 'info-signature' },
        },
      });
      expect(root.ownerDocument.querySelector('[role="dialog"]')).toBeNull();
      expect(root.querySelector('h2')?.textContent).toBe('Hikers');
    });

    it('does not offer friends whose keys changed and shows create errors', async () => {
      mocks.loadContactKeys.mockResolvedValue({
        [friend.id]: {
          public_key: 'old-public-key',
          signing_public_key: 'old-signing-key',
          verified: false,
        },
      });
      const root = mountChat();
      await settle();

      click(button('New group'));
      const dialog = root.ownerDocument.querySelector('[role="dialog"]')!;
      const checkbox = dialog.querySelector<HTMLInputElement>('input[type="checkbox"]')!;
      expect(checkbox.disabled).toBe(true);
      expect(dialog.textContent).toContain('Keys changed');

      click(button('Cancel'));
      expect(root.ownerDocument.querySelector('[role="dialog"]')).toBeNull();
    });

    it('blocks sending while a member has unaccepted new keys', async () => {
      mocks.loadContactKeys.mockResolvedValue({
        [friend.id]: {
          public_key: 'old-public-key',
          signing_public_key: 'old-signing-key',
          verified: false,
        },
      });
      mocks.friends = [];
      mocks.conversations = [groupItem('group-1', 'Book club')];
      groupDetails['group-1'] = groupDetail('group-1', 'Book club');
      const root = mountChat();
      await settle();
      await settle();

      expect(root.querySelector<HTMLTextAreaElement>('[aria-label="Message"]')?.disabled).toBe(
        true
      );
      expect(root.textContent).toContain(friend.username);
    });
  });

  it('returns to login when the live session ends', async () => {
    mountChat();
    await settle();

    act(() => realtime().onSessionEnded());

    expect(mocks.clearActivePrivateKeys).toHaveBeenCalled();
    expect(mocks.navigate).toHaveBeenCalledWith('/login', { replace: true });
  });

  it('links to the privacy summary without overstating who can read messages', async () => {
    mocks.conversations = [conversation()];
    mocks.messages = [message('message-1', friend.id, 'Hello')];
    const root = mountChat();
    await settle();

    const links = [...root.querySelectorAll('a[href="/privacy"]')];
    expect(links.map((link) => link.textContent)).toEqual([
      'What the server can see',
      'End-to-end encrypted',
    ]);
    expect(links[1].getAttribute('aria-label')).toBe(
      'End-to-end encrypted. What the server can see'
    );
    expect(root.textContent).toContain('the server stores only copies it cannot read');
    expect(root.textContent).not.toContain('can read them');
  });

  it('exposes page metadata', () => {
    expect(meta()).toEqual([
      { title: 'Chats' },
      { name: 'description', content: 'Your private conversations' },
    ]);
  });
});
