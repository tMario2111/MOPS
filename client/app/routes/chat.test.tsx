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
}));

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

  it.each([
    ['blocked_by_you', 'Unblock this user to send a message.'],
    ['blocked_you', 'This user has blocked you.'],
    ['not_friends', 'You are no longer friends. Send them a friend request to message again.'],
  ])('disables the composer when interaction status is %s', async (status, notice) => {
    mocks.conversations = [{ ...conversation(), interaction_status: status }];
    const root = mountChat();
    await settle();

    const textarea = root.querySelector<HTMLTextAreaElement>('[aria-label="Message"]');
    if (!textarea) throw new Error('Missing message input');
    expect(textarea.disabled).toBe(true);
    expect(textarea.placeholder).toBe(notice);
    expect(root.textContent).not.toContain(notice);
    expect(button('Send message').disabled).toBe(true);
  });

  it('refreshes interaction status when the server rejects a send', async () => {
    mocks.conversations = [conversation()];
    const root = mountChat();
    await settle();
    const textarea = root.querySelector<HTMLTextAreaElement>('[aria-label="Message"]');
    if (!textarea) throw new Error('Missing message input');
    setMessageValue(textarea, 'A message');
    mocks.conversations = [{ ...conversation(), interaction_status: 'not_friends' }];
    mocks.failures.set(
      '/api/chats/chat-1/messages',
      new ApiError('you can no longer message this friend', 403)
    );

    await submit(textarea.form!);
    await settle();

    expect(textarea.disabled).toBe(true);
    expect(textarea.placeholder).toBe(
      'You are no longer friends. Send them a friend request to message again.'
    );
    expect(root.textContent).not.toContain(
      'You are no longer friends. Send them a friend request to message again.'
    );
  });

  it('disables the composer if the rejected conversation is no longer listed', async () => {
    mocks.conversations = [conversation()];
    const root = mountChat();
    await settle();
    const textarea = root.querySelector<HTMLTextAreaElement>('[aria-label="Message"]');
    if (!textarea) throw new Error('Missing message input');
    setMessageValue(textarea, 'A message');
    mocks.conversations = [];
    mocks.failures.set(
      '/api/chats/chat-1/messages',
      new ApiError('you can no longer message this friend', 403)
    );

    await submit(textarea.form!);
    await settle();

    expect(textarea.disabled).toBe(true);
    expect(textarea.placeholder).toBe(
      'You are no longer friends. Send them a friend request to message again.'
    );
  });

  it('reports an error if interaction status cannot be refreshed after a rejected send', async () => {
    mocks.conversations = [conversation()];
    const root = mountChat();
    await settle();
    const textarea = root.querySelector<HTMLTextAreaElement>('[aria-label="Message"]');
    if (!textarea) throw new Error('Missing message input');
    setMessageValue(textarea, 'A message');
    mocks.failures.set(
      '/api/chats/chat-1/messages',
      new ApiError('you can no longer message this friend', 403)
    );
    mocks.failures.set('/api/chats', new Error('status refresh failed'));

    await submit(textarea.form!);
    await settle();

    expect(root.textContent).toContain('status refresh failed');
    expect(textarea.disabled).toBe(false);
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
      const posts = mocks.apiRequest.mock.calls.filter(
        ([path, options]) => path === messagesPath && options?.method !== 'GET'
      );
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
        chatKey: expect.any(Uint8Array),
        signingPrivateKey: expect.any(Uint8Array),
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
    ] as const)('rejects a %s before encryption or upload', async (_label, mimeType, size, error) => {
      const root = mountChat();
      await settle();
      const file = new File(['file fixture'], 'attachment', { type: mimeType });
      Object.defineProperty(file, 'size', { value: size });

      await selectImage(root, file);

      expect(root.textContent).toContain(error);
      expect(mocks.encryptImageBytes).not.toHaveBeenCalled();
      expect(fetchAttachment).not.toHaveBeenCalled();
      expectNoMessagePost();
    });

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
