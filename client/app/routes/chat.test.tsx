// @vitest-environment jsdom

import { act } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { ApiError } from '../lib/api';
import { cleanup, click, render, setInputValue, settle, submit } from '../../test/test-utils';
import Chat, { meta } from './chat';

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
  unwrapChatKey: vi.fn(),
  wrapChatKey: vi.fn(),
  conversations: [] as Array<Record<string, unknown>>,
  messages: [] as Array<Record<string, unknown>>,
  friends: [] as Array<Record<string, unknown>>,
  failures: new Map<string, unknown>(),
}));

vi.mock('../lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../lib/api')>();
  return { ...actual, apiRequest: mocks.apiRequest };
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
  unwrapChatKey: mocks.unwrapChatKey,
  wrapChatKey: mocks.wrapChatKey,
}));

vi.mock('../components/sidebar', () => ({
  Sidebar: () => null,
}));

vi.mock('react-router', () => ({
  useNavigate: () => mocks.navigate,
  useSearchParams: () => [new URLSearchParams(mocks.searchParams), mocks.setSearchParams],
}));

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

  it('exposes page metadata', () => {
    expect(meta()).toEqual([
      { title: 'Chats' },
      { name: 'description', content: 'Your private conversations' },
    ]);
  });
});
