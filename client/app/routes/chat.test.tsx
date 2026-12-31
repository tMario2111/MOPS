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
  decryptTextContent: vi.fn(),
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
  decryptTextContent: mocks.decryptTextContent,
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
  const restoreProperties: Array<() => void> = [];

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
    mocks.decryptTextContent
      .mockReset()
      .mockImplementation((item: { ciphertext: string }) =>
        Promise.resolve({ text: item.ciphertext })
      );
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
    for (const restore of restoreProperties.splice(0).reverse()) restore();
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
      expect.any(Uint8Array),
      undefined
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

  // jsdom does not implement all the browser APIs used by the viewer and quote links.
  // Restore property descriptors after unmount, including properties missing in jsdom.
  function stubProperty(target: object, key: string, value: unknown) {
    const previous = Object.getOwnPropertyDescriptor(target, key);
    Object.defineProperty(target, key, { configurable: true, writable: true, value });
    restoreProperties.push(() => {
      if (previous) Object.defineProperty(target, key, previous);
      else Reflect.deleteProperty(target, key);
    });
  }

  function messageInput(root: HTMLElement) {
    const input = root.querySelector<HTMLTextAreaElement>('textarea[aria-label="Message"]');
    if (!input) throw new Error('Missing message input');
    return input;
  }

  function quoteIn(root: HTMLElement, id: string) {
    return root.querySelector<HTMLButtonElement>(
      `#direct-message-${id} button[title="Go to original message"]`
    );
  }

  function selectReply(root: HTMLElement, index = 0) {
    const actions = root.querySelectorAll<HTMLButtonElement>('ol button[aria-label="Reply"]');
    const action = actions.item(index);
    if (!action) throw new Error('Missing reply action');
    click(action);
  }

  function answerMessagePost(saved: Record<string, unknown>) {
    const fallback = mocks.apiRequest.getMockImplementation()!;
    mocks.apiRequest.mockImplementation((path: string, options?: { body?: unknown }) =>
      path === messagesPath && options?.body
        ? Promise.resolve(saved)
        : (fallback(path, options) as Promise<unknown>)
    );
  }

  describe('direct message replies', () => {
    const original = message('original', friend.id, 'Bring the camera?', undefined, 1);
    const reply = message('reply', currentUser.id, 'opaque-reply', undefined, 2);
    const preview = '[aria-label="Reply preview"]';
    const loadLabel = 'Load earlier messages to see quote';

    beforeEach(() => {
      mocks.conversations = [conversation()];
      mocks.messages = [original];
      mocks.decryptTextContent.mockImplementation((item: { ciphertext: string }) =>
        Promise.resolve(
          item.ciphertext === 'opaque-reply'
            ? { text: 'I will!', replyToId: original.id }
            : { text: item.ciphertext }
        )
      );
      vi.stubGlobal(
        'matchMedia',
        vi.fn(() => ({ matches: true }))
      );
      stubProperty(HTMLElement.prototype, 'animate', vi.fn());
    });

    it.each(['button', 'Escape'] as const)(
      'cancels via %s without losing typed text',
      async (how) => {
        const root = mountChat();
        await settle();
        const input = messageInput(root);
        setMessageValue(input, 'An unfinished draft');
        selectReply(root);
        expect(document.activeElement).toBe(input);
        expect(root.querySelector(preview)?.textContent).toContain(
          'Replying to ' + friend.username
        );
        expect(root.querySelector(preview)?.textContent).toContain(original.ciphertext);
        if (how === 'button') {
          click(button('Cancel reply'));
        } else {
          act(() => {
            input.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
          });
        }
        expect(root.querySelector(preview)).toBeNull();
        expect(input.value).toBe('An unfinished draft');
        expect(mocks.encryptTextMessage).not.toHaveBeenCalled();
      }
    );

    it('sends the reference to encryption only and renders the verified saved reply', async () => {
      const envelope = {
        id: reply.id,
        epoch: 1,
        type: 'text',
        ciphertext: 'opaque-reply',
        nonce: 'n',
        signature: 's',
        client_timestamp: reply.client_timestamp,
      };
      mocks.encryptTextMessage.mockResolvedValue(envelope);
      answerMessagePost({ ...reply, ...envelope });
      const root = mountChat();
      await settle();
      selectReply(root);
      const input = messageInput(root);
      setMessageValue(input, '  I will!  ');
      await submit(input.form!);
      await settle();
      expect(mocks.encryptTextMessage).toHaveBeenCalledWith(
        'I will!',
        'chat-1',
        1,
        expect.any(String),
        currentUser.id,
        expect.any(Uint8Array),
        expect.any(Uint8Array),
        original.id
      );
      expect(mocks.apiRequest).toHaveBeenCalledWith(messagesPath, { body: envelope });
      expect(input.value).toBe('');
      expect(root.querySelector(preview)).toBeNull();
      expect(quoteIn(root, reply.id)?.textContent).toContain(original.ciphertext);
      expect(shownMessages(root)).toEqual([original.ciphertext, 'I will!']);
      expect(root.querySelector('aside')?.textContent).toContain('I will!');
    });

    it('preserves both draft and target when posting fails', async () => {
      const root = mountChat();
      await settle();
      selectReply(root);
      const input = messageInput(root);
      setMessageValue(input, 'Try again');
      mocks.failures.set(messagesPath, new Error('Offline'));
      await submit(input.form!);
      await settle();
      expect(root.textContent).toContain('Offline');
      expect(input.value).toBe('Try again');
      expect(root.querySelector(preview)?.textContent).toContain(original.ciphertext);
    });

    it.each(['history', 'realtime'] as const)(
      'resolves a %s quote to the original author and jumps to the correct bubble',
      async (source) => {
        const mine = { ...original, sender_id: currentUser.id };
        const theirs = { ...reply, sender_id: friend.id };
        mocks.messages = source === 'history' ? [mine, theirs] : [mine];
        const root = mountChat();
        await settle();
        if (source === 'realtime') await deliver('chat-1', theirs);
        const quote = quoteIn(root, reply.id);
        if (!quote) throw new Error('Missing quote');
        expect(quote.querySelector('bdi')?.textContent).toBe('You');
        expect(quote.textContent).toContain(mine.ciphertext);
        const target = root.querySelector<HTMLElement>('#direct-message-original')!;
        const scroll = vi.fn();
        stubProperty(target, 'scrollIntoView', scroll);
        click(quote);
        expect(document.activeElement).toBe(target);
        expect(scroll).toHaveBeenCalledWith({ block: 'center', behavior: 'instant' });
      }
    );

    it('offers no reply action when the conversation is blocked', async () => {
      mocks.conversations = [{ ...conversation(), interaction_status: 'blocked_by_you' }];
      const root = mountChat();
      await settle();
      expect(shownMessages(root)).toEqual([original.ciphertext]);
      expect(root.querySelector('button[aria-label="Reply"]')).toBeNull();
      expect(messageInput(root).disabled).toBe(true);
    });

    it('never quotes an unverified original or lets the user reply to its error label', async () => {
      mocks.messages = [original, reply];
      mocks.decryptTextContent.mockImplementation((item: { id: string }) =>
        item.id === original.id
          ? Promise.reject(new Error('Invalid signature'))
          : Promise.resolve({ text: 'I will!', replyToId: original.id })
      );
      const root = mountChat();
      await settle();
      expect(quoteIn(root, reply.id)).toBeNull();
      expect(root.textContent).toContain('Original message unavailable');
      expect(root.textContent).not.toContain(original.ciphertext);
      expect(root.querySelectorAll('ol button[aria-label="Reply"]')).toHaveLength(1);
    });

    it('rejects a reply pointing to a later message in the same conversation', async () => {
      mocks.messages = [
        { ...reply, server_seq: 1 },
        { ...original, server_seq: 2 },
      ];
      const root = mountChat();
      await settle();
      expect(shownMessages(root)).toEqual(['I will!', original.ciphertext]);
      expect(quoteIn(root, reply.id)).toBeNull();
      expect(root.textContent).toContain('Original message unavailable');
    });

    it('loads the preceding page using only a cursor and focuses the recovered original', async () => {
      mocks.messages = [reply];
      respond({ [messagesPath + '?before=2']: () => Promise.resolve({ messages: [original] }) });
      const root = mountChat();
      await settle();
      click(button(loadLabel));
      await settle();
      expect(mocks.apiRequest).toHaveBeenCalledWith(messagesPath + '?before=2', { method: 'GET' });
      expect(quoteIn(root, reply.id)?.textContent).toContain(original.ciphertext);
      expect(document.activeElement?.id).toBe('direct-message-original');
      expect(shownMessages(root)).toEqual([original.ciphertext, 'I will!']);
    });

    it('allows a history retry and stops offering it after an empty page', async () => {
      mocks.messages = [reply];
      const path = messagesPath + '?before=2';
      mocks.failures.set(path, new Error('Offline'));
      const root = mountChat();
      await settle();
      click(button(loadLabel));
      await settle();
      expect(root.textContent).toContain('Could not load earlier messages');
      expect(button(loadLabel).disabled).toBe(false);
      respond({ [path]: () => Promise.resolve({ messages: [] }) });
      click(button(loadLabel));
      await settle();
      expect(button('Original message unavailable').disabled).toBe(true);
      expect(quoteIn(root, reply.id)).toBeNull();
    });

    it('drops stale history after switching away and back without clearing the new request', async () => {
      mocks.conversations = [conversation(), conversation('chat-2', 'friend-2', 'another_friend')];
      mocks.messages = [reply];
      const first = deferred();
      const second = deferred();
      let calls = 0;
      respond({
        [messagesPath + '?before=2']: () => (++calls === 1 ? first.promise : second.promise),
        '/api/chats/chat-2/messages': () => Promise.resolve({ messages: [] }),
      });
      const root = mountChat();
      await settle();
      selectReply(root);
      setMessageValue(messageInput(root), 'Only in chat 1');
      click(button(loadLabel));
      await settle();
      const chats = root.querySelectorAll<HTMLButtonElement>('aside li button');
      click(chats.item(1));
      await settle();
      expect(messageInput(root).value).toBe('');
      expect(root.querySelector(preview)).toBeNull();
      click(chats.item(0));
      await settle();
      expect(messageInput(root).value).toBe('');
      expect(root.querySelector(preview)).toBeNull();
      click(button(loadLabel));
      await settle();
      expect(calls).toBe(2);
      await act(async () => {
        first.resolve({ messages: [{ ...original, ciphertext: 'Stale content' }] });
        await Promise.resolve();
      });
      await settle();
      expect(root.textContent).not.toContain('Stale content');
      expect(button('Loading earlier messages…').disabled).toBe(true);
      await act(async () => {
        second.resolve({ messages: [original] });
        await Promise.resolve();
      });
      await settle();
      expect(quoteIn(root, reply.id)?.textContent).toContain(original.ciphertext);
    });
  });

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

    it('sends a photo reply with an encrypted reference and keeps unsent text', async () => {
      const original = message('original', friend.id, 'Show me?', undefined, 1);
      mocks.messages = [original];
      vi.spyOn(crypto, 'randomUUID').mockReturnValue(imageID);
      mocks.decryptImageMetadata.mockResolvedValue({ ...metadata, replyToId: original.id });
      answerMessagePost({ ...envelope, sender_id: currentUser.id, server_seq: 2 });
      fetchAttachment.mockResolvedValueOnce(
        new Response(JSON.stringify({ blob_url: blobPath }), { status: 201 })
      );
      expectImageDownload();
      const root = mountChat();
      await settle();
      selectReply(root);
      setMessageValue(messageInput(root), 'Send separately');
      await selectImage(root, new File(['image'], 'photo.png', { type: 'image/png' }));
      await settle();
      expect(mocks.createSignedImageMessage).toHaveBeenCalledWith(
        expect.objectContaining({ replyToId: original.id, blobUrl: blobPath })
      );
      expect(mocks.apiRequest).toHaveBeenCalledWith(messagesPath, { body: envelope });
      expect(quoteIn(root, imageID)?.textContent).toContain(original.ciphertext);
      expect(root.querySelector('[aria-label="Reply preview"]')).toBeNull();
      expect(messageInput(root).value).toBe('Send separately');
    });

    it('reuses the decrypted thumbnail when composing and receiving a reply to a photo', async () => {
      mocks.messages = [{ ...envelope, sender_id: friend.id, server_seq: 1 }];
      expectImageDownload();
      const root = mountChat();
      await settle();
      selectReply(root);
      const preview = root.querySelector('[aria-label="Reply preview"]');
      expect(preview?.querySelector('img')?.getAttribute('src')).toBe(objectUrl);
      expect(preview?.textContent).toContain('Photo');
      click(button('Cancel reply'));
      mocks.decryptTextContent.mockResolvedValueOnce({ text: 'Nice!', replyToId: imageID });
      await deliver('chat-1', message('response', currentUser.id, 'opaque', undefined, 2));
      const quote = quoteIn(root, 'response');
      expect(quote?.querySelector('img')?.getAttribute('src')).toBe(objectUrl);
      expect(quote?.querySelector('bdi')?.textContent).toBe(friend.username);
      expect(fetchAttachment).toHaveBeenCalledTimes(1);
      expect(createObjectURL).toHaveBeenCalledTimes(1);
    });

    describe('photo viewer', () => {
      const disconnectObserver = vi.fn();

      beforeEach(() => {
        disconnectObserver.mockClear();
        mocks.messages = [{ ...envelope, sender_id: friend.id, server_seq: 1 }];
        expectImageDownload();
        vi.stubGlobal(
          'ResizeObserver',
          class {
            observe = vi.fn();
            disconnect = disconnectObserver;
          }
        );
        stubProperty(HTMLDialogElement.prototype, 'showModal', function (this: HTMLDialogElement) {
          this.open = true;
        });
        stubProperty(HTMLDialogElement.prototype, 'close', function (this: HTMLDialogElement) {
          this.open = false;
        });
        stubProperty(HTMLElement.prototype, 'setPointerCapture', vi.fn());
      });

      async function openViewer() {
        const root = mountChat();
        await settle();
        const trigger = button('Open photo');
        trigger.focus();
        click(trigger);
        await settle();
        const dialog = root.querySelector<HTMLDialogElement>('dialog[aria-label="Photo viewer"]');
        const image = dialog?.querySelector('img');
        const stage = image?.parentElement;
        if (!dialog || !image || !stage) throw new Error('Photo viewer did not open');
        // jsdom has no layout or hit testing. Model a 500 × 400 viewport.
        stubProperty(stage, 'clientWidth', 500);
        stubProperty(stage, 'clientHeight', 400);
        stubProperty(stage, 'getBoundingClientRect', () => ({
          left: 0,
          top: 0,
          width: 500,
          height: 400,
        }));
        stubProperty(image, 'offsetWidth', 500);
        stubProperty(image, 'offsetHeight', 300);
        stubProperty(document, 'elementFromPoint', () => stage);
        return { root, dialog, image, stage, trigger };
      }

      function pointer(target: Element, type: string, x: number, y: number, id = 1) {
        const event = new MouseEvent(type, {
          bubbles: true,
          cancelable: true,
          clientX: x,
          clientY: y,
          button: 0,
        });
        Object.defineProperty(event, 'pointerId', { value: id });
        act(() => {
          target.dispatchEvent(event);
        });
      }

      it('shows only the photo and controls, blocks Escape and restores focus after ×', async () => {
        const overflow = document.documentElement.style.overflow;
        const { dialog, image, trigger, root } = await openViewer();
        expect(dialog.open).toBe(true);
        expect(image.getAttribute('src')).toBe(objectUrl);
        expect(dialog.querySelectorAll('button')).toHaveLength(3);
        expect(dialog.textContent).not.toContain(friend.username);
        expect(dialog.querySelector('time')).toBeNull();
        expect(document.documentElement.style.overflow).toBe('hidden');
        const cancel = new Event('cancel', { cancelable: true });
        act(() => {
          dialog.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
          dialog.dispatchEvent(cancel);
        });
        expect(cancel.defaultPrevented).toBe(true);
        expect(dialog.open).toBe(true);
        click(button('Close photo'));
        await settle();
        expect(root.querySelector('dialog[aria-label="Photo viewer"]')).toBeNull();
        expect(document.activeElement).toBe(trigger);
        expect(document.documentElement.style.overflow).toBe(overflow);
        expect(disconnectObserver).toHaveBeenCalled();
        expect(fetchAttachment).toHaveBeenCalledTimes(1);
        expect(revokeObjectURL).not.toHaveBeenCalled();
      });

      it('clamps zoom and pan, then recenters at fit', async () => {
        const { image, stage } = await openViewer();
        const zoomIn = button('Zoom in');
        const zoomOut = button('Zoom out');
        expect(zoomOut.disabled).toBe(true);
        click(zoomIn);
        expect(image.style.transform).toContain('scale(1.5)');
        pointer(image, 'pointerdown', 250, 200);
        pointer(stage, 'pointermove', 900, 850);
        pointer(stage, 'pointerup', 900, 850);
        expect(image.style.transform).toMatch(/translate3d\(125px,\s*25px,\s*0(?:px)?\)/);
        click(zoomOut);
        expect(image.style.transform).toMatch(/translate3d\(0px,\s*0px,\s*0(?:px)?\)\s*scale\(1\)/);
        for (let i = 0; i < 5; i++) click(zoomIn);
        expect(image.style.transform).toContain('scale(6)');
        expect(zoomIn.disabled).toBe(true);
      });

      it('supports pinch and wheel zoom without closing when a gesture ends', async () => {
        const { image, stage, dialog } = await openViewer();
        pointer(image, 'pointerdown', 200, 200, 1);
        pointer(image, 'pointerdown', 300, 200, 2);
        pointer(stage, 'pointermove', 400, 200, 2);
        pointer(stage, 'pointerup', 400, 200, 2);
        pointer(stage, 'pointerup', 200, 200, 1);
        expect(image.style.transform).toContain('scale(2)');
        const wheel = new WheelEvent('wheel', {
          bubbles: true,
          cancelable: true,
          clientX: 250,
          clientY: 200,
          deltaY: 300,
        });
        act(() => {
          stage.dispatchEvent(wheel);
        });
        expect(wheel.defaultPrevented).toBe(true);
        expect(image.style.transform).toContain('scale(1)');
        expect(dialog.open).toBe(true);
      });

      it('dismisses on a backdrop tap, never on a photo tap, cancellation or drag', async () => {
        const { image, stage, dialog, root } = await openViewer();
        pointer(image, 'pointerdown', 250, 200);
        pointer(stage, 'pointerup', 250, 200);
        expect(dialog.open).toBe(true);
        pointer(stage, 'pointerdown', 10, 10);
        pointer(stage, 'pointercancel', 10, 10);
        expect(dialog.open).toBe(true);
        pointer(stage, 'pointerdown', 10, 10);
        pointer(stage, 'pointermove', 90, 10);
        pointer(stage, 'pointerup', 10, 10);
        expect(dialog.open).toBe(true);
        pointer(stage, 'pointerdown', 10, 10);
        pointer(stage, 'pointerup', 10, 10);
        await settle();
        expect(root.querySelector('dialog[aria-label="Photo viewer"]')).toBeNull();
      });
    });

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
    mocks.decryptTextContent.mockRejectedValueOnce(new Error('bad signature'));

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
    mocks.decryptTextContent.mockReturnValue(decryption.promise);
    const handlers = realtime();
    await reconnect();
    await deliver('chat-1', message('message-1', friend.id, 'Late'));

    cleanup(root);
    container = undefined;
    await act(async () => {
      list.resolve({ conversations: [] });
      decryption.resolve({ text: 'Late' });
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
          updated_by: currentUser.id,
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
        former_members: [] as (typeof member)[],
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

    describe('group photos', () => {
      const room = 'group-1';
      const path = '/api/groups/group-1/messages';
      const id = '45b32770-ac7e-41e5-bf3d-b7f6d2e31cf4';
      const target = '0d2df5f0-bf95-4c8f-b011-4544c0bbdcbb';
      const photo = { ...message(id, friend.id, 'signed-metadata', undefined, 2), type: 'image' };
      const metadata = { blobUrl: path + '?image=' + id, mimeType: 'image/png', fileNonce: 'iv' };
      const download = vi.fn<typeof fetch>();
      const revoke = vi.fn();
      const encrypted = new Uint8Array(24).fill(255);
      const selector = 'ol[aria-label="Group messages"] button[aria-label="Open photo"] img';

      beforeEach(() => {
        mocks.conversations = [groupItem()];
        groupDetails[room] = groupDetail(room, 'Book club');
        mocks.encryptImageBytes.mockReset().mockResolvedValue({
          encryptedBytes: encrypted,
          fileNonce: 'iv',
        });
        mocks.createSignedImageMessage.mockReset().mockResolvedValue(photo);
        mocks.decryptImageMetadata.mockReset().mockResolvedValue(metadata);
        mocks.decryptImageBytes.mockReset().mockResolvedValue(new Blob(['picture']));
        download.mockReset().mockImplementation(() => Promise.resolve(new Response(encrypted)));
        revoke.mockClear();
        vi.stubGlobal('fetch', download);
        stubProperty(
          URL,
          'createObjectURL',
          vi.fn(() => 'blob:group-photo')
        );
        stubProperty(URL, 'revokeObjectURL', revoke);
      });

      async function openPhotos() {
        const root = mountChat();
        await settle();
        await settle();
        return root;
      }

      async function choose(root: HTMLElement, file: File) {
        const input = root.querySelector<HTMLInputElement>('input[type="file"]')!;
        Object.defineProperty(input, 'files', { configurable: true, value: [file] });
        act(() => {
          input.dispatchEvent(new Event('change', { bubbles: true }));
        });
        await settle();
        await settle();
      }

      it.each(['history', 'realtime'] as const)(
        'loads verified group photos from %s',
        async (source) => {
          if (source === 'history') {
            mocks.conversations = [groupItem(room, 'Book club', photo)];
            groupMessages = [photo];
          }
          const root = await openPhotos();
          if (source === 'realtime') await deliver(room, photo);
          await deliver(room, photo);
          await settle();
          expect(mocks.decryptImageMetadata).toHaveBeenCalledWith(
            photo,
            room,
            expect.any(Uint8Array),
            friend.signing_public_key
          );
          expect(download).toHaveBeenCalledTimes(1);
          expect(download).toHaveBeenCalledWith(
            API_ORIGIN + metadata.blobUrl,
            expect.objectContaining({
              credentials: 'include',
              cache: 'no-store',
              redirect: 'error',
            })
          );
          expect(root.querySelector(selector)?.getAttribute('src')).toBe('blob:group-photo');
          expect(root.querySelector('aside')?.textContent).toContain('Sent a photo');
          selectReply(root);
          expect(root.querySelector('[aria-label="Reply preview"] img')?.getAttribute('src')).toBe(
            'blob:group-photo'
          );
          cleanup(root);
          container = undefined;
          expect(revoke).toHaveBeenCalledWith('blob:group-photo');
        }
      );

      it('sends an encrypted photo reply and preserves the text draft', async () => {
        const file = new File(['secret photo'], 'private.png', { type: 'image/png' });
        groupMessages = [message(target, friend.id, 'Show me?', undefined, 1)];
        mocks.decryptImageMetadata.mockResolvedValue({ ...metadata, replyToId: target });
        vi.spyOn(crypto, 'randomUUID').mockReturnValue(id);
        const previous = mocks.apiRequest.getMockImplementation()!;
        mocks.apiRequest.mockImplementation((url: string, opts?: { body?: unknown }) =>
          url === path + '?image=1' && opts?.body
            ? Promise.resolve({ ...photo, sender_id: self.id })
            : (previous(url, opts) as Promise<unknown>)
        );
        const root = await openPhotos();
        selectReply(root);
        setMessageValue(messageInput(root), 'Send separately');
        await choose(root, file);
        expect(mocks.encryptImageBytes).toHaveBeenCalledWith(
          file,
          room,
          1,
          id,
          self.id,
          expect.any(Uint8Array)
        );
        expect(mocks.createSignedImageMessage).toHaveBeenCalledWith(
          expect.objectContaining({ replyToId: target, blobUrl: metadata.blobUrl })
        );
        expect(mocks.apiRequest).toHaveBeenCalledWith(path + '?image=1', {
          body: {
            id,
            epoch: 1,
            ciphertext: photo.ciphertext,
            type: 'image',
            nonce: photo.nonce,
            signature: photo.signature,
            client_timestamp: photo.client_timestamp,
            encrypted_image: '/'.repeat(32),
          },
        });
        expect(messageInput(root).value).toBe('Send separately');
        expect(root.querySelector('[aria-label="Reply preview"]')).toBeNull();
        expect(root.querySelector('#group-message-' + id)?.textContent).toContain('Show me?');
        expect(root.querySelector(selector)).not.toBeNull();
      });

      it('does not fetch unverified metadata or a link outside the group', async () => {
        groupMessages = [photo, { ...photo, id: target, server_seq: 3 }];
        mocks.decryptImageMetadata
          .mockRejectedValueOnce(new Error('Invalid signature'))
          .mockResolvedValue({ ...metadata, blobUrl: '/api/groups/other/messages?image=' + id });
        const root = await openPhotos();
        expect(download).not.toHaveBeenCalled();
        expect(root.textContent).toContain('Unable to verify or decrypt this image');
        expect(root.querySelector('ol button[aria-label="Reply"]')).toBeNull();
      });

      it('distinguishes a missing image from a decryption error', async () => {
        groupMessages = [photo];
        download.mockResolvedValueOnce(new Response(null, { status: 404 }));
        const root = await openPhotos();
        expect(root.textContent).toContain('This image is unavailable on the server.');
        expect(mocks.decryptImageBytes).not.toHaveBeenCalled();
      });

      it('does not send an empty, oversized or non-image file', async () => {
        const root = await openPhotos();
        await choose(root, new File([], 'empty.png', { type: 'image/png' }));
        await choose(root, new File([new Uint8Array(5242881)], 'big.png', { type: 'image/png' }));
        await choose(root, new File(['content'], 'file.txt', { type: 'text/plain' }));
        expect(mocks.encryptImageBytes).not.toHaveBeenCalled();
        expect(mocks.createSignedImageMessage).not.toHaveBeenCalled();
      });
    });

    describe('group replies', () => {
      const room = 'group-1';
      const path = '/api/groups/group-1/messages';
      const originalId = 'c78b4b1a-6920-412f-b985-b34dd07ac9df';
      const replyId = '61f83b80-78a2-4252-998b-ac616bca1741';
      const third = {
        ...member,
        id: 'friend-2',
        username: 'zoe',
        public_key: 'zoe-public',
        signing_public_key: 'zoe-signing',
      };
      const original = message(originalId, third.id, 'first-ciphertext', undefined, 1);
      const response = message(replyId, friend.id, 'reply-ciphertext', undefined, 2);
      const quoteSelector =
        'ol[aria-label="Group messages"] button[title="Go to original message"]';

      beforeEach(() => {
        mocks.conversations = [groupItem()];
        groupDetails[room] = groupDetail(room, 'Book club', [self, member, third]);
        groupMessages = [original];
        mocks.decryptTextContent.mockImplementation((item: { ciphertext: string }) => {
          if (item.ciphertext === 'first-ciphertext')
            return Promise.resolve({ text: 'Which day?' });
          if (item.ciphertext === 'reply-ciphertext') {
            return Promise.resolve({ text: 'Friday', replyToId: originalId });
          }
          return Promise.resolve({ text: item.ciphertext });
        });
        vi.stubGlobal(
          'matchMedia',
          vi.fn(() => ({ matches: true }))
        );
        stubProperty(HTMLElement.prototype, 'animate', vi.fn());
      });

      async function openThread() {
        const root = mountChat();
        await settle();
        await settle();
        expect(root.querySelector('ol[aria-label="Group messages"]')).not.toBeNull();
        return root;
      }

      it('encrypts the group reference without putting the quote or target in the POST', async () => {
        const envelope = {
          id: replyId,
          type: 'text',
          epoch: 1,
          ciphertext: 'reply-ciphertext',
          signature: 'signature',
          nonce: 'nonce',
          client_timestamp: response.client_timestamp,
        };
        vi.spyOn(crypto, 'randomUUID').mockReturnValue(replyId);
        mocks.encryptTextMessage.mockResolvedValue(envelope);
        const base = mocks.apiRequest.getMockImplementation()!;
        mocks.apiRequest.mockImplementation((url: string, opts?: { body?: unknown }) =>
          url === path && opts?.body
            ? Promise.resolve({ ...response, sender_id: self.id })
            : (base(url, opts) as Promise<unknown>)
        );
        const root = await openThread();
        selectReply(root);
        const input = messageInput(root);
        expect(document.activeElement).toBe(input);
        expect(root.querySelector('[aria-label="Reply preview"]')?.textContent).toContain('zoe');
        setMessageValue(input, 'Friday');
        await submit(input.form!);
        await settle();
        expect(mocks.encryptTextMessage).toHaveBeenCalledWith(
          'Friday',
          room,
          1,
          replyId,
          self.id,
          expect.any(Uint8Array),
          expect.any(Uint8Array),
          originalId
        );
        expect(mocks.apiRequest).toHaveBeenCalledWith(path, { body: envelope });
        expect(root.querySelector(quoteSelector)?.textContent).toContain('Which day?');
        expect(root.querySelector('[aria-label="Reply preview"]')).toBeNull();
        expect(input.value).toBe('');
      });

      it.each(['history', 'realtime'] as const)(
        'uses the original author and jumps to their message for a %s reply',
        async (source) => {
          if (source === 'history') groupMessages.push(response);
          const root = await openThread();
          if (source === 'realtime') {
            await deliver(room, response);
            await deliver(room, response);
          }
          const quotes = root.querySelectorAll<HTMLButtonElement>(quoteSelector);
          expect(quotes).toHaveLength(1);
          const quote = quotes.item(0);
          expect(quote.textContent).toContain(third.username);
          expect(quote.textContent).toContain('Which day?');
          expect(quote.textContent).not.toContain(friend.username);
          click(quote);
          expect(document.activeElement?.textContent).toContain('Which day?');
          expect(document.activeElement?.textContent).not.toContain('Friday');
        }
      );

      it('cancels the quote without deleting the draft', async () => {
        const root = await openThread();
        const input = messageInput(root);
        setMessageValue(input, 'Unsure yet');
        selectReply(root);
        click(button('Cancel reply'));
        expect(input.value).toBe('Unsure yet');
        expect(root.querySelector('[aria-label="Reply preview"]')).toBeNull();
        expect(mocks.encryptTextMessage).not.toHaveBeenCalled();
      });

      it('preserves both draft and quote on a failed send', async () => {
        const root = await openThread();
        selectReply(root);
        const input = messageInput(root);
        setMessageValue(input, 'Friday');
        respond({ [path]: () => Promise.reject(new Error('Offline')) });
        await submit(input.form!);
        await settle();
        expect(input.value).toBe('Friday');
        expect(root.querySelector('[aria-label="Reply preview"]')?.textContent).toContain(
          'Which day?'
        );
      });

      it('verifies a former member’s original with their signing key', async () => {
        groupDetails[room] = { ...groupDetail(room, 'Book club'), former_members: [third] };
        groupMessages.push(response);
        const root = await openThread();
        expect(root.querySelector(quoteSelector)?.textContent).toContain(third.username);
        expect(mocks.decryptTextContent).toHaveBeenCalledWith(
          expect.objectContaining({ id: originalId }),
          room,
          expect.any(Uint8Array),
          third.signing_public_key
        );
      });

      it('shows You on a quote of the viewer and only the reply body in the sidebar', async () => {
        groupMessages = [{ ...original, sender_id: self.id }];
        const root = await openThread();
        await deliver(room, response);
        const quote = root.querySelector(quoteSelector);
        expect(quote?.textContent).toContain('You');
        expect(quote?.textContent).toContain('Which day?');
        const sidebar = root.querySelector('aside')?.textContent;
        expect(sidebar).toContain('Friday');
        expect(sidebar).not.toContain('Which day?');
        expect(sidebar).not.toContain(originalId);
      });

      it('rejects a quote pointing forward in the same group', async () => {
        groupMessages = [response, { ...original, server_seq: 3 }];
        const root = await openThread();
        expect(root.querySelector(quoteSelector)).toBeNull();
        expect(root.textContent).toContain('Original message unavailable');
      });

      it('does not trust an unreadable original', async () => {
        groupMessages.push(response);
        mocks.decryptTextContent.mockImplementation((item: { id: string }) =>
          item.id === originalId
            ? Promise.reject(new Error('Bad signature'))
            : Promise.resolve({ text: 'Friday', replyToId: originalId })
        );
        const root = await openThread();
        expect(root.querySelector(quoteSelector)).toBeNull();
        expect(root.textContent).toContain('Original message unavailable');
        expect(root.querySelectorAll('ol button[aria-label="Reply"]')).toHaveLength(1);
      });

      it('never offers replies while a group member has unaccepted keys', async () => {
        mocks.loadContactKeys.mockResolvedValue({
          [third.id]: { public_key: 'old', signing_public_key: 'old-signing', verified: true },
        });
        const root = await openThread();
        expect(messageInput(root).disabled).toBe(true);
        expect(root.querySelector('ol button[aria-label="Reply"]')).toBeNull();
      });

      it('checks both authors when the group key changed between the two messages', async () => {
        mocks.conversations = [{ ...groupItem(), current_epoch: 2 }];
        groupDetails[room] = { ...groupDetails[room], current_epoch: 2 };
        groupMessages = [original, { ...response, epoch: 2 }];
        respond({
          [`/api/groups/${room}/key?epoch=2`]: () =>
            Promise.resolve({ epoch: 2, wrapped_key: 'new-key' }),
        });

        const root = await openThread();
        expect(root.querySelector(quoteSelector)?.textContent).toContain(third.username);
        expect(mocks.decryptTextContent).toHaveBeenCalledWith(
          expect.objectContaining({ id: originalId, epoch: 1 }),
          room,
          expect.any(Uint8Array),
          third.signing_public_key
        );
        expect(mocks.decryptTextContent).toHaveBeenCalledWith(
          expect.objectContaining({ id: replyId, epoch: 2 }),
          room,
          expect.any(Uint8Array),
          friend.signing_public_key
        );
      });

      it('does not request a pre-join key or show a quote from before the viewer joined', async () => {
        mocks.conversations = [{ ...groupItem(), current_epoch: 2 }];
        groupDetails[room] = {
          ...groupDetail(room, 'Book club', [{ ...self, joined_epoch: 2 }, member, third]),
          info: { ...groupItem().info, epoch: 2 },
          current_epoch: 2,
          joined_epoch: 2,
        };
        groupMessages = [original, { ...response, epoch: 2 }];
        respond({
          [`/api/groups/${room}/key?epoch=2`]: () =>
            Promise.resolve({ epoch: 2, wrapped_key: 'new-key' }),
          [path + '?before=2']: () => Promise.resolve({ messages: [] }),
        });
        const root = await openThread();
        expect(root.querySelector('ol')?.textContent).toContain('Friday');
        expect(root.querySelector(quoteSelector)).toBeNull();
        expect(root.textContent).not.toContain('Which day?');
        expect(root.textContent).toContain('Original message unavailable');
        expect(mocks.decryptTextContent).not.toHaveBeenCalledWith(
          expect.objectContaining({ id: originalId }),
          room,
          expect.anything(),
          expect.anything()
        );
        expect(
          mocks.apiRequest.mock.calls.some(([url]) => url === '/api/groups/group-1/key?epoch=1')
        ).toBe(false);
      });

      it('paginates by sequence and resolves the original from group history', async () => {
        groupMessages = [
          response,
          ...Array.from({ length: 49 }, (_, i) =>
            message(`other-${i}`, friend.id, 'Later', undefined, i + 3)
          ),
        ];
        respond({ [path + '?before=2']: () => Promise.resolve({ messages: [original] }) });
        const root = await openThread();
        click(button('Load earlier messages to see quote'));
        await settle();
        await settle();
        expect(mocks.apiRequest).toHaveBeenCalledWith(path + '?before=2', { method: 'GET' });
        expect(root.querySelector(quoteSelector)?.textContent).toContain('Which day?');
        expect(document.activeElement?.textContent).toContain('Which day?');
      });

      it('clears the pending reply when opening a different group', async () => {
        mocks.conversations.push(groupItem('group-2', 'Other room'));
        groupDetails['group-2'] = groupDetail('group-2', 'Other room');
        const root = await openThread();
        selectReply(root);
        setMessageValue(messageInput(root), 'First group only');
        groupMessages = [];
        click(root.querySelectorAll<HTMLButtonElement>('aside li button').item(1));
        await settle();
        await settle();
        expect(root.querySelector('h2')?.textContent).toBe('Other room');
        expect(root.querySelector('[aria-label="Reply preview"]')).toBeNull();
        expect(messageInput(root).value).toBe('');
      });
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
        expect.any(Uint8Array),
        undefined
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
