// @vitest-environment jsdom

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { ApiError } from '../lib/api';
import { cleanup, click, render, setInputValue, settle } from '../../test/test-utils';
import Friends from './friends';

const mocks = vi.hoisted(() => ({
  apiRequest: vi.fn(),
  navigate: vi.fn(),
  clearActivePrivateKeys: vi.fn(),
  confirm: vi.fn(),
}));

vi.mock('../lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../lib/api')>();
  return { ...actual, apiRequest: mocks.apiRequest };
});

vi.mock('../lib/crypto-session', () => ({
  clearActivePrivateKeys: mocks.clearActivePrivateKeys,
}));

vi.mock('~/components/auth-layout', () => ({
  ShieldIcon: () => null,
}));

vi.mock('~/components/sidebar', () => ({
  Sidebar: () => null,
}));

vi.mock('~/components/user-search', () => ({
  UserSearch: () => null,
}));

vi.mock('react-router', () => ({
  useNavigate: () => mocks.navigate,
}));

const friends = [
  {
    id: 'friend-1',
    username: 'maya_chen',
    public_key: 'maya-public-key',
    signing_public_key: 'maya-signing-key',
    since: '2026-10-24T12:00:00.000Z',
  },
  {
    id: 'friend-2',
    username: 'noah_williams',
    public_key: 'noah-public-key',
    signing_public_key: 'noah-signing-key',
    since: '2026-10-25T12:00:00.000Z',
  },
];

const blockedUsers = [
  { id: 'blocked-1', username: 'blocked_user', blocked_at: '2026-10-26T12:00:00.000Z' },
];

describe('Friends', () => {
  let container: HTMLElement | undefined;

  beforeEach(() => {
    mocks.apiRequest.mockReset().mockImplementation((path: string) => {
      if (path === '/api/auth/me') {
        return Promise.resolve({ id: 'user-1', username: 'test_user', email: 'test@example.com' });
      }
      if (path === '/api/friends') return Promise.resolve({ friends });
      if (path === '/api/friends/requests') return Promise.resolve({ requests: [] });
      if (path === '/api/blocks') return Promise.resolve({ blocked_users: blockedUsers });
      return Promise.resolve(undefined);
    });
    mocks.navigate.mockReset();
    mocks.clearActivePrivateKeys.mockReset();
    mocks.confirm.mockReset().mockReturnValue(true);
    vi.stubGlobal('confirm', mocks.confirm);
  });

  afterEach(() => {
    if (container) cleanup(container);
    container = undefined;
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  function button(label: string): HTMLButtonElement {
    const match = [...(container?.querySelectorAll('button') ?? [])].find(
      (item) => item.textContent?.trim() === label || item.getAttribute('aria-label') === label
    );
    if (!(match instanceof HTMLButtonElement)) throw new Error(`Missing button: ${label}`);
    return match;
  }

  async function mountFriends() {
    container = render(<Friends />).container;
    await settle();
    return container;
  }

  it('displays the friends and filters them by username', async () => {
    const root = await mountFriends();
    expect(root.textContent).toContain('maya_chen');
    expect(root.textContent).toContain('noah_williams');
    expect(root.textContent).toContain('Friends since');
    expect(root.textContent).not.toContain('Online');

    const search = root.querySelector<HTMLInputElement>('input[placeholder="Find a friend"]');
    if (!search) throw new Error('Missing friends search input');
    setInputValue(search, 'maya');
    expect(root.textContent).toContain('maya_chen');
    expect(root.textContent).not.toContain('noah_williams');

    setInputValue(search, 'not-a-friend');
    expect(root.textContent).toContain('No friends match your search.');
  });

  it('removes a friend after confirmation and preserves the conversation history', async () => {
    const root = await mountFriends();
    click(button('Remove @maya_chen'));
    await settle();

    expect(mocks.confirm).toHaveBeenCalledWith(
      'Remove @maya_chen from your friends? Your chat history will remain.'
    );
    expect(mocks.apiRequest).toHaveBeenCalledWith('/api/friends/friend-1', {
      method: 'DELETE',
    });
    expect(root.querySelector('tbody')?.textContent).not.toContain('maya_chen');
    expect(root.textContent).toContain('@maya_chen was removed from your friends.');
    expect(mocks.navigate).not.toHaveBeenCalled();
  });

  it('does not remove a friend when confirmation is cancelled', async () => {
    mocks.confirm.mockReturnValue(false);
    const root = await mountFriends();
    click(button('Remove @maya_chen'));
    await settle();

    expect(mocks.apiRequest).not.toHaveBeenCalledWith('/api/friends/friend-1', {
      method: 'DELETE',
    });
    expect(root.textContent).toContain('maya_chen');
  });

  it('keeps the friend visible and shows an error when removal fails', async () => {
    mocks.apiRequest.mockImplementation((path: string) => {
      if (path === '/api/auth/me') {
        return Promise.resolve({ id: 'user-1', username: 'test_user', email: 'test@example.com' });
      }
      if (path === '/api/friends') return Promise.resolve({ friends });
      if (path === '/api/friends/requests') return Promise.resolve({ requests: [] });
      if (path === '/api/blocks') return Promise.resolve({ blocked_users: blockedUsers });
      if (path === '/api/friends/friend-1') return Promise.reject(new Error('Request failed.'));
      return Promise.resolve(undefined);
    });
    const root = await mountFriends();
    click(button('Remove @maya_chen'));
    await settle();

    expect(root.textContent).toContain('maya_chen');
    expect(root.textContent).toContain('Request failed.');
    expect(root.querySelector('[role="alert"]')).not.toBeNull();
  });

  it('clears local keys and redirects when the session expires during removal', async () => {
    mocks.apiRequest.mockImplementation((path: string) => {
      if (path === '/api/auth/me') {
        return Promise.resolve({ id: 'user-1', username: 'test_user', email: 'test@example.com' });
      }
      if (path === '/api/friends') return Promise.resolve({ friends });
      if (path === '/api/friends/requests') return Promise.resolve({ requests: [] });
      if (path === '/api/blocks') return Promise.resolve({ blocked_users: blockedUsers });
      if (path === '/api/friends/friend-1') {
        return Promise.reject(new ApiError('unauthorized', 401));
      }
      return Promise.resolve(undefined);
    });
    await mountFriends();
    click(button('Remove @maya_chen'));
    await settle();

    expect(mocks.clearActivePrivateKeys).toHaveBeenCalled();
    expect(mocks.navigate).toHaveBeenCalledWith('/login', { replace: true });
  });

  it('explains and confirms blocking a friend, then removes the friendship', async () => {
    const root = await mountFriends();
    click(button('Block @maya_chen'));

    const dialog = root.querySelector('[role="dialog"]');
    expect(dialog?.textContent).toContain('They will not be able to message you');
    expect(dialog?.textContent).toContain('send you friend requests');
    expect(dialog?.textContent).toContain('You will not be able to message them');
    expect(dialog?.textContent).toContain('removed from your friend list');

    click(button('Cancel'));
    expect(root.querySelector('[role="dialog"]')).toBeNull();
    expect(mocks.apiRequest).not.toHaveBeenCalledWith(
      '/api/users/friend-1/block',
      expect.anything()
    );

    click(button('Block @maya_chen'));
    mocks.apiRequest.mockResolvedValueOnce(undefined);
    click(button('Block user'));
    await settle();

    expect(mocks.apiRequest).toHaveBeenCalledWith('/api/users/friend-1/block');
    expect(root.querySelector('tbody')?.textContent).not.toContain('maya_chen');
    expect(root.textContent).toContain('@maya_chen was blocked.');
  });

  it('lists and unblocks users without restoring friendship', async () => {
    const root = await mountFriends();
    click(button('Blocked users'));
    expect(root.textContent).toContain('@blocked_user');

    mocks.apiRequest.mockResolvedValueOnce(undefined);
    click(button('Unblock'));
    await settle();

    expect(mocks.apiRequest).toHaveBeenCalledWith('/api/blocks/blocked-1', {
      method: 'DELETE',
    });
    expect(root.textContent).toContain(
      '@blocked_user was unblocked. You are not friends again automatically.'
    );
    expect(root.textContent).toContain('You have not blocked anyone.');
  });

  it('keeps the confirmation open and reports a failed block request', async () => {
    const root = await mountFriends();
    click(button('Block @maya_chen'));
    mocks.apiRequest.mockRejectedValueOnce(new Error('Could not reach server.'));
    click(button('Block user'));
    await settle();

    expect(root.querySelector('[role="dialog"]')).not.toBeNull();
    expect(root.querySelector('[role="alert"]')?.textContent).toContain('Could not reach server.');
    expect(root.textContent).toContain('maya_chen');
  });
});
