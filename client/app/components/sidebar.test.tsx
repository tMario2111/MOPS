// @vitest-environment jsdom

import { MemoryRouter, Route, Routes } from 'react-router';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { ApiError } from '../lib/api';
import { cleanup, click, render, settle } from '../../test/test-utils';
import { Sidebar } from './sidebar';

const mocks = vi.hoisted(() => ({
  apiRequest: vi.fn(),
  clearActivePrivateKeys: vi.fn(),
}));

vi.mock('../lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../lib/api')>();
  return { ...actual, apiRequest: mocks.apiRequest };
});

vi.mock('../lib/crypto-session', () => ({
  clearActivePrivateKeys: mocks.clearActivePrivateKeys,
}));

describe('Sidebar', () => {
  let container: HTMLElement | undefined;

  beforeEach(() => {
    mocks.apiRequest.mockReset();
    mocks.clearActivePrivateKeys.mockReset();
  });

  afterEach(() => {
    if (container) cleanup(container);
    container = undefined;
  });

  function mountSidebar(
    path = '/friends',
    currentUser: { username: string } | null = { username: 'test_user' },
    responsive = false
  ) {
    container = render(
      <MemoryRouter initialEntries={[path]}>
        <Routes>
          <Route path="/login" element={<h1>Login</h1>} />
          <Route path="*" element={<Sidebar currentUser={currentUser} responsive={responsive} />} />
        </Routes>
      </MemoryRouter>
    ).container;
    return container;
  }

  function button(label: string): HTMLButtonElement {
    const match = [...(container?.querySelectorAll('button') ?? [])].find(
      (item) => item.textContent?.trim() === label || item.getAttribute('aria-label') === label
    );
    if (!(match instanceof HTMLButtonElement)) throw new Error(`Missing button: ${label}`);
    return match;
  }

  function link(label: string): HTMLAnchorElement {
    const match = [...(container?.querySelectorAll('nav a') ?? [])].find(
      (item) => item.textContent?.trim() === label
    );
    if (!(match instanceof HTMLAnchorElement)) throw new Error(`Missing link: ${label}`);
    return match;
  }

  it('opens account settings from the Settings entry', async () => {
    mountSidebar();
    expect(link('Friends').getAttribute('aria-current')).toBe('page');
    const settings = link('Settings');
    expect(settings.getAttribute('href')).toBe('/account');

    click(settings);
    await settle();

    expect(link('Settings').getAttribute('aria-current')).toBe('page');
    expect(link('Friends').getAttribute('aria-current')).toBeNull();
  });

  it('highlights Settings while on the account page', () => {
    mountSidebar('/account');
    expect(link('Settings').classList.contains('bg-accent-soft')).toBe(true);
    expect(link('Friends').classList.contains('bg-accent-soft')).toBe(false);
  });

  it('shows the same links and active page in both responsive navigation bars', () => {
    const root = mountSidebar('/chats', null, true);
    const menus = root.querySelectorAll('nav[aria-label="Main"]');
    expect(menus).toHaveLength(2);

    for (const menu of menus) {
      const links = [...menu.querySelectorAll('a')];
      expect(links.map((item) => item.getAttribute('href'))).toEqual([
        '/chats',
        '/friends',
        '/account',
      ]);
      const active = links.filter((item) => item.getAttribute('aria-current') === 'page');
      expect(active.map((item) => item.textContent?.trim())).toEqual(['Chats']);
    }
  });

  it('shows the user initials and logs out from the account menu', async () => {
    const root = mountSidebar();
    expect(root.textContent).toContain('TE');

    click(button('Account options'));
    mocks.apiRequest.mockResolvedValueOnce(undefined);
    click(button('Log out'));
    await settle();

    expect(mocks.apiRequest).toHaveBeenCalledWith('/api/auth/logout');
    expect(mocks.clearActivePrivateKeys).toHaveBeenCalledTimes(1);
    expect(root.querySelector('h1')?.textContent).toBe('Login');
  });

  it('treats an expired session during logout as logged out', async () => {
    const root = mountSidebar('/friends', null);
    click(button('Account options'));
    mocks.apiRequest.mockRejectedValueOnce(new ApiError('unauthorized', 401));
    click(button('Log out'));
    await settle();

    expect(mocks.clearActivePrivateKeys).toHaveBeenCalledTimes(1);
    expect(root.querySelector('h1')?.textContent).toBe('Login');
  });

  it('closes the menu when logout fails', async () => {
    const root = mountSidebar();
    click(button('Account options'));
    mocks.apiRequest.mockRejectedValueOnce(new Error('Network unavailable'));
    click(button('Log out'));
    await settle();

    expect(mocks.clearActivePrivateKeys).not.toHaveBeenCalled();
    expect(link('Friends').getAttribute('aria-current')).toBe('page');
    expect(button('Account options').getAttribute('aria-expanded')).toBe('false');
    expect(root.textContent).not.toContain('Log out');
    expect(root.querySelector('[role="alert"]')?.textContent).toContain('Could not log out.');
  });
});
