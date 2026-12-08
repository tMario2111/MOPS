// @vitest-environment jsdom

import { act } from 'react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { cleanup, click, render, setInputValue, settle } from '../../test/test-utils';
import { UserSearch } from './user-search';

const mocks = vi.hoisted(() => ({
  apiRequest: vi.fn(),
  navigate: vi.fn(),
  clearActivePrivateKeys: vi.fn(),
}));

vi.mock('../lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../lib/api')>();
  return { ...actual, apiRequest: mocks.apiRequest };
});

vi.mock('../lib/crypto-session', () => ({
  clearActivePrivateKeys: mocks.clearActivePrivateKeys,
}));

vi.mock('react-router', () => ({
  useNavigate: () => mocks.navigate,
}));

describe('UserSearch', () => {
  let container: HTMLElement | undefined;

  afterEach(() => {
    if (container) cleanup(container);
    container = undefined;
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  it('calls the block action for a search result', async () => {
    vi.useFakeTimers();
    const user = { id: 'user-2', username: 'other_user' };
    const onBlock = vi.fn();
    const onSelect = vi.fn();
    mocks.apiRequest.mockReset().mockResolvedValue({ users: [user] });
    const result = render(
      <UserSearch inputId="user-search" onBlock={onBlock} onSelect={onSelect} />
    );
    container = result.container;

    const input = container.querySelector<HTMLInputElement>('#user-search');
    if (!input) throw new Error('Missing user search input');
    setInputValue(input, 'other');
    await act(async () => {
      await vi.advanceTimersByTimeAsync(300);
    });
    await settle();

    expect(mocks.apiRequest).toHaveBeenCalledWith('/api/users/search?q=other', {
      method: 'GET',
    });
    const blockButton = container.querySelector<HTMLButtonElement>(
      '[aria-label="Block @other_user"]'
    );
    if (!blockButton) throw new Error('Missing block action');
    click(blockButton);

    expect(onBlock).toHaveBeenCalledWith(user);
    expect(onSelect).not.toHaveBeenCalled();

    const selectButton = container.querySelector<HTMLButtonElement>('li button:not([aria-label])');
    if (!selectButton) throw new Error('Missing user selection action');
    click(selectButton);
    expect(onSelect).toHaveBeenCalledWith(user);
  });

  it('searches by exact email and explains when nobody is found', async () => {
    vi.useFakeTimers();
    mocks.apiRequest.mockReset().mockResolvedValue({ users: [] });
    const result = render(<UserSearch inputId="user-search" />);
    container = result.container;

    const input = container.querySelector<HTMLInputElement>('#user-search');
    if (!input) throw new Error('Missing user search input');
    expect(input.maxLength).toBe(254);
    setInputValue(input, ' Dave@Example.test ');
    await act(async () => {
      await vi.advanceTimersByTimeAsync(300);
    });
    await settle();

    expect(mocks.apiRequest).toHaveBeenCalledWith('/api/users/search?q=dave%40example.test', {
      method: 'GET',
    });
    expect(container.textContent).toContain('People choose whether others can find them by email.');
  });
});
