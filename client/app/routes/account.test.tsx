// @vitest-environment jsdom

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { ApiError } from '../lib/api';
import { IncorrectPasswordError } from '../lib/password-change';
import { cleanup, click, render, setInputValue, settle, submit } from '../../test/test-utils';
import Account, { meta } from './account';

const {
  apiRequestMock,
  navigateMock,
  changePasswordMock,
  isPasswordBlockedMock,
  deleteAccountMock,
} = vi.hoisted(() => ({
  apiRequestMock: vi.fn(),
  navigateMock: vi.fn(),
  changePasswordMock: vi.fn(),
  isPasswordBlockedMock: vi.fn(),
  deleteAccountMock: vi.fn(),
}));

vi.mock('../lib/account-deletion', () => ({ deleteAccount: deleteAccountMock }));

vi.mock('../lib/password-change', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../lib/password-change')>();
  return { ...actual, changePassword: changePasswordMock };
});

vi.mock('../lib/password-blocklist', () => ({
  isPasswordBlocked: isPasswordBlockedMock,
  loadPasswordBlocklist: () => Promise.resolve(),
}));

vi.mock('../lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../lib/api')>();
  return { ...actual, apiRequest: apiRequestMock };
});

vi.mock('react-router', () => ({ useNavigate: () => navigateMock }));

const user = {
  id: 'user-id',
  username: 'test_user',
  email: 'test@example.com',
  totp_enabled: false,
};

const setup = {
  secret: 'JBSWY3DPEHPK3PXP',
  otpauth_url: 'otpauth://totp/Still:test_user?secret=JBSWY3DPEHPK3PXP',
  recovery_codes: ['AAAA-BBBB', 'CCCC-DDDD'],
};

describe('Account TOTP settings', () => {
  let container: HTMLElement | undefined;

  beforeEach(() => {
    apiRequestMock.mockReset();
    navigateMock.mockReset();
  });

  afterEach(() => {
    if (container) cleanup(container);
    container = undefined;
  });

  async function renderAccount(initialUser = user) {
    apiRequestMock.mockResolvedValueOnce(initialUser);
    const result = render(<Account />);
    container = result.container;
    await settle();
    return container;
  }

  function button(label: string): HTMLButtonElement {
    const match = [...(container?.querySelectorAll('button') ?? [])].find(
      (item) => item.textContent?.trim() === label
    );
    if (!(match instanceof HTMLButtonElement)) throw new Error(`Missing button: ${label}`);
    return match;
  }

  it('turns email discoverability on and off', async () => {
    const root = await renderAccount({ ...user, email_discoverable: false } as typeof user);
    const toggle = root.querySelector<HTMLButtonElement>('[role="switch"]');
    if (!toggle) throw new Error('Missing email discoverability switch');
    expect(toggle.getAttribute('aria-checked')).toBe('false');
    expect(root.textContent).toContain('Your email is never shown to others.');

    apiRequestMock.mockResolvedValueOnce({ email_discoverable: true });
    click(toggle);
    await settle();
    expect(apiRequestMock).toHaveBeenLastCalledWith('/api/users/me/discoverability', {
      method: 'PUT',
      body: { email_discoverable: true },
    });
    expect(toggle.getAttribute('aria-checked')).toBe('true');
    expect(root.textContent).toContain('exact email address can find your username');

    apiRequestMock.mockRejectedValueOnce(new Error('Could not save.'));
    click(toggle);
    await settle();
    expect(toggle.getAttribute('aria-checked')).toBe('true');
    expect(root.textContent).toContain('Could not save.');
  });

  it('starts enrollment, requires saved recovery codes, then enables TOTP', async () => {
    await renderAccount();
    apiRequestMock.mockResolvedValueOnce(setup);
    click(button('Set up authenticator'));
    await settle();

    expect(container?.textContent).toContain(setup.secret);
    expect(container?.textContent).toContain('AAAA-BBBB');
    expect(button('Confirm and enable').disabled).toBe(true);

    const code = container?.querySelector<HTMLInputElement>('#totp-enable-code');
    if (!code) throw new Error('Missing enrollment code field');
    setInputValue(code, '12x34567');
    expect(code.value).toBe('123456');
    const form = code.closest('form');
    if (!form) throw new Error('Missing enrollment form');

    await submit(form);
    expect(container?.textContent).toContain('Save your recovery codes before continuing.');
    expect(apiRequestMock).toHaveBeenCalledTimes(2);

    const savedCheckbox = [
      ...(container?.querySelectorAll<HTMLInputElement>('input[type="checkbox"]') ?? []),
    ][0];
    if (!savedCheckbox) throw new Error('Missing recovery-code confirmation checkbox');
    click(savedCheckbox);
    expect(button('Confirm and enable').disabled).toBe(false);
    apiRequestMock.mockResolvedValueOnce(undefined);
    await submit(form);

    expect(apiRequestMock).toHaveBeenLastCalledWith('/api/auth/totp/enable', {
      body: { code: '123456' },
    });
    expect(container?.textContent).toContain('Two-factor authentication is enabled.');
    expect(container?.textContent).toContain('An authenticator code is required when you sign in.');
  });

  it('shows an incorrect setup code and decrements remaining attempts', async () => {
    await renderAccount();
    apiRequestMock.mockResolvedValueOnce(setup);
    click(button('Set up authenticator'));
    await settle();

    const checkbox = container?.querySelector<HTMLInputElement>('input[type="checkbox"]');
    const code = container?.querySelector<HTMLInputElement>('#totp-enable-code');
    const form = code?.closest('form');
    if (!checkbox || !code || !form) throw new Error('Missing setup form controls');
    click(checkbox);
    setInputValue(code, '123456');
    apiRequestMock.mockRejectedValueOnce(new ApiError('invalid', 400));
    await submit(form);

    expect(container?.textContent).toContain('4 attempts remaining');
    expect(container?.textContent).toContain(
      'That authenticator code was not accepted. Check your app and try again.'
    );
  });

  it('discards an expired enrollment and lets the user restart', async () => {
    await renderAccount();
    apiRequestMock.mockResolvedValueOnce(setup);
    click(button('Set up authenticator'));
    await settle();
    const code = container?.querySelector<HTMLInputElement>('#totp-enable-code');
    const form = code?.closest('form');
    if (!code || !form) throw new Error('Missing setup form');
    const checkbox = container?.querySelector<HTMLInputElement>('input[type="checkbox"]');
    if (!checkbox) throw new Error('Missing recovery-code confirmation checkbox');
    click(checkbox);
    setInputValue(code, '123456');
    apiRequestMock.mockRejectedValueOnce(new ApiError('expired', 410));
    await submit(form);

    expect(container?.textContent).toContain(
      'Setup expired or too many codes were entered. Start setup again.'
    );
    expect(container?.textContent).not.toContain(setup.secret);
    expect(button('Set up authenticator')).toBeDefined();
  });

  it('disables TOTP with a valid code and reports an invalid code', async () => {
    await renderAccount({ ...user, totp_enabled: true });
    const code = container?.querySelector<HTMLInputElement>('#totp-disable-code');
    const form = code?.closest('form');
    if (!code || !form) throw new Error('Missing disable form');
    setInputValue(code, 'aBc123');
    expect(code.value).toBe('ABC123');

    apiRequestMock.mockRejectedValueOnce(new ApiError('invalid', 401));
    await submit(form);
    expect(container?.textContent).toContain(
      'That authenticator or recovery code was not accepted.'
    );

    apiRequestMock.mockResolvedValueOnce(undefined);
    await submit(form);
    expect(container?.textContent).toContain('Two-factor authentication is disabled.');
    expect(container?.textContent).toContain('Add an authenticator code as an extra sign-in step.');
  });

  it('redirects an expired session and handles logout success and failure', async () => {
    apiRequestMock.mockRejectedValueOnce(new ApiError('unauthorized', 401));
    const expired = render(<Account />);
    container = expired.container;
    await settle();
    expect(navigateMock).toHaveBeenCalledWith('/login', { replace: true });
    cleanup(container);
    container = undefined;

    const loadedAccount = await renderAccount();
    apiRequestMock.mockRejectedValueOnce(new Error('Network unavailable'));
    click(button('Log out'));
    await settle();
    expect(loadedAccount.textContent).toContain('Network unavailable');
    expect(button('Log out').disabled).toBe(false);

    apiRequestMock.mockResolvedValueOnce(undefined);
    click(button('Log out'));
    await settle();
    expect(navigateMock).toHaveBeenCalledWith('/login');
  });

  it('exposes page metadata', () => {
    expect(meta()).toEqual([
      { title: 'Account' },
      { name: 'description', content: 'Authenticated account' },
    ]);
  });

  it('shows a load error that is not an expired session', async () => {
    apiRequestMock.mockRejectedValueOnce(new ApiError('Server unavailable', 500));
    container = render(<Account />).container;
    await settle();
    expect(container.textContent).toContain('Server unavailable');
    expect(navigateMock).not.toHaveBeenCalled();
  });

  it('treats a 401 during logout as already logged out', async () => {
    await renderAccount();
    apiRequestMock.mockRejectedValueOnce(new ApiError('unauthorized', 401));
    click(button('Log out'));
    await settle();
    expect(navigateMock).toHaveBeenCalledWith('/login');
  });

  it.each([
    [new ApiError('not configured', 503), 'Two-factor authentication is not available right now.'],
    [new ApiError('conflict', 409), 'conflict'],
    ['unexpected', 'Could not setup two-factor authentication. Please try again.'],
  ])('reports a failed setup start (%s)', async (failure, message) => {
    await renderAccount();
    apiRequestMock.mockRejectedValueOnce(failure);
    click(button('Set up authenticator'));
    await settle();
    expect(container?.textContent).toContain(message);
    expect(button('Set up authenticator').disabled).toBe(false);
  });

  it('cancels an enrollment and shows the singular attempt label', async () => {
    await renderAccount();
    apiRequestMock.mockResolvedValueOnce(setup);
    click(button('Set up authenticator'));
    await settle();

    const checkbox = container?.querySelector<HTMLInputElement>('input[type="checkbox"]');
    const code = container?.querySelector<HTMLInputElement>('#totp-enable-code');
    const form = code?.closest('form');
    if (!checkbox || !code || !form) throw new Error('Missing setup form controls');
    click(checkbox);
    setInputValue(code, '123456');
    for (let attempt = 0; attempt < 4; attempt++) {
      apiRequestMock.mockRejectedValueOnce(new ApiError('invalid', 400));
      await submit(form);
    }
    expect(container?.textContent).toContain('1 attempt remaining');

    click(button('Cancel'));
    expect(container?.textContent).not.toContain(setup.secret);
    expect(button('Set up authenticator')).toBeDefined();
  });

  it('shows recovery codes after enabling and clears them after disabling', async () => {
    await renderAccount();
    apiRequestMock.mockResolvedValueOnce(setup);
    click(button('Set up authenticator'));
    await settle();
    const checkbox = container?.querySelector<HTMLInputElement>('input[type="checkbox"]');
    const code = container?.querySelector<HTMLInputElement>('#totp-enable-code');
    const form = code?.closest('form');
    if (!checkbox || !code || !form) throw new Error('Missing setup form controls');
    click(checkbox);
    setInputValue(code, '123456');
    apiRequestMock.mockResolvedValueOnce(undefined);
    await submit(form);

    expect(container?.textContent).toContain('Your recovery codes:');
    expect(container?.textContent).toContain('CCCC-DDDD');

    const disableCode = container?.querySelector<HTMLInputElement>('#totp-disable-code');
    const disableForm = disableCode?.closest('form');
    if (!disableCode || !disableForm) throw new Error('Missing disable form');
    setInputValue(disableCode, 'AAAA-BBBB');
    apiRequestMock.mockResolvedValueOnce(undefined);
    await submit(disableForm);
    expect(apiRequestMock).toHaveBeenLastCalledWith('/api/auth/totp/disable', {
      body: { code: 'AAAA-BBBB' },
    });
    expect(container?.textContent).not.toContain('Your recovery codes:');
  });

  it.each([
    [
      new ApiError('locked', 429),
      'Too many incorrect codes. Please wait 15 minutes before trying again.',
    ],
    [new ApiError('not configured', 503), 'Two-factor authentication is not available right now.'],
    [new Error('Network unavailable'), 'Network unavailable'],
    [null, 'Could not disable two-factor authentication. Please try again.'],
  ])('reports a failed disable (%s)', async (failure, message) => {
    await renderAccount({ ...user, totp_enabled: true });
    const code = container?.querySelector<HTMLInputElement>('#totp-disable-code');
    const form = code?.closest('form');
    if (!code || !form) throw new Error('Missing disable form');
    setInputValue(code, '123456');
    apiRequestMock.mockRejectedValueOnce(failure);
    await submit(form);
    expect(container?.textContent).toContain(message);
    expect(container?.textContent).toContain('An authenticator code is required when you sign in.');
  });
});

describe('Account password change', () => {
  let container: HTMLElement | undefined;

  beforeEach(() => {
    apiRequestMock.mockReset();
    navigateMock.mockReset();
    changePasswordMock.mockReset().mockResolvedValue(undefined);
    isPasswordBlockedMock.mockReset().mockResolvedValue(false);
  });

  afterEach(() => {
    if (container) cleanup(container);
    container = undefined;
  });

  async function renderAccount(initialUser = user) {
    apiRequestMock.mockResolvedValueOnce(initialUser);
    container = render(<Account />).container;
    await settle();
  }

  function input(id: string): HTMLInputElement {
    const element = container?.querySelector<HTMLInputElement>(`#${id}`);
    if (!element) throw new Error(`Missing input: ${id}`);
    return element;
  }

  async function fillAndSubmit(values: {
    current?: string;
    next?: string;
    confirm?: string;
    code?: string;
  }) {
    setInputValue(input('current-password'), values.current ?? 'my current password');
    setInputValue(input('new-password'), values.next ?? 'a new long password');
    setInputValue(
      input('confirm-new-password'),
      values.confirm ?? values.next ?? 'a new long password'
    );
    if (values.code !== undefined) setInputValue(input('password-change-code'), values.code);
    const form = input('current-password').closest('form');
    if (!form) throw new Error('Missing password form');
    await submit(form);
    await settle();
  }

  it('changes the password and clears the form', async () => {
    await renderAccount();
    expect(container?.querySelector('#password-change-code')).toBeNull();
    await fillAndSubmit({});

    expect(changePasswordMock).toHaveBeenCalledWith({
      currentPassword: 'my current password',
      newPassword: 'a new long password',
      totpCode: undefined,
    });
    expect(container?.textContent).toContain(
      'Your password was changed. Other devices were signed out.'
    );
    expect(input('current-password').value).toBe('');
    expect(input('new-password').value).toBe('');
  });

  it('asks for a second factor when TOTP is enabled', async () => {
    await renderAccount({ ...user, totp_enabled: true });
    await fillAndSubmit({});
    expect(container?.textContent).toContain('Enter an authenticator or recovery code.');
    expect(changePasswordMock).not.toHaveBeenCalled();

    await fillAndSubmit({ code: 'aaaa-bbbb' });
    expect(changePasswordMock).toHaveBeenCalledWith(
      expect.objectContaining({ totpCode: 'AAAA-BBBB' })
    );
  });

  it.each([
    [{ next: 'too short' }, 'Your new password must be at least 12 characters.'],
    [{ confirm: 'something else entirely' }, 'The new passwords do not match.'],
    [{ next: 'my current password' }, 'Choose a password that is different from your current one.'],
  ])('validates the new password locally (%o)', async (values, message) => {
    await renderAccount();
    await fillAndSubmit(values);
    expect(container?.textContent).toContain(message);
    expect(changePasswordMock).not.toHaveBeenCalled();
  });

  it('refuses a commonly used password', async () => {
    isPasswordBlockedMock.mockResolvedValue(true);
    await renderAccount();
    await fillAndSubmit({});
    expect(container?.textContent).toContain('This password is commonly used.');
    expect(changePasswordMock).not.toHaveBeenCalled();
  });

  it.each([
    [new IncorrectPasswordError(), 'Your current password is incorrect.'],
    [
      new ApiError('authenticator or recovery code is incorrect', 401),
      'That authenticator or recovery code was not accepted.',
    ],
    [
      new ApiError('locked', 429),
      'Too many incorrect codes. Please wait 15 minutes before trying again.',
    ],
    [new ApiError('changed', 409), 'Your account changed while the password was being updated.'],
    [new Error('Network unavailable'), 'Network unavailable'],
  ])('reports a failed change (%s)', async (failure, message) => {
    changePasswordMock.mockRejectedValue(failure);
    await renderAccount();
    await fillAndSubmit({});
    expect(container?.textContent).toContain(message);
  });
});

describe('Account deletion', () => {
  let container: HTMLElement | undefined;

  beforeEach(() => {
    apiRequestMock.mockReset();
    navigateMock.mockReset();
    deleteAccountMock.mockReset().mockResolvedValue(undefined);
  });

  afterEach(() => {
    if (container) cleanup(container);
    container = undefined;
  });

  async function renderAccount(initialUser = user) {
    apiRequestMock.mockResolvedValueOnce(initialUser);
    container = render(<Account />).container;
    await settle();
  }

  function input(id: string): HTMLInputElement {
    const element = container?.querySelector<HTMLInputElement>(`#${id}`);
    if (!element) throw new Error(`Missing input: ${id}`);
    return element;
  }

  function deleteButton(): HTMLButtonElement {
    const form = input('delete-account-password').closest('form');
    const button = form?.querySelector<HTMLButtonElement>('button[type="submit"]');
    if (!button) throw new Error('Missing delete button');
    return button;
  }

  async function fillAndSubmit(values: { password?: string; username?: string; code?: string }) {
    setInputValue(input('delete-account-password'), values.password ?? 'my password');
    setInputValue(input('delete-account-username'), values.username ?? user.username);
    if (values.code !== undefined) setInputValue(input('delete-account-code'), values.code);
    const form = input('delete-account-password').closest('form');
    if (!form) throw new Error('Missing deletion form');
    await submit(form);
    await settle();
  }

  it('deletes the account after the username is typed and signs out', async () => {
    await renderAccount();
    setInputValue(input('delete-account-password'), 'my password');
    setInputValue(input('delete-account-username'), 'someone_else');
    await settle();
    expect(deleteButton().disabled).toBe(true);

    await fillAndSubmit({});
    expect(deleteAccountMock).toHaveBeenCalledWith({
      userID: user.id,
      username: user.username,
      password: 'my password',
      totpCode: undefined,
    });
    expect(navigateMock).toHaveBeenCalledWith('/login', {
      replace: true,
      state: { notice: 'Your account and its data were deleted.' },
    });
  });

  it('refuses to delete without the typed username', async () => {
    await renderAccount();
    await fillAndSubmit({ username: 'someone_else' });
    expect(container?.textContent).toContain('Type your username to confirm.');
    expect(deleteAccountMock).not.toHaveBeenCalled();
  });

  it('asks for a second factor when TOTP is enabled', async () => {
    await renderAccount({ ...user, totp_enabled: true });
    await fillAndSubmit({});
    expect(container?.textContent).toContain('Enter an authenticator or recovery code.');
    expect(deleteAccountMock).not.toHaveBeenCalled();

    await fillAndSubmit({ code: 'aaaa-bbbb' });
    expect(deleteAccountMock).toHaveBeenCalledWith(
      expect.objectContaining({ totpCode: 'AAAA-BBBB' })
    );
  });

  it.each([
    [new IncorrectPasswordError(), 'Your password is incorrect.'],
    [new ApiError('incorrect', 401), 'That authenticator or recovery code was not accepted.'],
    [
      new ApiError('locked', 429),
      'Too many incorrect codes. Please wait 15 minutes before trying again.',
    ],
    [new ApiError('expired', 410), 'Your account changed while it was being deleted.'],
    [new Error('Network unavailable'), 'Network unavailable'],
    ['unknown', 'Could not delete your account. Please try again.'],
  ])('reports a failed deletion (%s)', async (failure, message) => {
    deleteAccountMock.mockRejectedValue(failure);
    await renderAccount();
    await fillAndSubmit({});
    expect(container?.textContent).toContain(message);
    expect(navigateMock).not.toHaveBeenCalled();
    expect(deleteButton().disabled).toBe(false);
  });
});
