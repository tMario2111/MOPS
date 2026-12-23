// @vitest-environment jsdom

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { ApiError } from '../lib/api';
import { cleanup, click, render, setInputValue, settle, submit } from '../../test/test-utils';
import { OpaqueProtocolError } from '../lib/crypto';
import Login, { meta } from './login';

const mocks = vi.hoisted(() => ({
  apiRequest: vi.fn(),
  navigate: vi.fn(),
  locationState: { value: null as { registeredUsername?: string; resetMessage?: string } | null },
  startOpaqueLogin: vi.fn(),
  finishOpaqueLogin: vi.fn(),
  clearOpaqueSecrets: vi.fn(),
  decryptAccountKeys: vi.fn(),
  setActivePrivateKeys: vi.fn(),
  clearActivePrivateKeys: vi.fn(),
}));

vi.mock('../lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../lib/api')>();
  return { ...actual, apiRequest: mocks.apiRequest };
});

vi.mock('../lib/crypto', () => ({
  OpaqueProtocolError: class OpaqueProtocolError extends Error {},
  startOpaqueLogin: mocks.startOpaqueLogin,
  finishOpaqueLogin: mocks.finishOpaqueLogin,
  clearOpaqueSecrets: mocks.clearOpaqueSecrets,
  decryptAccountKeys: mocks.decryptAccountKeys,
}));

vi.mock('../lib/crypto-session', () => ({
  setActivePrivateKeys: mocks.setActivePrivateKeys,
  clearActivePrivateKeys: mocks.clearActivePrivateKeys,
}));

vi.mock('react-router', async () => {
  const React = await import('react');
  return {
    Link: (props: { to: string; children: import('react').ReactNode }) =>
      React.createElement('a', { href: props.to }, props.children),
    useLocation: () => ({ state: mocks.locationState.value }),
    useNavigate: () => mocks.navigate,
  };
});

describe('Login TOTP flow', () => {
  let container: HTMLElement | undefined;

  beforeEach(() => {
    mocks.apiRequest.mockReset();
    mocks.navigate.mockReset();
    mocks.startOpaqueLogin
      .mockReset()
      .mockResolvedValue({ request: 'opaque-request', session: {} });
    mocks.finishOpaqueLogin.mockReset().mockResolvedValue({ finish: 'opaque-finish' });
    mocks.clearOpaqueSecrets.mockReset();
    mocks.decryptAccountKeys.mockReset().mockResolvedValue({
      x25519PrivateKey: new Uint8Array(32),
      ed25519PrivateKey: new Uint8Array(64),
    });
    mocks.setActivePrivateKeys.mockReset();
    mocks.clearActivePrivateKeys.mockReset();
    mocks.apiRequest.mockImplementation((path: string) => {
      if (path === '/api/auth/keys') {
        return Promise.resolve({
          public_key: 'public-key',
          signing_public_key: 'signing-public-key',
          wrapped_x25519_private_key: 'wrapped-x25519-key',
          wrapped_ed25519_private_key: 'wrapped-ed25519-key',
          key_wrap_nonce: 'nonce',
          key_wrap_salt: 'salt',
          key_wrap_params: {
            algorithm: 'argon2id13',
            opsLimit: 1,
            memLimit: 1,
            keyLength: 32,
            version: 1,
          },
        });
      }
      return Promise.resolve(undefined);
    });
    mocks.locationState.value = null;
  });

  afterEach(() => {
    if (container) cleanup(container);
    container = undefined;
  });

  function mountLogin() {
    const result = render(<Login />);
    container = result.container;
    return container;
  }

  function button(label: string): HTMLButtonElement {
    const match = [...(container?.querySelectorAll('button') ?? [])].find(
      (item) => item.textContent?.trim() === label
    );
    if (!(match instanceof HTMLButtonElement)) throw new Error(`Missing button: ${label}`);
    return match;
  }

  async function enterTOTPChallenge() {
    const root = mountLogin();
    const username = root.querySelector<HTMLInputElement>('#username');
    const password = root.querySelector<HTMLInputElement>('#password');
    const form = root.querySelector('form');
    if (!username || !password || !form) throw new Error('Missing login form');
    setInputValue(username, 'test_user');
    setInputValue(password, 'correct horse battery staple');

    mocks.apiRequest
      .mockResolvedValueOnce({ login_id: 'login-id', opaque_response: 'opaque-response' })
      .mockResolvedValueOnce({ requires_totp: true, challenge_id: 'challenge-id' });
    await submit(form);
    await settle();
    return root;
  }

  it('validates credentials and displays the registration handoff message', async () => {
    mocks.locationState.value = { registeredUsername: 'new_user' };
    const root = mountLogin();
    expect(root.textContent).toContain('Account created for new_user.');

    const form = root.querySelector('form');
    if (!form) throw new Error('Missing login form');
    const username = root.querySelector<HTMLInputElement>('#username');
    const password = root.querySelector<HTMLInputElement>('#password');
    if (!username || !password) throw new Error('Missing credential fields');
    setInputValue(username, 'bad');
    setInputValue(password, 'correct horse battery staple');
    await submit(form);
    expect(root.textContent).toContain('Enter your username and password.');

    setInputValue(username, 'test_user');
    setInputValue(password, 'short');
    await submit(form);
    expect(root.textContent).toContain('Password must be at least 12 characters.');
    expect(mocks.startOpaqueLogin).not.toHaveBeenCalled();
  });

  it('submits a six-digit numeric code and navigates after successful login', async () => {
    const root = await enterTOTPChallenge();
    expect(root.textContent).toContain('Two-step verification');
    const inputs = root.querySelectorAll<HTMLInputElement>(
      '[aria-label^="Authenticator code character"]'
    );
    expect(inputs).toHaveLength(6);
    expect(inputs[0].getAttribute('inputmode')).toBe('numeric');

    inputs.forEach((input, index) => setInputValue(input, String(index + 1)));
    const form = root.querySelector('form');
    if (!form) throw new Error('Missing TOTP form');
    mocks.apiRequest.mockResolvedValueOnce(undefined);
    await submit(form);

    expect(mocks.apiRequest).toHaveBeenCalledWith('/api/auth/login/totp', {
      body: { challenge_id: 'challenge-id', code: '123456' },
    });
    expect(mocks.navigate).toHaveBeenCalledWith('/friends');
    expect(mocks.clearOpaqueSecrets).toHaveBeenCalledWith({ finish: 'opaque-finish' });
    expect(mocks.decryptAccountKeys).toHaveBeenCalledWith(
      'correct horse battery staple',
      expect.objectContaining({
        publicX25519Key: 'public-key',
        publicEd25519Key: 'signing-public-key',
      })
    );
    expect(mocks.setActivePrivateKeys).toHaveBeenCalled();
  });

  it('allows recovery-code login and clears a rejected code', async () => {
    const root = await enterTOTPChallenge();
    click(button('Use a recovery code'));
    const recovery = root.querySelector<HTMLInputElement>('#totp-recovery-code');
    const form = root.querySelector('form');
    if (!recovery || !form) throw new Error('Missing recovery-code input');
    setInputValue(recovery, 'abcd-1234');
    expect(recovery.value).toBe('ABCD-1234');

    mocks.apiRequest.mockRejectedValueOnce(new ApiError('invalid', 401));
    await submit(form);
    expect(root.textContent).toContain('That code was not accepted. Check it and try again.');
    expect(recovery.value).toBe('');
  });

  it.each([
    [410, 'This sign-in attempt has expired. Please sign in again.', 'Welcome back'],
    [
      429,
      'Too many incorrect codes. For your security, sign in again in 15 minutes.',
      'Welcome back',
    ],
  ])('ends the challenge for HTTP %i', async (status, message, title) => {
    const root = await enterTOTPChallenge();
    const inputs = root.querySelectorAll<HTMLInputElement>(
      '[aria-label^="Authenticator code character"]'
    );
    inputs.forEach((input, index) => setInputValue(input, String(index + 1)));
    const form = root.querySelector('form');
    if (!form) throw new Error('Missing TOTP form');
    mocks.apiRequest.mockRejectedValueOnce(new ApiError('challenge ended', status));
    await submit(form);

    expect(root.textContent).toContain(message);
    expect(root.querySelector('h1')?.textContent).toBe(title);
  });

  it('allows restarting the login challenge and reports invalid credentials', async () => {
    const root = await enterTOTPChallenge();
    click(button('Restart sign in'));
    expect(root.querySelector('#username')).not.toBeNull();
    expect(root.textContent).not.toContain('Two-step verification');

    mocks.startOpaqueLogin.mockRejectedValueOnce(new Error('opaque failure'));
    const form = root.querySelector('form');
    const username = root.querySelector<HTMLInputElement>('#username');
    const password = root.querySelector<HTMLInputElement>('#password');
    if (!form || !username || !password) throw new Error('Missing login controls');
    setInputValue(username, 'test_user');
    setInputValue(password, 'correct horse battery staple');
    await submit(form);
    expect(root.textContent).toContain('opaque failure');
  });

  it('links the footer privacy policy to the privacy summary', () => {
    const { container: root } = render(<Login />);
    container = root;

    const link = [...root.querySelectorAll('a')].find(
      (item) => item.textContent?.trim() === 'Privacy policy'
    );
    expect(link?.getAttribute('href')).toBe('/privacy');
  });

  it('links to the password reset and shows its confirmation', () => {
    mocks.locationState.value = {
      resetMessage: 'Your password was reset. Sign in with your new password.',
    };
    const { container: root } = render(<Login />);
    container = root;

    const link = [...root.querySelectorAll('a')].find(
      (item) => item.textContent?.trim() === 'Forgot password?'
    );
    expect(link?.getAttribute('href')).toBe('/forgot-password');
    expect(root.querySelector('[role="status"]')?.textContent).toBe(
      'Your password was reset. Sign in with your new password.'
    );
  });

  it('exposes page metadata', () => {
    expect(meta()).toEqual([
      { title: 'Log in' },
      { name: 'description', content: 'Log in to Chat App' },
    ]);
  });

  async function submitCredentials() {
    const root = mountLogin();
    const username = root.querySelector<HTMLInputElement>('#username');
    const password = root.querySelector<HTMLInputElement>('#password');
    const form = root.querySelector('form');
    if (!username || !password || !form) throw new Error('Missing login form');
    setInputValue(username, 'test_user');
    setInputValue(password, 'correct horse battery staple');
    await submit(form);
    await settle();
    return root;
  }

  it('navigates directly when the account has no two-factor authentication', async () => {
    mocks.apiRequest
      .mockResolvedValueOnce({ login_id: 'login-id', opaque_response: 'opaque-response' })
      .mockResolvedValueOnce({ user_id: 'user-id' });
    const root = await submitCredentials();
    expect(mocks.navigate).toHaveBeenCalledWith('/friends');
    expect(mocks.clearOpaqueSecrets).toHaveBeenCalledWith({ finish: 'opaque-finish' });
    expect(mocks.decryptAccountKeys).toHaveBeenCalledWith(
      'correct horse battery staple',
      expect.objectContaining({
        publicX25519Key: 'public-key',
        publicEd25519Key: 'signing-public-key',
      })
    );
    expect(mocks.setActivePrivateKeys).toHaveBeenCalled();
    expect(root.textContent).not.toContain('Could not unlock your private keys.');
  });

  it.each([
    [
      'an expired session',
      new ApiError('expired', 401),
      'Could not unlock your private keys. Please sign in again.',
    ],
    [
      'a logout error',
      new ApiError('service unavailable', 503),
      'Could not unlock your private keys or close the sign-in session. Please try again.',
    ],
  ])(
    'clears private keys when account-key retrieval fails with %s',
    async (_name, logoutError, message) => {
      const consoleError = vi.spyOn(console, 'error').mockImplementation(() => {});
      mocks.apiRequest
        .mockResolvedValueOnce({ login_id: 'login-id', opaque_response: 'opaque-response' })
        .mockResolvedValueOnce({ user_id: 'user-id' })
        .mockRejectedValueOnce(new Error('keys unavailable'))
        .mockRejectedValueOnce(logoutError);

      const root = await submitCredentials();

      expect(root.textContent).toContain(message);
      expect(mocks.apiRequest).toHaveBeenCalledWith('/api/auth/logout');
      expect(mocks.clearActivePrivateKeys).toHaveBeenCalled();
      expect(mocks.navigate).not.toHaveBeenCalled();
      if (logoutError instanceof ApiError && logoutError.status === 503) {
        expect(consoleError).toHaveBeenCalledWith(
          'Could not close the session after account-key unlock failed.',
          logoutError
        );
      } else {
        expect(consoleError).not.toHaveBeenCalled();
      }
      consoleError.mockRestore();
    }
  );

  it('clears the accepted two-factor challenge when account keys cannot be unlocked', async () => {
    const root = await enterTOTPChallenge();
    const inputs = root.querySelectorAll<HTMLInputElement>(
      '[aria-label^="Authenticator code character"]'
    );
    inputs.forEach((input, index) => setInputValue(input, String(index + 1)));
    const form = root.querySelector('form');
    if (!form) throw new Error('Missing TOTP form');
    mocks.apiRequest
      .mockResolvedValueOnce(undefined)
      .mockRejectedValueOnce(new Error('keys unavailable'))
      .mockResolvedValueOnce(undefined);

    await submit(form);

    expect(root.textContent).toContain('Could not unlock your private keys. Please sign in again.');
    expect(root.querySelector('h1')?.textContent).toBe('Welcome back');
    expect(mocks.clearActivePrivateKeys).toHaveBeenCalled();
    expect(mocks.navigate).not.toHaveBeenCalled();
  });

  it('rejects a malformed login start response', async () => {
    mocks.apiRequest.mockResolvedValueOnce({ login_id: 'login-id' });
    const root = await submitCredentials();
    expect(root.textContent).toContain('The server returned an invalid login response.');
    expect(mocks.finishOpaqueLogin).not.toHaveBeenCalled();
  });

  it('rejects a two-factor response without a challenge ID and still clears secrets', async () => {
    mocks.apiRequest
      .mockResolvedValueOnce({ login_id: 'login-id', opaque_response: 'opaque-response' })
      .mockResolvedValueOnce({ requires_totp: true });
    const root = await submitCredentials();
    expect(root.textContent).toContain('The server returned an invalid two-factor challenge.');
    expect(root.textContent).not.toContain('Two-step verification');
    expect(mocks.clearOpaqueSecrets).toHaveBeenCalled();
    expect(mocks.navigate).not.toHaveBeenCalled();
  });

  it.each([
    [
      'an OPAQUE protocol error',
      new OpaqueProtocolError('bad password'),
      'Invalid username or password.',
    ],
    ['an HTTP 401', new ApiError('unauthorized', 401), 'Invalid username or password.'],
    ['another API error', new ApiError('Service unavailable', 503), 'Service unavailable'],
    ['a non-Error value', 'boom', 'Login failed. Please try again.'],
  ])('maps %s to a login message', async (_name, failure, message) => {
    mocks.finishOpaqueLogin.mockRejectedValueOnce(failure);
    mocks.apiRequest.mockResolvedValueOnce({
      login_id: 'login-id',
      opaque_response: 'opaque-response',
    });
    const root = await submitCredentials();
    expect(root.textContent).toContain(message);
  });

  it('requires a complete code before submitting the challenge', async () => {
    const root = await enterTOTPChallenge();
    const form = root.querySelector('form');
    if (!form) throw new Error('Missing TOTP form');
    const callsBefore = mocks.apiRequest.mock.calls.length;

    await submit(form);
    expect(root.textContent).toContain('Enter your authenticator or recovery code.');

    click(button('Use a recovery code'));
    expect(root.textContent).not.toContain('Enter your authenticator or recovery code.');
    const recovery = root.querySelector<HTMLInputElement>('#totp-recovery-code');
    if (!recovery) throw new Error('Missing recovery-code input');
    setInputValue(recovery, '   ');
    await submit(form);
    expect(root.textContent).toContain('Enter your authenticator or recovery code.');
    expect(mocks.apiRequest.mock.calls.length).toBe(callsBefore);

    click(button('Use an authenticator code'));
    expect(root.querySelector('#totp-recovery-code')).toBeNull();
    expect(root.querySelectorAll('[aria-label^="Authenticator code character"]')).toHaveLength(6);
  });

  it('keeps the challenge open after an unexpected two-factor error', async () => {
    const root = await enterTOTPChallenge();
    const inputs = root.querySelectorAll<HTMLInputElement>(
      '[aria-label^="Authenticator code character"]'
    );
    inputs.forEach((input, index) => setInputValue(input, String(index + 1)));
    const form = root.querySelector('form');
    if (!form) throw new Error('Missing TOTP form');
    mocks.apiRequest.mockRejectedValueOnce(new ApiError('Service unavailable', 503));
    await submit(form);

    expect(root.textContent).toContain('Service unavailable');
    expect(root.textContent).toContain('Two-step verification');
  });
});
