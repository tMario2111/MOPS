// @vitest-environment jsdom

import { beforeEach, describe, expect, it, vi } from 'vitest';

import { deleteAccount } from './account-deletion';
import { ApiError } from './api';
import { OpaqueProtocolError } from './crypto';
import { IncorrectPasswordError } from './password-change';

const mocks = vi.hoisted(() => ({
  apiRequest: vi.fn(),
  startOpaqueLogin: vi.fn(),
  finishOpaqueLogin: vi.fn(),
  clearOpaqueSecrets: vi.fn(),
  clearActivePrivateKeys: vi.fn(),
}));

vi.mock('./api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('./api')>();
  return { ...actual, apiRequest: mocks.apiRequest };
});

vi.mock('./crypto', async (importOriginal) => {
  const actual = await importOriginal<typeof import('./crypto')>();
  return {
    ...actual,
    startOpaqueLogin: mocks.startOpaqueLogin,
    finishOpaqueLogin: mocks.finishOpaqueLogin,
    clearOpaqueSecrets: mocks.clearOpaqueSecrets,
  };
});

vi.mock('./crypto-session', () => ({ clearActivePrivateKeys: mocks.clearActivePrivateKeys }));

const input = { userID: 'user-id', username: 'test_user', password: 'my password here' };
const contactKeys = 'mops/contact-keys/v1/user-id';

function serverAnswers(finish: () => Promise<unknown> = () => Promise.resolve(undefined)) {
  mocks.apiRequest.mockImplementation((path: string) => {
    if (path === '/api/auth/account/delete/start') {
      return Promise.resolve({ deletion_id: 'deletion-id', opaque_response: 'login-response' });
    }
    return finish();
  });
}

describe('deleteAccount', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    window.localStorage.clear();
    window.localStorage.setItem(contactKeys, '{"nonce":"n","ciphertext":"c"}');
    window.localStorage.setItem('mops/contact-keys/v1/other-user', 'kept');
    mocks.startOpaqueLogin.mockResolvedValue({ request: 'login-request', session: 'session' });
    mocks.finishOpaqueLogin.mockResolvedValue({ finish: 'login-finish', sessionKey: 'k' });
  });

  it('proves the password with OPAQUE and clears local secrets afterwards', async () => {
    serverAnswers();
    await deleteAccount({ ...input, totpCode: 'AAAA-BBBB' });

    expect(mocks.startOpaqueLogin).toHaveBeenCalledWith('my password here');
    expect(mocks.apiRequest).toHaveBeenNthCalledWith(1, '/api/auth/account/delete/start', {
      body: { opaque_request: 'login-request' },
    });
    expect(mocks.finishOpaqueLogin).toHaveBeenCalledWith('session', 'login-response');
    expect(mocks.apiRequest).toHaveBeenNthCalledWith(2, '/api/auth/account/delete/finish', {
      body: {
        deletion_id: 'deletion-id',
        opaque_finish: 'login-finish',
        username: 'test_user',
        totp_code: 'AAAA-BBBB',
      },
    });
    expect(mocks.clearOpaqueSecrets).toHaveBeenCalled();
    expect(mocks.clearActivePrivateKeys).toHaveBeenCalled();
    expect(window.localStorage.getItem(contactKeys)).toBeNull();
    expect(window.localStorage.getItem('mops/contact-keys/v1/other-user')).toBe('kept');
    // The password itself is never sent.
    for (const [, options] of mocks.apiRequest.mock.calls as [string, unknown][]) {
      expect(JSON.stringify(options)).not.toContain('my password here');
    }
  });

  it('sends an empty code when TOTP is off', async () => {
    serverAnswers();
    await deleteAccount(input);
    const [path, options] = mocks.apiRequest.mock.lastCall as [string, { body: unknown }];
    expect(path).toBe('/api/auth/account/delete/finish');
    expect(options.body).toMatchObject({ totp_code: '' });
  });

  it('reports a password the client cannot finish the login with', async () => {
    serverAnswers();
    mocks.finishOpaqueLogin.mockRejectedValue(new OpaqueProtocolError('bad password'));
    await expect(deleteAccount(input)).rejects.toBeInstanceOf(IncorrectPasswordError);
    expect(mocks.apiRequest).toHaveBeenCalledTimes(1);
  });

  it('passes other login failures through', async () => {
    serverAnswers();
    mocks.finishOpaqueLogin.mockRejectedValue(new Error('library failure'));
    await expect(deleteAccount(input)).rejects.toThrow('library failure');
  });

  it('maps a server-side password rejection and keeps local data', async () => {
    serverAnswers(() => Promise.reject(new ApiError('current password is incorrect', 401)));
    await expect(deleteAccount(input)).rejects.toBeInstanceOf(IncorrectPasswordError);
    expect(mocks.clearActivePrivateKeys).not.toHaveBeenCalled();
    expect(window.localStorage.getItem(contactKeys)).not.toBeNull();
  });

  it('passes other server errors through', async () => {
    serverAnswers(() =>
      Promise.reject(new ApiError('an authenticator or recovery code is required', 401))
    );
    await expect(deleteAccount(input)).rejects.toThrow('an authenticator or recovery code');
  });
});
