// @vitest-environment node

import { beforeEach, describe, expect, it, vi } from 'vitest';

import { ApiError } from './api';
import { changePassword, IncorrectPasswordError } from './password-change';

const mocks = vi.hoisted(() => ({
  apiRequest: vi.fn(),
  decryptAccountKeys: vi.fn(),
  rewrapAccountKeys: vi.fn(),
  clearPrivateKeys: vi.fn(),
  startOpaqueLogin: vi.fn(),
  finishOpaqueLogin: vi.fn(),
  startOpaqueRegistration: vi.fn(),
  finishOpaqueRegistration: vi.fn(),
  clearOpaqueSecrets: vi.fn(),
}));

vi.mock('./api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('./api')>();
  return { ...actual, apiRequest: mocks.apiRequest };
});

vi.mock('./crypto', async (importOriginal) => {
  const actual = await importOriginal<typeof import('./crypto')>();
  return {
    ...actual,
    decryptAccountKeys: mocks.decryptAccountKeys,
    rewrapAccountKeys: mocks.rewrapAccountKeys,
    clearPrivateKeys: mocks.clearPrivateKeys,
    startOpaqueLogin: mocks.startOpaqueLogin,
    finishOpaqueLogin: mocks.finishOpaqueLogin,
    startOpaqueRegistration: mocks.startOpaqueRegistration,
    finishOpaqueRegistration: mocks.finishOpaqueRegistration,
    clearOpaqueSecrets: mocks.clearOpaqueSecrets,
  };
});

const accountKeys = {
  public_key: 'x25519-public',
  signing_public_key: 'ed25519-public',
  wrapped_x25519_private_key: 'wrapped-x25519',
  wrapped_ed25519_private_key: 'wrapped-ed25519',
  key_wrap_nonce: '{"x25519":"a","ed25519":"b"}',
  key_wrap_salt: 'salt',
  key_wrap_params: {
    algorithm: 'argon2id13',
    opsLimit: 3,
    memLimit: 268435456,
    keyLength: 32,
    version: 1,
  },
};

const rewrapped = {
  publicX25519Key: 'x25519-public',
  publicEd25519Key: 'ed25519-public',
  wrappedX25519PrivateKey: 'rewrapped-x25519',
  wrappedEd25519PrivateKey: 'rewrapped-ed25519',
  keyWrapNonce: 'new-nonce',
  keyWrapSalt: 'new-salt',
  keyWrapParams: accountKeys.key_wrap_params,
};

const privateKeys = { x25519PrivateKey: new Uint8Array(32), ed25519PrivateKey: new Uint8Array(64) };

describe('changePassword', () => {
  beforeEach(() => {
    Object.values(mocks).forEach((mock) => mock.mockReset());
    mocks.apiRequest.mockImplementation((path: string) => {
      if (path === '/api/auth/keys') return Promise.resolve(accountKeys);
      if (path === '/api/auth/password/change/start') {
        return Promise.resolve({
          change_id: 'change-id',
          opaque_login_response: 'login-response',
          opaque_registration_response: 'registration-response',
        });
      }
      return Promise.resolve(undefined);
    });
    mocks.decryptAccountKeys.mockResolvedValue(privateKeys);
    mocks.rewrapAccountKeys.mockResolvedValue(rewrapped);
    mocks.startOpaqueLogin.mockResolvedValue({ request: 'login-request', session: 'login' });
    mocks.startOpaqueRegistration.mockResolvedValue({
      request: 'registration-request',
      session: 'registration',
    });
    mocks.finishOpaqueLogin.mockResolvedValue({
      finish: 'login-finish',
      sessionKey: new Uint8Array(1),
      exportKey: new Uint8Array(1),
    });
    mocks.finishOpaqueRegistration.mockResolvedValue({
      record: 'new-record',
      exportKey: new Uint8Array(1),
    });
  });

  it('re-wraps the keys locally and sends only OPAQUE messages and wrapped keys', async () => {
    await changePassword({
      currentPassword: 'current password',
      newPassword: 'new password here',
      totpCode: '123456',
    });

    expect(mocks.decryptAccountKeys).toHaveBeenCalledWith(
      'current password',
      expect.objectContaining({ wrappedX25519PrivateKey: 'wrapped-x25519' })
    );
    expect(mocks.rewrapAccountKeys).toHaveBeenCalledWith(
      privateKeys,
      expect.objectContaining({ publicX25519Key: 'x25519-public' }),
      'new password here'
    );
    expect(mocks.clearPrivateKeys).toHaveBeenCalledWith(privateKeys);
    expect(mocks.startOpaqueLogin).toHaveBeenCalledWith('current password');
    expect(mocks.startOpaqueRegistration).toHaveBeenCalledWith('new password here');
    expect(mocks.apiRequest).toHaveBeenCalledWith('/api/auth/password/change/start', {
      body: {
        opaque_login_request: 'login-request',
        opaque_registration_request: 'registration-request',
      },
    });
    expect(mocks.apiRequest).toHaveBeenLastCalledWith('/api/auth/password/change/finish', {
      body: {
        change_id: 'change-id',
        opaque_finish: 'login-finish',
        opaque_record: 'new-record',
        totp_code: '123456',
        public_key: 'x25519-public',
        signing_public_key: 'ed25519-public',
        wrapped_x25519_private_key: 'rewrapped-x25519',
        wrapped_ed25519_private_key: 'rewrapped-ed25519',
        key_wrap_nonce: 'new-nonce',
        key_wrap_salt: 'new-salt',
        key_wrap_params: accountKeys.key_wrap_params,
      },
    });
    for (const [, options] of mocks.apiRequest.mock.calls as [string, unknown][]) {
      expect(JSON.stringify(options ?? {})).not.toContain('password here');
      expect(JSON.stringify(options ?? {})).not.toContain('current password');
    }
  });

  it('reports a wrong current password before contacting the OPAQUE endpoints', async () => {
    mocks.decryptAccountKeys.mockRejectedValue(new Error('ciphertext cannot be decrypted'));
    await expect(
      changePassword({ currentPassword: 'wrong password', newPassword: 'new password here' })
    ).rejects.toBeInstanceOf(IncorrectPasswordError);
    expect(mocks.apiRequest).toHaveBeenCalledTimes(1);
  });

  it('maps a server-side password rejection to IncorrectPasswordError', async () => {
    mocks.apiRequest.mockImplementation((path: string) => {
      if (path === '/api/auth/keys') return Promise.resolve(accountKeys);
      if (path === '/api/auth/password/change/start') {
        return Promise.resolve({
          change_id: 'change-id',
          opaque_login_response: 'login-response',
          opaque_registration_response: 'registration-response',
        });
      }
      return Promise.reject(new ApiError('current password is incorrect', 401));
    });
    await expect(
      changePassword({ currentPassword: 'current password', newPassword: 'new password here' })
    ).rejects.toBeInstanceOf(IncorrectPasswordError);
  });

  it('passes other server errors through', async () => {
    mocks.apiRequest.mockImplementation((path: string) => {
      if (path === '/api/auth/keys') return Promise.resolve(accountKeys);
      if (path === '/api/auth/password/change/start') {
        return Promise.resolve({
          change_id: 'change-id',
          opaque_login_response: 'login-response',
          opaque_registration_response: 'registration-response',
        });
      }
      return Promise.reject(new ApiError('authenticator or recovery code is incorrect', 401));
    });
    await expect(
      changePassword({ currentPassword: 'current password', newPassword: 'new password here' })
    ).rejects.toThrow('authenticator or recovery code is incorrect');
  });
});
