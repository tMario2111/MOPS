// @vitest-environment node

import { beforeEach, describe, expect, it, vi } from 'vitest';

import { finishPasswordReset, startPasswordReset, verifyPasswordResetCode } from './password-reset';

const mocks = vi.hoisted(() => ({
  apiRequest: vi.fn(),
  startOpaqueRegistration: vi.fn(),
  finishOpaqueRegistration: vi.fn(),
  generateAccountKeys: vi.fn(),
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
    startOpaqueRegistration: mocks.startOpaqueRegistration,
    finishOpaqueRegistration: mocks.finishOpaqueRegistration,
    generateAccountKeys: mocks.generateAccountKeys,
    clearOpaqueSecrets: mocks.clearOpaqueSecrets,
  };
});

describe('password reset', () => {
  beforeEach(() => {
    Object.values(mocks).forEach((mock) => mock.mockReset());
  });

  it('starts a reset with the trimmed identifier', async () => {
    mocks.apiRequest.mockResolvedValue({ reset_id: 'reset-id' });
    await expect(startPasswordReset('  test_user ')).resolves.toBe('reset-id');
    expect(mocks.apiRequest).toHaveBeenCalledWith('/api/auth/password/reset/start', {
      body: { identifier: 'test_user' },
    });
  });

  it('rejects an invalid start response', async () => {
    mocks.apiRequest.mockResolvedValue({});
    await expect(startPasswordReset('test_user')).rejects.toThrow('invalid reset response');
  });

  it('reports whether a second factor is needed', async () => {
    mocks.apiRequest.mockResolvedValue({ verified: true, requires_totp: true });
    await expect(verifyPasswordResetCode('reset-id', 'A1B2C3D4')).resolves.toEqual({
      requiresTOTP: true,
    });
    expect(mocks.apiRequest).toHaveBeenCalledWith('/api/auth/password/reset/verify', {
      body: { reset_id: 'reset-id', code: 'A1B2C3D4' },
    });
  });

  it('registers the new password with new identity keys', async () => {
    mocks.startOpaqueRegistration.mockResolvedValue({ request: 'opaque-request', session: 's' });
    mocks.finishOpaqueRegistration.mockResolvedValue({
      record: 'opaque-record',
      exportKey: new Uint8Array(1),
    });
    mocks.generateAccountKeys.mockResolvedValue({
      publicX25519Key: 'new-x25519',
      publicEd25519Key: 'new-ed25519',
      wrappedX25519PrivateKey: 'wrapped-x25519',
      wrappedEd25519PrivateKey: 'wrapped-ed25519',
      keyWrapNonce: 'nonce',
      keyWrapSalt: 'salt',
      keyWrapParams: { algorithm: 'argon2id13' },
    });
    mocks.apiRequest.mockImplementation((path: string) =>
      Promise.resolve(
        path === '/api/auth/password/reset/register' ? { opaque_response: 'response' } : undefined
      )
    );

    await finishPasswordReset({
      resetID: 'reset-id',
      newPassword: 'a new long password',
      totpCode: '123456',
    });

    expect(mocks.startOpaqueRegistration).toHaveBeenCalledWith('a new long password');
    expect(mocks.generateAccountKeys).toHaveBeenCalledWith('a new long password');
    expect(mocks.finishOpaqueRegistration).toHaveBeenCalledWith('s', 'response');
    expect(mocks.apiRequest).toHaveBeenCalledWith('/api/auth/password/reset/register', {
      body: { reset_id: 'reset-id', opaque_request: 'opaque-request' },
    });
    expect(mocks.apiRequest).toHaveBeenLastCalledWith('/api/auth/password/reset/finish', {
      body: {
        reset_id: 'reset-id',
        opaque_record: 'opaque-record',
        totp_code: '123456',
        public_key: 'new-x25519',
        signing_public_key: 'new-ed25519',
        wrapped_x25519_private_key: 'wrapped-x25519',
        wrapped_ed25519_private_key: 'wrapped-ed25519',
        key_wrap_nonce: 'nonce',
        key_wrap_salt: 'salt',
        key_wrap_params: { algorithm: 'argon2id13' },
      },
    });
    for (const [, options] of mocks.apiRequest.mock.calls as [string, unknown][]) {
      expect(JSON.stringify(options)).not.toContain('a new long password');
    }
  });
});
