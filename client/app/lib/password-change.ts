import { ApiError, apiRequest } from './api';
import {
  clearOpaqueSecrets,
  clearPrivateKeys,
  decryptAccountKeys,
  finishOpaqueLogin,
  finishOpaqueRegistration,
  InvalidKeyMaterialError,
  OpaqueProtocolError,
  rewrapAccountKeys,
  startOpaqueLogin,
  startOpaqueRegistration,
  type KeyWrapParams,
} from './crypto';

export interface AccountKeysResponse {
  public_key: string;
  signing_public_key: string;
  wrapped_x25519_private_key: string;
  wrapped_ed25519_private_key: string;
  key_wrap_nonce: string;
  key_wrap_salt: string;
  key_wrap_params: KeyWrapParams;
}

interface PasswordChangeStartResponse {
  change_id: string;
  opaque_login_response: string;
  opaque_registration_response: string;
}

/** The current password did not unlock the account keys or was rejected by the server. */
export class IncorrectPasswordError extends Error {
  constructor() {
    super('Your current password is incorrect.');
    this.name = 'IncorrectPasswordError';
  }
}

/**
 * Changes the account password without sending either password to the server.
 *
 * The current password unlocks the private keys locally, which are then
 * wrapped again under the new password. The server checks the current
 * password with an OPAQUE login and stores a new OPAQUE record in the same
 * request, so the account keeps its identity keys.
 */
export async function changePassword(input: {
  currentPassword: string;
  newPassword: string;
  totpCode?: string;
}): Promise<void> {
  const keys = await apiRequest<AccountKeysResponse>('/api/auth/keys', { method: 'GET' });
  const wrapped = {
    publicX25519Key: keys.public_key,
    publicEd25519Key: keys.signing_public_key,
    wrappedX25519PrivateKey: keys.wrapped_x25519_private_key,
    wrappedEd25519PrivateKey: keys.wrapped_ed25519_private_key,
    keyWrapNonce: keys.key_wrap_nonce,
    keyWrapSalt: keys.key_wrap_salt,
    keyWrapParams: keys.key_wrap_params,
  };

  let privateKeys;
  try {
    privateKeys = await decryptAccountKeys(input.currentPassword, wrapped);
  } catch (error) {
    if (error instanceof InvalidKeyMaterialError) throw error;
    // Authenticated decryption fails when the password is wrong.
    throw new IncorrectPasswordError();
  }
  let rewrapped;
  try {
    rewrapped = await rewrapAccountKeys(privateKeys, wrapped, input.newPassword);
  } finally {
    clearPrivateKeys(privateKeys);
  }

  const login = await startOpaqueLogin(input.currentPassword);
  const registration = await startOpaqueRegistration(input.newPassword);
  const start = await apiRequest<PasswordChangeStartResponse>('/api/auth/password/change/start', {
    body: {
      opaque_login_request: login.request,
      opaque_registration_request: registration.request,
    },
  });

  let loginResult;
  try {
    loginResult = await finishOpaqueLogin(login.session, start.opaque_login_response);
  } catch (error) {
    if (error instanceof OpaqueProtocolError) throw new IncorrectPasswordError();
    throw error;
  }
  const registrationResult = await finishOpaqueRegistration(
    registration.session,
    start.opaque_registration_response
  );
  clearOpaqueSecrets(loginResult);
  clearOpaqueSecrets(registrationResult);

  try {
    await apiRequest('/api/auth/password/change/finish', {
      body: {
        change_id: start.change_id,
        opaque_finish: loginResult.finish,
        opaque_record: registrationResult.record,
        totp_code: input.totpCode ?? '',
        public_key: rewrapped.publicX25519Key,
        signing_public_key: rewrapped.publicEd25519Key,
        wrapped_x25519_private_key: rewrapped.wrappedX25519PrivateKey,
        wrapped_ed25519_private_key: rewrapped.wrappedEd25519PrivateKey,
        key_wrap_nonce: rewrapped.keyWrapNonce,
        key_wrap_salt: rewrapped.keyWrapSalt,
        key_wrap_params: rewrapped.keyWrapParams,
      },
    });
  } catch (error) {
    if (error instanceof ApiError && error.message === 'current password is incorrect') {
      throw new IncorrectPasswordError();
    }
    throw error;
  }
}
