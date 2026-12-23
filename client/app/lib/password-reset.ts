import { apiRequest } from './api';
import {
  clearOpaqueSecrets,
  finishOpaqueRegistration,
  generateAccountKeys,
  startOpaqueRegistration,
} from './crypto';

/**
 * Sends a reset code to the account's email. The server answers the same way
 * whether or not the username or email exists.
 */
export async function startPasswordReset(identifier: string): Promise<string> {
  const result = await apiRequest<{ reset_id: string }>('/api/auth/password/reset/start', {
    body: { identifier: identifier.trim() },
  });
  if (typeof result.reset_id !== 'string') {
    throw new Error('The server returned an invalid reset response.');
  }
  return result.reset_id;
}

/** Checks the emailed code and reports whether a second factor will be needed. */
export async function verifyPasswordResetCode(
  resetID: string,
  code: string
): Promise<{ requiresTOTP: boolean }> {
  const result = await apiRequest<{ verified: boolean; requires_totp: boolean }>(
    '/api/auth/password/reset/verify',
    { body: { reset_id: resetID, code } }
  );
  return { requiresTOTP: result.requires_totp === true };
}

/**
 * Finishes the reset with a new password and a new identity.
 *
 * The old private keys were wrapped with the forgotten password and cannot be
 * recovered, so new identity keys are generated and wrapped here. The new
 * password and private keys never leave the browser.
 */
export async function finishPasswordReset(input: {
  resetID: string;
  newPassword: string;
  totpCode?: string;
}): Promise<void> {
  const registration = await startOpaqueRegistration(input.newPassword);
  const start = await apiRequest<{ opaque_response: string }>('/api/auth/password/reset/register', {
    body: { reset_id: input.resetID, opaque_request: registration.request },
  });
  const keys = await generateAccountKeys(input.newPassword);
  const result = await finishOpaqueRegistration(registration.session, start.opaque_response);
  clearOpaqueSecrets(result);

  await apiRequest('/api/auth/password/reset/finish', {
    body: {
      reset_id: input.resetID,
      opaque_record: result.record,
      totp_code: input.totpCode ?? '',
      public_key: keys.publicX25519Key,
      signing_public_key: keys.publicEd25519Key,
      wrapped_x25519_private_key: keys.wrappedX25519PrivateKey,
      wrapped_ed25519_private_key: keys.wrappedEd25519PrivateKey,
      key_wrap_nonce: keys.keyWrapNonce,
      key_wrap_salt: keys.keyWrapSalt,
      key_wrap_params: keys.keyWrapParams,
    },
  });
}
