import { ApiError, apiRequest } from './api';
import { forgetContactKeys } from './contact-keys';
import {
  clearOpaqueSecrets,
  finishOpaqueLogin,
  OpaqueProtocolError,
  startOpaqueLogin,
} from './crypto';
import { clearActivePrivateKeys } from './crypto-session';
import { IncorrectPasswordError } from './password-change';

interface AccountDeletionStartResponse {
  deletion_id: string;
  opaque_response: string;
}

/**
 * Permanently deletes the signed-in account.
 *
 * The password is proven with an OPAQUE login, so it never leaves the browser.
 * Once the account is deleted, the keys unlocked in this tab and the contact
 * verifications saved on this device are cleared as well.
 */
export async function deleteAccount(input: {
  userID: string;
  username: string;
  password: string;
  totpCode?: string;
}): Promise<void> {
  const login = await startOpaqueLogin(input.password);
  const start = await apiRequest<AccountDeletionStartResponse>('/api/auth/account/delete/start', {
    body: { opaque_request: login.request },
  });

  let loginResult;
  try {
    loginResult = await finishOpaqueLogin(login.session, start.opaque_response);
  } catch (error) {
    if (error instanceof OpaqueProtocolError) throw new IncorrectPasswordError();
    throw error;
  }
  clearOpaqueSecrets(loginResult);

  try {
    await apiRequest('/api/auth/account/delete/finish', {
      body: {
        deletion_id: start.deletion_id,
        opaque_finish: loginResult.finish,
        username: input.username,
        totp_code: input.totpCode ?? '',
      },
    });
  } catch (error) {
    if (error instanceof ApiError && error.message === 'current password is incorrect') {
      throw new IncorrectPasswordError();
    }
    throw error;
  }
  clearActivePrivateKeys();
  forgetContactKeys(input.userID);
}
