import { useState } from 'react';
import type { FormEvent } from 'react';
import { Link, useLocation, useNavigate } from 'react-router';

import { CodeBoxes } from '../components/code-boxes';
import {
  AuthLayout,
  CheckboxField,
  FormAlert,
  LockIcon,
  SubmitButton,
  TextField,
} from '../components/auth-layout';
import { ApiError, apiRequest, getFormValue } from '../lib/api';
import { emptyCodeInput } from '../lib/code-input';
import {
  OpaqueProtocolError,
  decryptAccountKeys,
  type KeyWrapParams,
  clearOpaqueSecrets,
  finishOpaqueLogin,
  startOpaqueLogin,
} from '../lib/crypto';
import { clearActivePrivateKeys, setActivePrivateKeys } from '../lib/crypto-session';

export function meta() {
  return [{ title: 'Log in' }, { name: 'description', content: 'Log in to Chat App' }];
}

interface LoginStartResult {
  login_id: string;
  opaque_response: string;
}

interface LoginFinishResult {
  user_id?: string;
  requires_totp?: boolean;
  challenge_id?: string;
}

interface AccountKeysResponse {
  public_key: string;
  signing_public_key: string;
  wrapped_x25519_private_key: string;
  wrapped_ed25519_private_key: string;
  key_wrap_nonce: string;
  key_wrap_salt: string;
  key_wrap_params: KeyWrapParams;
}

const INVALID_CREDENTIALS = 'Invalid username or password.';
const USERNAME_PATTERN = /^(?=.{4,64}$)(?!_)(?!.*_$)(?!.*__)[a-z0-9_]+$/;
const TOTP_CODE_LENGTH = 6;

export default function Login() {
  const navigate = useNavigate();
  const location = useLocation();
  const [isSubmitting, setIsSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [totpChallengeID, setTotpChallengeID] = useState<string | null>(null);
  const [totpCharacters, setTotpCharacters] = useState(() => emptyCodeInput(TOTP_CODE_LENGTH));
  const [recoveryCode, setRecoveryCode] = useState('');
  const [usingRecoveryCode, setUsingRecoveryCode] = useState(false);
  const [pendingPassword, setPendingPassword] = useState('');
  const registeredUsername = getRegisteredUsername(location.state);
  const resetMessage = getStateString(location.state, 'resetMessage');

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError(null);

    const formData = new FormData(event.currentTarget);
    const username = getFormValue(formData, 'username').trim();
    const password = getFormValue(formData, 'password');
    if (!USERNAME_PATTERN.test(username) || password === '') {
      setError('Enter your username and password.');
      return;
    }
    if (password.length < 12) {
      setError('Password must be at least 12 characters.');
      return;
    }

    setIsSubmitting(true);
    try {
      const login = await startOpaqueLogin(password);
      const start = await apiRequest<LoginStartResult>('/api/auth/login/start', {
        body: { username, opaque_request: login.request },
      });
      if (typeof start.login_id !== 'string' || typeof start.opaque_response !== 'string') {
        throw new Error('The server returned an invalid login response.');
      }

      // A wrong password makes the client reject the server's OPAQUE response.
      const opaqueResult = await finishOpaqueLogin(login.session, start.opaque_response);
      try {
        const finish = await apiRequest<LoginFinishResult>('/api/auth/login/finish', {
          body: { login_id: start.login_id, opaque_finish: opaqueResult.finish },
        });
        if (finish.requires_totp) {
          if (typeof finish.challenge_id !== 'string') {
            throw new Error('The server returned an invalid two-factor challenge.');
          }
          setTotpChallengeID(finish.challenge_id);
          setPendingPassword(password);
          setTotpCharacters(emptyCodeInput(TOTP_CODE_LENGTH));
          setRecoveryCode('');
          setUsingRecoveryCode(false);
          setError(null);
          return;
        }
      } finally {
        clearOpaqueSecrets(opaqueResult);
      }

      await unlockAccountKeys(password);
      void navigate('/friends');
    } catch (loginError) {
      setError(toLoginMessage(loginError));
    } finally {
      setIsSubmitting(false);
    }
  }

  async function handleTOTPSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError(null);
    const code = usingRecoveryCode ? recoveryCode.trim() : totpCharacters.join('');
    if (
      totpChallengeID === null ||
      (usingRecoveryCode ? code === '' : code.length !== TOTP_CODE_LENGTH)
    ) {
      setError('Enter your authenticator or recovery code.');
      return;
    }

    setIsSubmitting(true);
    let secondFactorAccepted = false;
    try {
      await apiRequest('/api/auth/login/totp', {
        body: { challenge_id: totpChallengeID, code },
      });
      secondFactorAccepted = true;
      if (pendingPassword === '') {
        throw new Error('Your sign-in expired. Please sign in again.');
      }
      await unlockAccountKeys(pendingPassword);
      setPendingPassword('');
      void navigate('/friends');
    } catch (loginError) {
      if (secondFactorAccepted) {
        setPendingPassword('');
        setTotpChallengeID(null);
      }
      if (loginError instanceof ApiError && loginError.status === 410) {
        setTotpChallengeID(null);
        setPendingPassword('');
        setTotpCharacters(emptyCodeInput(TOTP_CODE_LENGTH));
        setRecoveryCode('');
        setError('This sign-in attempt has expired. Please sign in again.');
      } else if (loginError instanceof ApiError && loginError.status === 401) {
        setTotpCharacters(emptyCodeInput(TOTP_CODE_LENGTH));
        setRecoveryCode('');
        setError('That code was not accepted. Check it and try again.');
      } else if (loginError instanceof ApiError && loginError.status === 429) {
        setTotpChallengeID(null);
        setPendingPassword('');
        setTotpCharacters(emptyCodeInput(TOTP_CODE_LENGTH));
        setRecoveryCode('');
        setError('Too many incorrect codes. For your security, sign in again in 15 minutes.');
      } else {
        setError(toLoginMessage(loginError));
      }
    } finally {
      setIsSubmitting(false);
    }
  }

  async function unlockAccountKeys(password: string): Promise<void> {
    try {
      const response = await apiRequest<AccountKeysResponse>('/api/auth/keys', { method: 'GET' });
      const privateKeys = await decryptAccountKeys(password, {
        publicX25519Key: response.public_key,
        publicEd25519Key: response.signing_public_key,
        wrappedX25519PrivateKey: response.wrapped_x25519_private_key,
        wrappedEd25519PrivateKey: response.wrapped_ed25519_private_key,
        keyWrapNonce: response.key_wrap_nonce,
        keyWrapSalt: response.key_wrap_salt,
        keyWrapParams: response.key_wrap_params,
      });
      setActivePrivateKeys(privateKeys);
    } catch (keyError) {
      clearActivePrivateKeys();
      try {
        await apiRequest('/api/auth/logout');
      } catch (logoutError) {
        if (!(logoutError instanceof ApiError && logoutError.status === 401)) {
          console.error(
            'Could not close the session after account-key unlock failed.',
            logoutError
          );
          throw new Error(
            'Could not unlock your private keys or close the sign-in session. Please try again.',
            { cause: keyError }
          );
        }
      }
      throw new Error('Could not unlock your private keys. Please sign in again.', {
        cause: keyError,
      });
    }
  }

  return (
    <AuthLayout
      icon={<LockIcon className="size-5" />}
      title={totpChallengeID ? 'Two-step verification' : 'Welcome back'}
      subtitle={
        totpChallengeID
          ? 'Enter a code from your authenticator app or use a recovery code.'
          : 'Sign in to your private space.'
      }
      footerNote="Your conversations stay end-to-end encrypted."
    >
      <form
        className="space-y-4"
        onSubmit={(event) => {
          if (totpChallengeID) {
            void handleTOTPSubmit(event);
          } else {
            void handleSubmit(event);
          }
        }}
      >
        {!totpChallengeID && registeredUsername && (
          <p className="rounded-lg bg-accent-soft px-3 py-2 text-sm text-accent" role="status">
            Account created for {registeredUsername}. You can sign in now.
          </p>
        )}
        {!totpChallengeID && resetMessage && (
          <p className="rounded-lg bg-accent-soft px-3 py-2 text-sm text-accent" role="status">
            {resetMessage}
          </p>
        )}

        {totpChallengeID ? (
          <div className="space-y-3">
            {usingRecoveryCode ? (
              <TextField
                id="totp-recovery-code"
                name="totp-recovery-code"
                label="Recovery code"
                type="text"
                autoComplete="one-time-code"
                placeholder="Enter a recovery code"
                value={recoveryCode}
                onChange={(event) => setRecoveryCode(event.target.value.toUpperCase())}
              />
            ) : (
              <>
                <p className="text-center text-[12px] text-muted">Authenticator code</p>
                <CodeBoxes
                  ariaLabel="Authenticator code"
                  characters={totpCharacters}
                  kind="numeric"
                  length={TOTP_CODE_LENGTH}
                  onChange={setTotpCharacters}
                />
              </>
            )}
            <button
              className="block w-full text-center text-[12px] font-medium text-accent hover:underline"
              type="button"
              onClick={() => {
                setUsingRecoveryCode((usingRecovery) => !usingRecovery);
                setTotpCharacters(emptyCodeInput(TOTP_CODE_LENGTH));
                setRecoveryCode('');
                setError(null);
              }}
            >
              {usingRecoveryCode ? 'Use an authenticator code' : 'Use a recovery code'}
            </button>
          </div>
        ) : (
          <>
            <TextField
              id="username"
              label="Username"
              type="text"
              autoComplete="username"
              placeholder="Enter your username"
              defaultValue={registeredUsername ?? ''}
              required
            />

            <TextField
              id="password"
              label="Password"
              type="password"
              autoComplete="current-password"
              placeholder="Enter your password"
              trailingLock
              required
            />

            <div className="flex items-center justify-between pt-1">
              <CheckboxField id="remember" defaultChecked>
                Remember this device
              </CheckboxField>
              <Link
                className="text-[11px] font-medium text-accent hover:underline"
                to="/forgot-password"
              >
                Forgot password?
              </Link>
            </div>
          </>
        )}

        {error && <FormAlert>{error}</FormAlert>}

        <div className="pt-2">
          <SubmitButton
            pending={isSubmitting}
            idleLabel={totpChallengeID ? 'Verify and sign in' : 'Sign in'}
            pendingLabel={totpChallengeID ? 'Verifying code...' : 'Signing in...'}
          />
        </div>

        <p className="pt-1 text-center text-[13px] text-muted">
          {totpChallengeID ? (
            <button
              className="font-medium text-accent hover:underline"
              type="button"
              onClick={() => {
                setTotpChallengeID(null);
                setTotpCharacters(emptyCodeInput(TOTP_CODE_LENGTH));
                setRecoveryCode('');
                setUsingRecoveryCode(false);
                setError(null);
              }}
            >
              Restart sign in
            </button>
          ) : (
            <>
              New to Still?{' '}
              <Link className="font-medium text-accent hover:underline" to="/">
                Create an account
              </Link>
            </>
          )}
        </p>
      </form>
    </AuthLayout>
  );
}

function toLoginMessage(error: unknown): string {
  if (error instanceof OpaqueProtocolError) {
    return INVALID_CREDENTIALS;
  }
  if (error instanceof ApiError) {
    return error.status === 401 ? INVALID_CREDENTIALS : error.message;
  }
  return error instanceof Error ? error.message : 'Login failed. Please try again.';
}

function getRegisteredUsername(state: unknown): string | null {
  return getStateString(state, 'registeredUsername');
}

function getStateString(state: unknown, key: string): string | null {
  if (typeof state === 'object' && state !== null && key in state) {
    const value: unknown = (state as Record<string, unknown>)[key];
    return typeof value === 'string' ? value : null;
  }
  return null;
}
