import { useState } from 'react';
import type { FormEvent } from 'react';
import { Link, useNavigate } from 'react-router';

import { CodeBoxes } from '../components/code-boxes';
import {
  AuthLayout,
  CheckboxField,
  FormAlert,
  LockIcon,
  ShieldIcon,
  SubmitButton,
  TextField,
} from '../components/auth-layout';
import { ApiError } from '../lib/api';
import { emptyVerificationCode, VERIFICATION_CODE_LENGTH } from '../lib/email-verification';
import { isPasswordBlocked } from '../lib/password-blocklist';
import {
  finishPasswordReset,
  startPasswordReset,
  verifyPasswordResetCode,
} from '../lib/password-reset';

const MIN_PASSWORD_LENGTH = 12;

type Step =
  | { name: 'identify' }
  | { name: 'code'; resetID: string }
  | { name: 'password'; resetID: string; requiresTOTP: boolean };

export function meta() {
  return [
    { title: 'Reset your password' },
    { name: 'description', content: 'Reset a forgotten password' },
  ];
}

export default function ForgotPassword() {
  const navigate = useNavigate();
  const [step, setStep] = useState<Step>({ name: 'identify' });
  const [identifier, setIdentifier] = useState('');
  const [characters, setCharacters] = useState<string[]>(emptyVerificationCode);
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [totpCode, setTOTPCode] = useState('');
  const [acceptedLoss, setAcceptedLoss] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [isSubmitting, setIsSubmitting] = useState(false);

  function restart(message: string) {
    setStep({ name: 'identify' });
    setCharacters(emptyVerificationCode());
    setError(message);
  }

  async function submitIdentifier(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError(null);
    if (identifier.trim() === '') {
      setError('Enter your username or email.');
      return;
    }
    setIsSubmitting(true);
    try {
      const resetID = await startPasswordReset(identifier);
      setCharacters(emptyVerificationCode());
      setStep({ name: 'code', resetID });
    } catch (startError) {
      setError(startError instanceof Error ? startError.message : 'Could not start the reset.');
    } finally {
      setIsSubmitting(false);
    }
  }

  async function submitCode(event: FormEvent<HTMLFormElement>, resetID: string) {
    event.preventDefault();
    setError(null);
    const code = characters.join('');
    if (code.length !== VERIFICATION_CODE_LENGTH) {
      setError(`Enter all ${VERIFICATION_CODE_LENGTH} characters from the email.`);
      return;
    }
    setIsSubmitting(true);
    try {
      const { requiresTOTP } = await verifyPasswordResetCode(resetID, code);
      setStep({ name: 'password', resetID, requiresTOTP });
    } catch (verifyError) {
      if (verifyError instanceof ApiError && verifyError.status === 410) {
        restart('The code expired or was entered incorrectly too often. Start again.');
        return;
      }
      if (verifyError instanceof ApiError && verifyError.status === 400) {
        setCharacters(emptyVerificationCode());
        setError('That code is not correct. Check the email and try again.');
        return;
      }
      setError(verifyError instanceof Error ? verifyError.message : 'Could not check the code.');
    } finally {
      setIsSubmitting(false);
    }
  }

  async function submitPassword(
    event: FormEvent<HTMLFormElement>,
    resetID: string,
    requiresTOTP: boolean
  ) {
    event.preventDefault();
    setError(null);
    if (password.length < MIN_PASSWORD_LENGTH) {
      setError(`Your new password must be at least ${MIN_PASSWORD_LENGTH} characters.`);
      return;
    }
    if (password !== confirmPassword) {
      setError('The passwords do not match.');
      return;
    }
    if (requiresTOTP && totpCode.trim() === '') {
      setError('Enter an authenticator or recovery code.');
      return;
    }
    if (!acceptedLoss) {
      setError('Confirm that you understand what a reset changes.');
      return;
    }
    setIsSubmitting(true);
    try {
      let blocked = false;
      try {
        blocked = await isPasswordBlocked(password);
      } catch (blocklistError) {
        console.warn('Could not check the password against the blocklist', blocklistError);
      }
      if (blocked) {
        setError('This password is commonly used. Choose a different password.');
        return;
      }
      await finishPasswordReset({
        resetID,
        newPassword: password,
        totpCode: requiresTOTP ? totpCode.trim() : undefined,
      });
      void navigate('/login', {
        state: { resetMessage: 'Your password was reset. Sign in with your new password.' },
      });
    } catch (finishError) {
      if (
        finishError instanceof ApiError &&
        (finishError.status === 410 || finishError.status === 409)
      ) {
        restart('The reset expired. Start again to receive a new code.');
        return;
      }
      if (finishError instanceof ApiError && finishError.status === 401) {
        setError('That authenticator or recovery code was not accepted.');
        return;
      }
      if (finishError instanceof ApiError && finishError.status === 429) {
        setError('Too many incorrect codes. Please wait 15 minutes before trying again.');
        return;
      }
      setError(
        finishError instanceof Error ? finishError.message : 'Could not reset the password.'
      );
    } finally {
      setIsSubmitting(false);
    }
  }

  const footerNote = 'Your password never leaves this browser.';
  const backToLogin = (
    <p className="text-center text-[12px] text-muted">
      Remembered it?{' '}
      <Link className="font-medium text-accent hover:underline" to="/login">
        Sign in
      </Link>
    </p>
  );

  if (step.name === 'identify') {
    return (
      <AuthLayout
        icon={<LockIcon className="size-5" />}
        title="Forgot your password?"
        subtitle="We will email you a code to set a new one."
        footerNote={footerNote}
      >
        <form className="space-y-5" noValidate onSubmit={(event) => void submitIdentifier(event)}>
          <TextField
            id="identifier"
            label="Username or email"
            autoComplete="username"
            value={identifier}
            onChange={(event) => setIdentifier(event.target.value)}
          />
          {error && <FormAlert>{error}</FormAlert>}
          <SubmitButton pending={isSubmitting} idleLabel="Send code" pendingLabel="Sending..." />
          {backToLogin}
        </form>
      </AuthLayout>
    );
  }

  if (step.name === 'code') {
    return (
      <AuthLayout
        icon={<ShieldIcon className="size-5" />}
        title="Check your email"
        subtitle="If an account matches, we sent it a reset code."
        footerNote={footerNote}
      >
        <form
          className="space-y-5"
          noValidate
          onSubmit={(event) => void submitCode(event, step.resetID)}
        >
          <CodeBoxes
            ariaLabel="Password reset code"
            characters={characters}
            disabled={isSubmitting}
            kind="alphanumeric"
            length={VERIFICATION_CODE_LENGTH}
            onChange={setCharacters}
          />
          <p className="text-center text-[11px] text-muted">The code expires in 10 minutes.</p>
          {error && <FormAlert>{error}</FormAlert>}
          <SubmitButton pending={isSubmitting} idleLabel="Continue" pendingLabel="Checking..." />
          {backToLogin}
        </form>
      </AuthLayout>
    );
  }

  return (
    <AuthLayout
      icon={<LockIcon className="size-5" />}
      title="Choose a new password"
      subtitle="Your account gets new encryption keys."
      footerNote={footerNote}
    >
      <form
        className="space-y-4"
        noValidate
        onSubmit={(event) => void submitPassword(event, step.resetID, step.requiresTOTP)}
      >
        <div
          className="space-y-2 rounded-lg border border-danger/40 bg-danger-soft px-3.5 py-3 text-[12px] text-danger"
          role="note"
        >
          <p className="font-semibold">Resetting your password cannot recover your old keys.</p>
          <ul className="list-disc space-y-1 pl-4">
            <li>You will no longer be able to read your earlier messages and photos.</li>
            <li>
              Your contacts will see that your security key changed and need to accept the new one.
            </li>
            <li>Every device signed in to your account will be signed out.</li>
          </ul>
        </div>
        <TextField
          id="new-password"
          label="New password"
          type="password"
          autoComplete="new-password"
          hint={`At least ${MIN_PASSWORD_LENGTH} characters.`}
          value={password}
          onChange={(event) => setPassword(event.target.value)}
        />
        <TextField
          id="confirm-password"
          label="Confirm new password"
          type="password"
          autoComplete="new-password"
          value={confirmPassword}
          onChange={(event) => setConfirmPassword(event.target.value)}
        />
        {step.requiresTOTP && (
          <TextField
            id="totp-code"
            label="Authenticator or recovery code"
            autoComplete="one-time-code"
            value={totpCode}
            onChange={(event) => setTOTPCode(event.target.value.toUpperCase())}
          />
        )}
        <CheckboxField
          id="accept-loss"
          checked={acceptedLoss}
          onChange={(event) => setAcceptedLoss(event.target.checked)}
        >
          I understand that my earlier messages will no longer be readable.
        </CheckboxField>
        {error && <FormAlert>{error}</FormAlert>}
        <SubmitButton
          pending={isSubmitting}
          idleLabel="Reset password"
          pendingLabel="Resetting password..."
        />
      </form>
    </AuthLayout>
  );
}
