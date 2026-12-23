// @vitest-environment jsdom

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { ApiError } from '../lib/api';
import { cleanup, click, render, setInputValue, submit } from '../../test/test-utils';
import ForgotPassword, { meta } from './forgot-password';

const mocks = vi.hoisted(() => ({
  navigate: vi.fn(),
  startPasswordReset: vi.fn(),
  verifyPasswordResetCode: vi.fn(),
  finishPasswordReset: vi.fn(),
  isPasswordBlocked: vi.fn(),
}));

vi.mock('../lib/password-reset', () => ({
  startPasswordReset: mocks.startPasswordReset,
  verifyPasswordResetCode: mocks.verifyPasswordResetCode,
  finishPasswordReset: mocks.finishPasswordReset,
}));

vi.mock('../lib/password-blocklist', () => ({
  isPasswordBlocked: mocks.isPasswordBlocked,
}));

vi.mock('react-router', async () => {
  const React = await import('react');
  return {
    Link: (props: { to: string; children: import('react').ReactNode }) =>
      React.createElement('a', { href: props.to }, props.children),
    useNavigate: () => mocks.navigate,
  };
});

const RESET_CODE = 'A1B2C3D4';

describe('ForgotPassword', () => {
  let container: HTMLElement | undefined;

  beforeEach(() => {
    Object.values(mocks).forEach((mock) => mock.mockReset());
    mocks.startPasswordReset.mockResolvedValue('reset-id');
    mocks.verifyPasswordResetCode.mockResolvedValue({ requiresTOTP: false });
    mocks.finishPasswordReset.mockResolvedValue(undefined);
    mocks.isPasswordBlocked.mockResolvedValue(false);
  });

  afterEach(() => {
    if (container) cleanup(container);
    container = undefined;
  });

  function input(id: string): HTMLInputElement {
    const element = container?.querySelector<HTMLInputElement>(`#${id}`);
    if (!element) throw new Error(`Missing input: ${id}`);
    return element;
  }

  async function submitForm() {
    const form = container?.querySelector('form');
    if (!form) throw new Error('Missing form');
    await submit(form);
  }

  async function enterCode() {
    const boxes = container?.querySelectorAll<HTMLInputElement>(
      '[aria-label^="Password reset code character"]'
    );
    if (!boxes || boxes.length !== RESET_CODE.length) throw new Error('Missing code boxes');
    RESET_CODE.split('').forEach((character, index) => setInputValue(boxes[index], character));
    await submitForm();
  }

  async function reachPasswordStep() {
    container = render(<ForgotPassword />).container;
    setInputValue(input('identifier'), 'test_user');
    await submitForm();
    await enterCode();
  }

  function fillPassword(password = 'a new long password', confirm = password) {
    setInputValue(input('new-password'), password);
    setInputValue(input('confirm-password'), confirm);
  }

  it('has a page title', () => {
    expect(meta()[0]).toEqual({ title: 'Reset your password' });
  });

  it('resets the password after the code and an explicit confirmation', async () => {
    await reachPasswordStep();
    expect(mocks.startPasswordReset).toHaveBeenCalledWith('test_user');
    expect(mocks.verifyPasswordResetCode).toHaveBeenCalledWith('reset-id', RESET_CODE);
    expect(container?.textContent).toContain(
      'You will no longer be able to read your earlier messages'
    );
    expect(container?.querySelector('#totp-code')).toBeNull();

    fillPassword();
    await submitForm();
    expect(container?.textContent).toContain('Confirm that you understand what a reset changes.');
    expect(mocks.finishPasswordReset).not.toHaveBeenCalled();

    click(input('accept-loss'));
    await submitForm();
    expect(mocks.finishPasswordReset).toHaveBeenCalledWith({
      resetID: 'reset-id',
      newPassword: 'a new long password',
      totpCode: undefined,
    });
    expect(mocks.navigate).toHaveBeenCalledWith('/login', {
      state: { resetMessage: 'Your password was reset. Sign in with your new password.' },
    });
  });

  it('asks for the second factor when the account uses TOTP', async () => {
    mocks.verifyPasswordResetCode.mockResolvedValue({ requiresTOTP: true });
    await reachPasswordStep();
    fillPassword();
    click(input('accept-loss'));
    await submitForm();
    expect(container?.textContent).toContain('Enter an authenticator or recovery code.');

    setInputValue(input('totp-code'), 'aaaa-bbbb');
    await submitForm();
    expect(mocks.finishPasswordReset).toHaveBeenCalledWith(
      expect.objectContaining({ totpCode: 'AAAA-BBBB' })
    );
  });

  it('validates the new password locally', async () => {
    await reachPasswordStep();
    click(input('accept-loss'));
    fillPassword('too short');
    await submitForm();
    expect(container?.textContent).toContain('at least 12 characters');

    fillPassword('a new long password', 'something different');
    await submitForm();
    expect(container?.textContent).toContain('The passwords do not match.');

    mocks.isPasswordBlocked.mockResolvedValue(true);
    fillPassword();
    await submitForm();
    expect(container?.textContent).toContain('This password is commonly used.');
    expect(mocks.finishPasswordReset).not.toHaveBeenCalled();
  });

  it('reports a wrong code and starts over when the reset expires', async () => {
    mocks.verifyPasswordResetCode.mockRejectedValueOnce(new ApiError('invalid reset code', 400));
    await reachPasswordStep();
    expect(container?.textContent).toContain('That code is not correct.');

    mocks.verifyPasswordResetCode.mockRejectedValueOnce(new ApiError('expired', 410));
    await enterCode();
    expect(container?.textContent).toContain('Start again.');
    expect(container?.querySelector('#identifier')).not.toBeNull();
  });

  it('shows a rejected second factor', async () => {
    mocks.verifyPasswordResetCode.mockResolvedValue({ requiresTOTP: true });
    mocks.finishPasswordReset.mockRejectedValue(new ApiError('incorrect', 401));
    await reachPasswordStep();
    fillPassword();
    setInputValue(input('totp-code'), '123456');
    click(input('accept-loss'));
    await submitForm();
    expect(container?.textContent).toContain(
      'That authenticator or recovery code was not accepted.'
    );
  });
});
