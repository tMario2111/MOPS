import { useEffect, useId, useRef, useState } from 'react';

import { safetyNumber, type ContactKeyStatus, type IdentityKeys } from '../lib/contact-keys';

export interface VerificationContact {
  id: string;
  username: string;
  keys: IdentityKeys;
}

const badgeStyles: Record<ContactKeyStatus, string> = {
  verified: 'border-accent/40 text-accent',
  unverified: 'border-line text-muted',
  new: 'border-line text-muted',
  changed: 'border-danger/50 text-danger',
};

const badgeLabels: Record<ContactKeyStatus, string> = {
  verified: 'Verified',
  unverified: 'Not verified',
  new: 'Not verified',
  changed: 'Key changed',
};

export function ContactKeyBadge({
  status,
  username,
  onClick,
}: {
  status: ContactKeyStatus;
  username: string;
  onClick: () => void;
}) {
  return (
    <button
      type="button"
      onClick={onClick}
      aria-label={`${badgeLabels[status]}. View the safety number for ${username}`}
      className={`inline-flex items-center rounded-full border px-2.5 py-1 text-[10px] transition hover:bg-field ${badgeStyles[status]}`}
    >
      {badgeLabels[status]}
    </button>
  );
}

export function KeyChangedNotice({
  username,
  onReview,
  onAccept,
}: {
  username: string;
  onReview: () => void;
  onAccept: () => void;
}) {
  return (
    <div
      className="mx-auto max-w-3xl rounded-xl border border-danger/40 bg-danger/10 p-4 text-xs leading-5"
      role="alert"
    >
      <p className="font-semibold text-danger">{username}&apos;s security key has changed.</p>
      <p className="mt-1 text-fg">
        If {username} did not reset their account, someone may be trying to read your messages.
        Compare the new safety number with {username} in person or on a call before you continue.
        Nothing can be sent until you accept the new key.
      </p>
      <div className="mt-3 flex flex-wrap gap-2">
        <button
          type="button"
          onClick={onReview}
          className="rounded-lg bg-accent px-3 py-1.5 font-medium text-on-accent hover:bg-accent-hover"
        >
          Compare safety number
        </button>
        <button
          type="button"
          onClick={onAccept}
          className="rounded-lg border border-line px-3 py-1.5 text-fg hover:bg-field"
        >
          Accept new key
        </button>
      </div>
    </div>
  );
}

export function SafetyNumberDialog({
  self,
  contact,
  status,
  onSetVerified,
  onClose,
}: {
  self: { id: string; keys: IdentityKeys };
  contact: VerificationContact;
  status: ContactKeyStatus;
  onSetVerified: (verified: boolean) => void;
  onClose: () => void;
}) {
  const [number, setNumber] = useState<string | null>(null);
  const [failed, setFailed] = useState(false);
  const titleID = useId();
  const closeButton = useRef<HTMLButtonElement>(null);
  // Primitive values keep the effect from rerunning on every render.
  const selfID = self.id;
  const selfPublicKey = self.keys.public_key;
  const selfSigningKey = self.keys.signing_public_key;
  const contactID = contact.id;
  const contactPublicKey = contact.keys.public_key;
  const contactSigningKey = contact.keys.signing_public_key;

  useEffect(() => {
    closeButton.current?.focus();
    function closeOnEscape(event: globalThis.KeyboardEvent) {
      if (event.key === 'Escape') onClose();
    }
    document.addEventListener('keydown', closeOnEscape);
    return () => document.removeEventListener('keydown', closeOnEscape);
  }, [onClose]);

  // The caller remounts the dialog (with a `key`) when the keys change.
  useEffect(() => {
    let active = true;
    safetyNumber(
      {
        id: selfID,
        keys: { public_key: selfPublicKey, signing_public_key: selfSigningKey },
      },
      {
        id: contactID,
        keys: { public_key: contactPublicKey, signing_public_key: contactSigningKey },
      }
    ).then(
      (value) => {
        if (active) setNumber(value);
      },
      () => {
        if (active) setFailed(true);
      }
    );
    return () => {
      active = false;
    };
  }, [contactID, contactPublicKey, contactSigningKey, selfID, selfPublicKey, selfSigningKey]);

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4">
      <div
        className="w-full max-w-md rounded-xl border border-line bg-card p-5 shadow-card"
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleID}
      >
        <h2 id={titleID} className="text-base font-semibold">
          Safety number with {contact.username}
        </h2>
        <p className="mt-2 text-xs leading-5 text-muted">
          Compare this number with {contact.username} in person or on a call you trust. If both
          screens show the same number, your messages are encrypted to the right person.
        </p>
        <p
          className="mt-4 rounded-lg bg-field px-4 py-3 text-center font-mono text-sm leading-7 tracking-wider"
          aria-label="Safety number"
        >
          {failed ? 'The safety number could not be calculated.' : (number ?? 'Calculating…')}
        </p>
        <p className="mt-3 text-[11px] text-muted">
          {status === 'verified'
            ? `You marked ${contact.username} as verified on this device.`
            : status === 'changed'
              ? `${contact.username}'s key changed since you last accepted it.`
              : `${contact.username} is not verified on this device.`}
        </p>
        <div className="mt-5 flex flex-wrap justify-end gap-2 text-xs">
          <button
            ref={closeButton}
            type="button"
            onClick={onClose}
            className="rounded-lg border border-line px-3 py-1.5 hover:bg-field"
          >
            Close
          </button>
          <button
            type="button"
            disabled={number === null}
            onClick={() => onSetVerified(status !== 'verified')}
            className="rounded-lg bg-accent px-3 py-1.5 font-medium text-on-accent hover:bg-accent-hover disabled:opacity-50"
          >
            {status === 'verified' ? 'Mark as not verified' : 'Mark as verified'}
          </button>
        </div>
      </div>
    </div>
  );
}
