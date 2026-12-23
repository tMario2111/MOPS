import sodium from 'libsodium-wrappers-sumo';

const BASE64_VARIANT = 7;
const STORAGE_PREFIX = 'mops/contact-keys/v1/';
const STORAGE_KEY_CONTEXT = 'mops/contact-keys/v1';
const SAFETY_NUMBER_CONTEXT = 'mops/safety-number/v1';
const SAFETY_NUMBER_GROUPS_PER_USER = 6;

/** A user's public identity keys as the API returns them. */
export interface IdentityKeys {
  public_key: string;
  signing_public_key: string;
}

export interface ContactKeyRecord extends IdentityKeys {
  verified: boolean;
}

/** The identity keys this device has accepted, by contact user ID. */
export type ContactKeyRecords = Record<string, ContactKeyRecord>;

/**
 * - `new`: never seen on this device.
 * - `unverified`: matches the accepted keys, which were not compared out of band.
 * - `verified`: matches keys the user compared out of band.
 * - `changed`: differs from the accepted keys; nothing may be sent until accepted.
 */
export type ContactKeyStatus = 'new' | 'unverified' | 'verified' | 'changed';

export class ContactKeyStoreError extends Error {
  constructor(message: string, options?: { cause?: unknown }) {
    super(message, options);
    this.name = 'ContactKeyStoreError';
  }
}

export function contactKeyStatus(
  records: ContactKeyRecords,
  contactID: string,
  keys: IdentityKeys
): ContactKeyStatus {
  const record = Object.hasOwn(records, contactID) ? records[contactID] : undefined;
  if (!record) {
    return 'new';
  }
  if (
    record.public_key !== keys.public_key ||
    record.signing_public_key !== keys.signing_public_key
  ) {
    return 'changed';
  }
  return record.verified ? 'verified' : 'unverified';
}

/** Returns a copy of the records that accepts these keys for the contact. */
export function acceptContactKeys(
  records: ContactKeyRecords,
  contactID: string,
  keys: IdentityKeys,
  verified: boolean
): ContactKeyRecords {
  return {
    ...records,
    [contactID]: {
      public_key: keys.public_key,
      signing_public_key: keys.signing_public_key,
      verified,
    },
  };
}

/**
 * Accepts, as not verified, every contact this device has not seen before, so
 * that a later change to their keys can be detected. Returns the same object
 * when nothing is new.
 */
export function rememberNewContacts(
  records: ContactKeyRecords,
  contacts: Array<{ id: string; keys: IdentityKeys }>
): ContactKeyRecords {
  let next = records;
  for (const contact of contacts) {
    if (contactKeyStatus(next, contact.id, contact.keys) === 'new') {
      next = acceptContactKeys(next, contact.id, contact.keys, false);
    }
  }
  return next;
}

function storageName(userID: string): string {
  return STORAGE_PREFIX + userID;
}

/**
 * The records are encrypted with a key derived from the account's X25519
 * private key, so they can only be read or changed after signing in.
 */
async function storageKey(accountPrivateKey: Uint8Array): Promise<Uint8Array> {
  await sodium.ready;
  return sodium.crypto_generichash(
    sodium.crypto_aead_xchacha20poly1305_ietf_KEYBYTES,
    sodium.from_string(STORAGE_KEY_CONTEXT),
    accountPrivateKey
  );
}

function parseRecords(value: unknown): ContactKeyRecords {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    throw new Error('records are not an object');
  }
  const records: ContactKeyRecords = {};
  for (const [contactID, record] of Object.entries(value as Record<string, unknown>)) {
    const candidate = record as Partial<ContactKeyRecord> | null;
    if (
      typeof candidate?.public_key !== 'string' ||
      typeof candidate.signing_public_key !== 'string' ||
      typeof candidate.verified !== 'boolean'
    ) {
      throw new Error('record has an invalid shape');
    }
    records[contactID] = {
      public_key: candidate.public_key,
      signing_public_key: candidate.signing_public_key,
      verified: candidate.verified,
    };
  }
  return records;
}

/**
 * Loads this device's accepted contact keys. Throws `ContactKeyStoreError`
 * when saved records exist but cannot be decrypted or parsed.
 */
export async function loadContactKeys(
  userID: string,
  accountPrivateKey: Uint8Array
): Promise<ContactKeyRecords> {
  const saved = window.localStorage.getItem(storageName(userID));
  if (saved === null) {
    return {};
  }
  const key = await storageKey(accountPrivateKey);
  try {
    const { nonce, ciphertext } = JSON.parse(saved) as { nonce: string; ciphertext: string };
    const plaintext = sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(
      null,
      sodium.from_base64(ciphertext, BASE64_VARIANT),
      sodium.from_string(userID),
      sodium.from_base64(nonce, BASE64_VARIANT),
      key
    );
    return parseRecords(JSON.parse(sodium.to_string(plaintext)));
  } catch (cause) {
    throw new ContactKeyStoreError('Saved contact verifications could not be read.', { cause });
  } finally {
    sodium.memzero(key);
  }
}

/** Removes this device's contact verifications for an account, after it is deleted. */
export function forgetContactKeys(userID: string): void {
  window.localStorage.removeItem(storageName(userID));
}

export async function saveContactKeys(
  userID: string,
  accountPrivateKey: Uint8Array,
  records: ContactKeyRecords
): Promise<void> {
  const key = await storageKey(accountPrivateKey);
  try {
    const nonce = sodium.randombytes_buf(sodium.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES);
    const ciphertext = sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(
      JSON.stringify(records),
      sodium.from_string(userID),
      null,
      nonce,
      key
    );
    window.localStorage.setItem(
      storageName(userID),
      JSON.stringify({
        nonce: sodium.to_base64(nonce, BASE64_VARIANT),
        ciphertext: sodium.to_base64(ciphertext, BASE64_VARIANT),
      })
    );
  } finally {
    sodium.memzero(key);
  }
}

function decodePublicKey(value: string, length: number): Uint8Array | null {
  try {
    const bytes = sodium.from_base64(value, BASE64_VARIANT);
    return bytes.length === length ? bytes : null;
  } catch {
    return null;
  }
}

/**
 * Checks that the public keys the server returns for this account belong to the
 * private keys unlocked on this device. A mismatch means the server is handing
 * out keys this account cannot use, for example to intercept its messages.
 */
export async function matchesAccountKeys(
  keys: IdentityKeys,
  privateKeys: { x25519PrivateKey: Uint8Array; ed25519PrivateKey: Uint8Array }
): Promise<boolean> {
  await sodium.ready;
  const publicKey = decodePublicKey(keys.public_key, sodium.crypto_box_PUBLICKEYBYTES);
  const signingKey = decodePublicKey(keys.signing_public_key, sodium.crypto_sign_PUBLICKEYBYTES);
  if (
    !publicKey ||
    !signingKey ||
    privateKeys.x25519PrivateKey.length !== sodium.crypto_box_SECRETKEYBYTES ||
    privateKeys.ed25519PrivateKey.length !== sodium.crypto_sign_SECRETKEYBYTES
  ) {
    return false;
  }
  const expectedPublicKey = sodium.crypto_scalarmult_base(privateKeys.x25519PrivateKey);
  const expectedSigningKey = sodium.crypto_sign_ed25519_sk_to_pk(privateKeys.ed25519PrivateKey);
  try {
    return (
      sodium.memcmp(publicKey, expectedPublicKey) && sodium.memcmp(signingKey, expectedSigningKey)
    );
  } finally {
    sodium.memzero(expectedPublicKey);
    sodium.memzero(expectedSigningKey);
  }
}

/** Thirty digits that identify one user's identity keys. */
function identityDigits(userID: string, keys: IdentityKeys): string {
  const hash = sodium.crypto_hash_sha256(
    JSON.stringify([SAFETY_NUMBER_CONTEXT, userID, keys.public_key, keys.signing_public_key])
  );
  let digits = '';
  for (let group = 0; group < SAFETY_NUMBER_GROUPS_PER_USER; group++) {
    // Five bytes give a 40-bit number, which is exact in a double.
    let value = 0;
    for (const byte of hash.subarray(group * 5, group * 5 + 5)) {
      value = value * 256 + byte;
    }
    digits += String(value % 100000).padStart(5, '0');
  }
  return digits;
}

/**
 * A 60-digit number, in groups of five, derived from both users' identity keys.
 * Both users see the same number, so they can compare it out of band.
 */
export async function safetyNumber(
  first: { id: string; keys: IdentityKeys },
  second: { id: string; keys: IdentityKeys }
): Promise<string> {
  await sodium.ready;
  const halves = [identityDigits(first.id, first.keys), identityDigits(second.id, second.keys)];
  halves.sort();
  return halves.join('').replace(/(\d{5})(?=\d)/g, '$1 ');
}
