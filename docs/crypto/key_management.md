```mermaid
flowchart TD
    PW["Password<br/>(user enters it)"]

    PW -->|"Argon2id<br/>+ random salt"| KEK["KEK<br/>(32-byte key)"]

    KEK -->|"XChaCha20-Poly1305<br/>(encrypt)"| W["Wrapped private keys<br/>(stored on server)"]

    PW -->|"OPAQUE"| AUTH["Login / register<br/>(password never sent)"]

    W -->|"download on login"| DEV["Any device<br/>that knows the password"]

    DEV -->|"Argon2id + decrypt<br/>(unwraps)"| PRIV["Plaintext private keys<br/>(in memory only)"]

    PRIV -->|"unwrap chat key<br/>with X25519"| CHAT["Chat key<br/>(per chat, per epoch)"]

    CHAT -->|"HKDF<br/>(per message)"| MSG["Message key"]
    MSG -->|"XChaCha20-Poly1305<br/>+ Ed25519 signature"| CT["Encrypted message<br/>sent to server"]
```

## Direct conversation message format

The browser creates a random 32-byte chat key for a new direct conversation.
It wraps the same key separately to each member with libsodium's
`crypto_box_seal` using that member's X25519 public key. The sealed-box output
contains its ephemeral public key and nonce, so the `wrapped_key` value holds
the complete base64url-encoded sealed box and `wrap_nonce` is empty. The
plaintext chat key is never sent to or stored by the server.

For each text message, the browser creates a UUID message ID and derives a
32-byte message key with HKDF-SHA256:

- Input key material: the 32-byte chat key.
- Salt: the epoch number encoded as its decimal UTF-8 string.
- Info: `mops/message/v1/<message_id>/<sender_id>`.

The browser encrypts UTF-8 text with XChaCha20-Poly1305 using a fresh
24-byte nonce. Associated data is the compact JSON array
`[chat_id, epoch, message_id, sender_id]`, encoded as UTF-8. Ciphertext,
nonce, and signature are base64url encoded before transport.

The sender signs the compact JSON array
`["mops/message/v1", chat_id, epoch, message_id, sender_id, type, nonce, ciphertext]`
with its Ed25519 private key. The recipient verifies this signature against
the sender's published Ed25519 key before decrypting. The server stores and
returns only the ciphertext, nonce, signature, IDs, type, epoch, and
timestamps; it rejects a text/plain field on the message-send endpoint.

Chat keys and decrypted account private keys live only in browser memory for
the authenticated tab. Logging out clears the account keys. A page refresh
requires signing in again to restore them.

The [in-app privacy summary](../architecture/privacy-summary.md) explains these
properties, the visible metadata, and the absence of forward secrecy to users.

## Group conversations

Groups use the same chat keys, wrapping and message format as direct
conversations; see [groups](../architecture/groups.md) for the API.

- The creator's browser creates the epoch 1 chat key and seals one copy to each
  member, the creator included.
- Message keys, encryption, associated data and signatures are exactly those of
  direct conversations. The recipient verifies each message against the
  sender's Ed25519 key from the group's member list.

### Group info

The group name and description are encrypted so the server cannot read them.
The browser serialises `{"name": ..., "description": ...}` as JSON and encrypts
it with XChaCha20-Poly1305 under an info key derived with HKDF-SHA256:

- Input key material: the chat key of the epoch named in `info_epoch`.
- Salt: that epoch as its decimal UTF-8 string.
- Info: `mops/group-info/v1/<chat_id>`.

A separate key keeps the info and messages from ever sharing a key and nonce.
Associated data is the compact JSON array `[chat_id, epoch]`. The member who
wrote it signs the compact JSON array
`["mops/group-info/v1", chat_id, epoch, updated_by, nonce, ciphertext]` with
their Ed25519 key. Members verify the signature against `updated_by`'s key
before decrypting, so the server can neither read nor forge the name.

A signature can only be checked while the signer's Ed25519 key exists. When the
signer deletes their account or resets their password, the server clears
`info_updated_by` and sets `rotation_required`, and returns the info with
`updated_by: null`. Members then decrypt it without a signature check. The
authenticated encryption still proves that it was written by someone holding
the chat key, which the server does not have, but not which member. The next
key rotation encrypts the info again and signs it with the rotating member's
key. The client accepts unsigned info only when `updated_by` is null; info that
names a signer whose key is unknown is shown as unverified.

Names are 1–64 characters and descriptions at most 500, checked by the client;
the server only limits the ciphertext to 8 KB.

## Contact identity verification

Covers `FR-KEY-10` and `NFR-SEC-08`. The server distributes every user's public
X25519 and Ed25519 keys, so a server that substituted a contact's keys could
read the conversation. The client therefore lets users check those keys.

### Safety number

For each of the two users the client hashes the compact JSON array
`["mops/safety-number/v1", user_id, x25519_public_key, ed25519_public_key]`
with SHA-256. Each of the first six 5-byte chunks of the hash, read as a
big-endian integer modulo 100000, gives five digits. The two 30-digit halves
are sorted and joined, so both users see the same 60 digits, shown in groups
of five. Users compare the number in person or on a call and can then mark the
contact as verified.

### Accepted keys and key changes

Each device remembers the keys it accepted for every contact:

- The first time a contact's keys are seen, they are accepted as **not
  verified** (trust on first use).
- Marking a contact as verified, or as not verified, updates that record.
- When the server later returns different keys, the contact is shown as **key
  changed**. Sending messages and opening a new conversation with that contact
  are blocked until the user accepts the new keys, either directly or by
  comparing the new safety number and marking it as verified.

The records live in `localStorage` under `mops/contact-keys/v1/<user_id>`. They
are encrypted with XChaCha20-Poly1305 under a key derived from the account's
X25519 private key with keyed BLAKE2b (context `mops/contact-keys/v1`), with the
user ID as associated data. They can only be read after signing in, and the
contact list is not visible to someone who only has access to the browser
profile. Records that cannot be decrypted are discarded with a warning, and
every contact is then shown as not verified.

### Limitations

- Verification is per device. A new browser, another device, or cleared site
  data starts again from trust on first use.
- A key the server substitutes before the first contact is accepted as not
  verified. Only comparing safety numbers detects it.
- Received messages are verified against the keys the server currently returns.
  After a key change they are still shown, under the warning.

### Own account keys

The chat page also checks the account's own public keys returned by
`GET /api/auth/keys`: the X25519 key must equal the base-point multiplication of
the unlocked X25519 private key, and the Ed25519 key must equal the public half
of the unlocked Ed25519 secret key. On a mismatch the page shows an error and
loads no conversations, because new chat keys would otherwise be wrapped to, and
the user's own messages verified with, keys the server chose.

## Password change and reset

The account password only wraps the private keys; it is not part of any chat
key. See [authentication](../architecture/authentication.md#password-change)
for the protocol.

- **Change.** The client unwraps the private keys with the current password and
  wraps them again with the new one, under a new Argon2id salt and new nonces.
  The public keys stay the same, and the server refuses a change that alters
  them. Contacts see no key change and every chat key stays valid.
- **Reset.** The old wrapped keys cannot be opened, so the client generates new
  X25519 and Ed25519 key pairs. The server deletes the chat keys that were
  sealed to the old X25519 key, since nobody can open them, and marks each of
  the user's active conversations with `rotation_required`. Messages encrypted
  under the old chat keys stay on the server but can no longer be read by the
  account. Other members can still read them with their own copies of the old
  keys.

After a reset, sending in an affected conversation answers `409` until the key
is rotated:

- **Direct conversations.** The first member to open the conversation, once
  they have accepted the new contact keys, creates a new chat key, seals it to
  both members' current X25519 keys, and sends it with
  `POST /api/chats/:id/rotate` and `{ "expected_epoch", "wrapped_keys" }`. A
  compare-and-swap on the epoch lets only the first rotation through.
- **Groups.** The lazy rotation after a member leaves is reused; see
  [groups](../architecture/groups.md#leaving).

The contact who did not reset sees **key changed** and must accept the new keys
before the conversation can be rotated or used.

## Account deletion

Deleting an account removes its wrapped private keys, its public keys and every
chat key sealed to it; see
[authentication](../architecture/authentication.md#account-deletion). Its
direct conversations are deleted with their messages and attachments. In each
group it was in, its messages are deleted and the key is rotated lazily, as when
a member leaves, because the deleted account knew the current key. Copies of
old chat keys and decrypted messages that other members already hold are
outside the server's reach.

## TOTP encryption key

Optional TOTP two-factor authentication stores its secret and recovery-code
hashes in an AES-256-GCM encrypted vault in PostgreSQL. The encryption key is
`TOTP_ENCRYPTION_KEY`, encoded as base64 and decoding to exactly 32 random
bytes. It is separate from the OPAQUE server key and must be kept in the
deployment's secret manager, backed up securely, and never committed.

Changing or losing this key makes existing TOTP enrollments undecryptable.
Keep the key stable while any account has TOTP enabled. A key rotation requires
decrypting and re-encrypting every enrolled vault before replacing the old key.