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

## TOTP encryption key

Optional TOTP two-factor authentication stores its secret and recovery-code
hashes in an AES-256-GCM encrypted vault in PostgreSQL. The encryption key is
`TOTP_ENCRYPTION_KEY`, encoded as base64 and decoding to exactly 32 random
bytes. It is separate from the OPAQUE server key and must be kept in the
deployment's secret manager, backed up securely, and never committed.

Changing or losing this key makes existing TOTP enrollments undecryptable.
Keep the key stable while any account has TOTP enabled. A key rotation requires
decrypting and re-encrypting every enrolled vault before replacing the old key.