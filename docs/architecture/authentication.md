# Authentication and Session Implementation

This document records the current authentication design and the compatibility
constraints that future changes must preserve.

Related documentation:

- [Requirements](../planning/requirements.md)
- [Key management](../crypto/key_management.md)

## Overview

The application uses OPAQUE for password authentication. Passwords are
processed in the browser and are never sent to the server. The server stores
an OPAQUE registration record and uses it to verify login attempts.

The implementation consists of:

- Browser-side OPAQUE registration and login helpers.
- Go/Gin authentication endpoints.
- PostgreSQL/Bun user storage.
- Badger-backed temporary authentication state.
- Badger-backed authenticated sessions.
- HttpOnly session cookies.
- Client-side encrypted account private keys.

## OPAQUE implementation

The client uses `@serenity-kit/opaque-p256`. The server uses
`github.com/bytemare/opaque`.

The client and server must use compatible OPAQUE implementations and matching
protocol parameters. The client uses the P-256 OPAQUE suite. The Go server is
configured with:

```go
OPRF: opaque.P256Sha256
AKE:  opaque.P256Sha256
KDF:  crypto.SHA256
MAC:  crypto.SHA256
Hash: crypto.SHA256
KSF:  ksf.Argon2id
```

The Argon2id parameters must remain compatible with the client:

```text
time:        3
memory:      65536 KiB
parallelism: 4
```

Changing the OPAQUE implementation, suite, key-stretching function, or server
key material can make existing registrations unusable.

## Credential identifier

OPAQUE registration records are bound to a credential identifier. This
identifier must be identical during registration and every subsequent login.

The current implementation uses the username as the credential identifier:

```go
// Registration
credentialIdentifier := []byte(request.Username)

// Login
CredentialIdentifier: []byte(user.Username)
```

The email remains a separate database field and may be used for contact
information, verification, password recovery, or notifications.

The login lookup field and OPAQUE credential identifier are separate concepts.
If login is changed to email lookup, the server must still use the original
username as the OPAQUE credential identifier for accounts registered with
usernames.

Changing the credential identifier after registration requires users to
register new OPAQUE credentials.

Usernames are validated on both the client and server. They must be 4–64
characters and contain only lowercase ASCII letters, digits, and underscores.
An underscore cannot be the first or last character, and consecutive
underscores are not allowed.

## Registration flow

The account is not created until both the email verification and the client-side
OPAQUE registration are complete. The exact sequence is:

1. The client validates the form locally and calls
   `opaque.client.startRegistration(password)`. The password remains in the
   browser.
2. The client sends the first request:

   ```http
   POST /api/auth/register/start
   Content-Type: application/json

   {
     "username": "mario_123",
     "email": "mario@example.com",
     "opaque_request": "<base64url OPAQUE registration request>"
   }
   ```

   The server validates the identity, creates the OPAQUE registration response,
   generates an 8-character uppercase alphanumeric verification code, stores
   only its hash in temporary Badger state, and atomically reserves the
   normalized username and email for the pending registration. The reservations
   have the same 10-minute TTL as the registration state. It prints the mock
   email code in the server terminal and returns:

   ```json
   {
     "registration_id": "<uuid>",
     "opaque_response": "<base64url OPAQUE registration response>"
   }
   ```

3. The client processes `opaque_response` locally with
   `opaque.client.finishRegistration`. It also generates the account identity
   keys and wraps the private keys locally. The resulting OPAQUE record and
   encrypted key material are held in browser route state; no account is
   created yet.
4. The user enters the code and the client sends:

   ```http
   POST /api/auth/register/verify
   Content-Type: application/json

   {
     "registration_id": "<uuid>",
     "code": "A1B2C3D4"
   }
   ```

   On success, the server marks the pending registration as email-verified and
   returns:

   ```json
   { "verified": true }
   ```

   The code expires after 10 minutes. Each invalid code increments the
   attempt count and the response includes the remaining attempt count:

   ```json
   {
     "error": "invalid verification code",
     "attempts_remaining": 2
   }
   ```

   After the third invalid attempt, the pending registration is deleted and
   the server returns `410 Gone`. The client disables further code entry and
   submission, and prompts the user to start registration again for a new
   code. An expired or missing registration also returns `410 Gone`.

   A second registration cannot reserve the same username or email while a
   pending registration is active; the server returns `409 Conflict` and
   identifies whether the username or email is already pending. The reservation
   is released when registration finishes successfully or when the pending
   registration is invalidated. If the user abandons the flow, the reservation
   expires with the 10-minute Badger TTL, after which registration can be
   started again.
5. Only after successful verification does the client send the final request:

   ```http
   POST /api/auth/register/finish
   Content-Type: application/json

   {
     "registration_id": "<uuid>",
     "opaque_record": "<base64url OPAQUE registration record>",
     "public_key": "<base64url public X25519 key>",
     "signing_public_key": "<base64url public Ed25519 key>",
     "wrapped_x25519_private_key": "<encrypted private key>",
     "wrapped_ed25519_private_key": "<encrypted private key>",
     "key_wrap_nonce": "<nonce metadata>",
     "key_wrap_salt": "<Argon2id salt>",
     "key_wrap_params": {}
   }
   ```

   The server checks that the registration exists and is email-verified before
   validating the OPAQUE record, checking username/email uniqueness, and
   inserting the account into PostgreSQL. If verification has not succeeded,
   the server returns `403 Forbidden` and does not create the account.

The server stores encrypted private-key material only. It does not receive the
password or plaintext private keys.

## Login flow

1. The client calls `opaque.client.startLogin`.
2. The client sends the login request to `POST /api/auth/login/start`.
3. The server looks up the user, loads the stored OPAQUE record, uses the
   username as the credential identifier, creates the OPAQUE login response,
   and stores temporary login state in Badger.
4. The client calls `opaque.client.finishLogin`.
5. The client sends the finish request to `POST /api/auth/login/finish`.
6. The server verifies the client MAC. If TOTP is disabled, it creates the
   session and sets the `mops_session` HttpOnly cookie as usual. If TOTP is
   enabled, it creates a five-minute, single-use challenge in Badger and
   returns:

   ```json
   { "requires_totp": true, "challenge_id": "<uuid>" }
   ```

   No session or session cookie is issued at this point.
7. The client asks for an authenticator or recovery code and sends:

   ```http
   POST /api/auth/login/totp
   Content-Type: application/json

   { "challenge_id": "<uuid>", "code": "123456" }
   ```

   A correct TOTP code or unused recovery code completes the challenge, creates
   the session, and sets the session cookie. TOTP codes are accepted within a
   one-step clock window and the accepted time step cannot be reused. Recovery
   codes are single-use. Five incorrect codes across all challenges lock
   two-factor sign-in for that account for 15 minutes; the challenge that
   reaches the limit is invalidated. A valid second factor clears the failed
   attempt counter.
8. After authentication is complete (after TOTP, when enabled), the client
   requests `GET /api/auth/keys`. The response contains the public identity
   keys and password-wrapped private-key material. The client unwraps those
   keys locally using the password entered for this sign-in. If two-factor
   verification is pending, the password remains only in browser memory until
   that verification finishes. Decrypted private keys are held in browser
   memory and cleared on logout; they are never sent back to the server.

## Optional TOTP two-factor authentication

TOTP is optional and is layered after successful OPAQUE authentication. It
does not change OPAQUE credentials or send the account password to the server.

The server requires `TOTP_ENCRYPTION_KEY`, a base64-encoded random 32-byte key.
It is a separate key from `OPAQUE_SERVER_KEY_MATERIAL`; keep it in the server's
secret configuration and back it up securely. Losing or changing this key
prevents decryption of all enrolled TOTP secrets and recovery-code hashes.
The server fails to start when the key is missing or malformed.

Enrollment and management requests require an authenticated session:

1. `POST /api/auth/totp/setup` creates a random 160-bit TOTP secret and ten
   random 128-bit recovery codes. The response includes the secret, an
   `otpauth://` provisioning URI, and the recovery codes. The client presents
   the setup key and asks the user to store the recovery codes.
2. `POST /api/auth/totp/enable` with `{ "code": "123456" }` confirms that the
   authenticator is configured. Only after a valid code does the server save
   the encrypted secret and hashed recovery codes in
   `users.totp_secret_encrypted`.
3. `POST /api/auth/totp/disable` with a current authenticator code or an unused
   recovery code disables TOTP. Five invalid attempts lock this operation for
   15 minutes.

The vault in `totp_secret_encrypted` is AES-256-GCM encrypted with
`TOTP_ENCRYPTION_KEY`. It contains the base32 secret, recovery-code hashes, and
the last accepted TOTP time step. A compare-and-update prevents concurrent
requests from reusing a time step or recovery code. Pending enrollment vaults
are encrypted before being stored in Badger and expire after ten minutes.

The `users.totp_secret_encrypted` column must exist before starting the updated
server. For an existing PostgreSQL database, apply this once if it has not
already been added:

```sql
ALTER TABLE users
ADD COLUMN IF NOT EXISTS totp_secret_encrypted TEXT NULL;
```

Fresh databases include the nullable column from the Bun `User` model.

## Password change

A signed-in user changes the password from the account page. The account keeps
its identity: the same public keys, the same private keys, re-wrapped.

1. The client fetches `GET /api/auth/keys` and unwraps the private keys with
   the current password. A wrong current password fails here, locally.
2. The client re-wraps both private keys with the new password: a new Argon2id
   salt and new XChaCha20-Poly1305 nonces, the same Argon2id parameters.
3. The client starts an OPAQUE login with the current password and an OPAQUE
   registration with the new one, and sends both to
   `POST /api/auth/password/change/start`. The server answers with the KE2
   login response, the registration response, and a `change_id`. The pending
   state is stored in Badger for 10 minutes.
4. The client finishes both and sends `POST /api/auth/password/change/finish`
   with the `change_id`, the KE3 login proof, the new OPAQUE record, the
   re-wrapped key material and, when TOTP is enabled, an authenticator or
   recovery code.
5. The server takes the pending state once, checks the KE3 proof (`401` if the
   current password is wrong), refuses changed public keys, and checks the
   second factor. It updates the record and key material with a
   compare-and-swap on the old OPAQUE record, so two concurrent changes cannot
   both succeed (`409`).
6. Every other session of the account is revoked and its WebSocket connections
   are closed. The session that made the change stays signed in.

The credential identifier remains the username, so OPAQUE compatibility rules
are unchanged.

## Password reset

A forgotten password cannot unwrap the old private keys, so a reset gives the
account a **new identity**: new X25519 and Ed25519 keys. Earlier messages are no
longer readable by the account, contacts see a key change, and every
conversation the user is in gets a new key. The user confirms this explicitly
before the reset. This is the "regenerating the identity" option of
`FR-AUTH-05`; there is no recovery key.

1. `POST /api/auth/password/reset/start` with `{ "identifier": "..." }`, a
   username or an email address. The server always answers with a `reset_id`,
   whether or not an account matches, so the endpoint does not reveal which
   accounts exist. When an account matches, the mock email prints an
   8-character code in the server terminal.
2. `POST /api/auth/password/reset/verify` with the `reset_id` and the code.
   Three wrong codes end the reset. A correct code marks it verified and
   reports `requires_totp`.
3. `POST /api/auth/password/reset/register` with the OPAQUE registration
   request for the new password returns the registration response. It requires
   a verified reset.
4. The client generates new identity keys, wraps them with the new password,
   and sends `POST /api/auth/password/reset/finish` with the OPAQUE record, the
   new key material and, when TOTP is enabled, an authenticator or recovery
   code. TOTP stays enabled after a reset.
5. In one transaction the server replaces the record and key material
   (compare-and-swap on the old record), deletes the user's wrapped chat keys,
   and sets `rotation_required` on every active conversation the user is in.
   Group info the user signed can no longer be verified with their new key, so
   its `info_updated_by` is cleared and those groups are rotated too.
   It then revokes all of the user's sessions, closes their WebSocket
   connections, and sends `group_changed` to the other members of those
   conversations.

The next member to open each conversation creates its new key; see
[key management](../crypto/key_management.md#password-change-and-reset).

## Account deletion

Covers `FR-AUTH-08` and the erasure right of `NFR-PRV-04`. A signed-in user
deletes the account from the account page. The deletion is permanent: there is
no soft delete and no grace period.

1. The client starts an OPAQUE login with the password and sends it to
   `POST /api/auth/account/delete/start`. The server answers with the KE2
   response and a `deletion_id`; the pending state is stored in Badger for 10
   minutes. A stolen session alone therefore cannot delete the account.
2. The client finishes the login and sends
   `POST /api/auth/account/delete/finish` with the `deletion_id`, the KE3
   proof, the username typed as confirmation and, when TOTP is enabled, an
   authenticator or recovery code.
3. The server takes the pending state once, checks the KE3 proof (`401` if the
   password is wrong), the typed username (`400`) and the second factor.
4. In one transaction it locks the account row, checking that the OPAQUE record
   is still the one the proof was made against (`409` after a concurrent
   password change or reset), and deletes:
   - the user's direct conversations, including the other member's messages,
     since a conversation with a deleted account cannot continue;
   - the messages the user sent in groups, their wrapped chat keys and their
     memberships. Groups left without members are deleted. In the others the
     longest-standing member becomes admin if the user was the last one, and
     the key is rotated as when a member leaves. Group info the user signed
     loses its signer (`info_updated_by` is cleared) until that rotation signs
     it again;
   - the user's friendships, friend requests and blocks, in both directions;
   - the account row, with its OPAQUE record, wrapped private keys, public keys
     and TOTP secret.

   Columns that only record who did something (`chats.created_by`,
   `admin_audit_log.admin_id`) are set to NULL.
5. After the commit the server deletes the encrypted attachments of the deleted
   direct conversations, revokes every session, deletes the user's TOTP state
   in Badger, closes their WebSocket connections, clears the session cookie,
   and sends `group_changed` to the members of the affected conversations.
6. The client clears the unlocked private keys and the contact verifications
   stored for the account in `localStorage`, and returns to the login page.

The username and email address can be registered again afterwards. Messages
that other members already decrypted stay on their devices until they reload.

## Second factor for account changes

When TOTP is enabled, password change, password reset and account deletion
require an authenticator or recovery code. A
missing code answers `401` with `requires_totp: true`; a wrong one answers `401`
with `attempts_remaining`. The attempts share the `totp-disable:` counter, five
attempts per 15 minutes, after which the server answers `429`. An accepted code
is consumed with the same compare-and-update as when TOTP is disabled.

## Badger temporary state

Badger stores short-lived protocol state:

| State | Prefix | TTL |
|---|---|---:|
| Registration state | `registration:` | 10 minutes |
| Login state | `login:` | 10 minutes |
| TOTP setup state | `totp-setup:` | 10 minutes |
| TOTP login challenge | `totp-login:` | 5 minutes |
| TOTP login failed-attempt lockout | `totp-login-attempts:` | 15 minutes |
| Second-factor lockout for disabling TOTP and account changes | `totp-disable:` | 15 minutes |
| Password change state | `password-change:` | 10 minutes |
| Password reset state | `password-reset:` | 10 minutes |
| Account deletion state | `account-deletion:` | 10 minutes |

Registration state includes the pending identity, a hash of the email
verification code, the invalid-attempt count, and the verification status.
TOTP login challenges contain only the user ID and challenge-local failed
attempt count. A separate account-level counter prevents creating new challenges
from resetting the five-attempt limit.

Password reset state holds the user ID (none when no account matched), a hash
of the reset code, the invalid-attempt count, and the verification status.

Registration, login, password change, password reset and account deletion
state is deleted after successful completion.

## Sessions

Authenticated sessions are stored in Badger. Session properties are:

- 32 cryptographically random bytes.
- The raw token is sent only through the cookie.
- SHA-256 of the raw token is used as the Badger lookup key.
- HttpOnly cookie named `mops_session`.
- `SameSite=Lax`.
- The `Secure` flag is controlled by `COOKIE_SECURE`.
- Absolute lifetime of 30 days.
- Idle lifetime of 24 hours.

The server never stores the raw session token as a database key.

The session middleware reads the cookie, hashes the raw token, checks the
session's absolute and idle expiration, refreshes the idle timestamp, and
places the authenticated user ID in the Gin context.

Available session endpoints:

```text
GET  /api/auth/me
POST /api/auth/logout
POST /api/auth/logout-all
```

Both logout endpoints also close the affected WebSocket connections. See
[Real-time message delivery](realtime.md).

## OPAQUE server key material

`OPAQUE_SERVER_KEY_MATERIAL` contains persistent server-side OPAQUE key
material. It must be generated securely, stored outside source control, and
remain unchanged while existing accounts are in use.

Changing this value invalidates existing OPAQUE credentials because the server
identity and OPRF material change.

## Client private-key storage

During registration, the client generates:

- An X25519 private key for key agreement.
- An Ed25519 private key for signing.

Private keys are wrapped as follows:

```text
Argon2id(password, random salt) -> 32-byte wrapping key
XChaCha20-Poly1305 -> encrypted private key
```

Separate nonces are used for the X25519 and Ed25519 ciphertexts. The nonce
metadata is stored in the `key_wrap_nonce` field.

The server stores public identity keys, wrapped private keys, the key-wrap
salt, key-wrap parameters, and nonce metadata. It cannot decrypt the private
keys without the user's password.

## Compatibility rules

Do not change any of the following without a migration plan:

- OPAQUE client library.
- OPAQUE server library.
- OPAQUE suite.
- Hash, MAC, or KDF configuration.
- Key-stretching function.
- OPAQUE server key material.
- Credential identifier format.
- Username normalization rules.

For prototype accounts, the simplest recovery after an incompatible protocol
change is:

1. Keep the existing `OPAQUE_SERVER_KEY_MATERIAL`.
2. Delete the affected test user.
3. Register the user again.
4. Test login with the same username and password.
