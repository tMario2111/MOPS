# In-app privacy summary

Covers `FR-PRV-05`, `FR-KEY-12`, and `NFR-PRV-05`.

The page at `/privacy` (`client/app/routes/privacy.tsx`) tells users in plain
language what is encrypted, what the server can see, and what the encryption
does not protect. It needs no sign-in. The chat page links to it from the
encryption notice above the messages and from the "End-to-end encrypted" note
under the message box.

## What it states

- Message text, conversation keys, and private keys are encrypted in the
  browser; the server stores only ciphertext. The password is never sent.
- The metadata the server can see: account details (username, email, public
  keys, creation time), friendships and friend requests, which conversations
  exist and who is in them, when each message is sent, by whom, and its size,
  sign-in and activity times, live connections, IP addresses and requests in
  the server logs, and whether two-factor authentication is on.
- There is no forward secrecy: exposing a conversation key exposes every
  message in it, and exposing the password together with the encrypted private
  keys exposes every conversation.
- Users trust the server to hand out the right public keys unless they confirm
  them with their contacts.
- The server can delay, drop, or withhold messages.
- Decrypted messages and unlocked keys stay only in the open tab's memory.

The page must not suggest stronger protection than this, for example that the
server sees no metadata. Tests in `client/app/routes/privacy.test.tsx` check
the required statements and reject such claims.

## Keeping it accurate

Update the page and this document whenever what the server stores, logs, or can
infer changes. Group conversations, which `NFR-PRV-05` also mentions, do not
exist yet; when they are added, list group membership as visible metadata.
