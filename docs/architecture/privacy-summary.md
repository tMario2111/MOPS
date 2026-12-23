# In-app privacy summary

Covers `FR-PRV-05`, `FR-KEY-12`, and `NFR-PRV-05`.

The page at `/privacy` (`client/app/routes/privacy.tsx`) tells users in plain
language what is encrypted, what the server can see, and what the encryption
does not protect. It needs no sign-in. The chat page links to it from the
encryption notice above the messages and from the "End-to-end encrypted" note
under the message box.

## What it states

- Message text, conversation keys, private keys, and group names and
  descriptions are encrypted in the browser; the server stores only
  ciphertext. The password is never sent.
- The metadata the server can see: account details (username, email, public
  keys, creation time), friendships and friend requests, which conversations
  and groups exist, who is in them, who the group admins are, and when people
  join or leave, when each message is sent, by whom, and its size,
  sign-in and activity times, live connections, IP addresses and requests in
  the server logs, and whether two-factor authentication is on.
- Others can find an account by its exact email address only if its owner
  turned that on (`FR-CON-01`); search results never include emails.
- There is no forward secrecy: exposing a conversation key exposes every
  message encrypted with it (a key changes only when a group's members change
  or a member resets their password), and exposing the password together with the encrypted private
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
infer changes. Group membership is listed as visible metadata, as
`NFR-PRV-05` requires; see [groups](groups.md).
