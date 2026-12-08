# Group conversations

Covers `FR-GRP-01`–`FR-GRP-13` and the group parts of `FR-KEY-05`, `FR-KEY-06`
and `FR-KEY-11`. The cryptographic formats are in
[key management](../crypto/key_management.md#group-conversations).

## Model

A group is a row in `chats` with `type = 'group'`. It reuses the tables of
direct conversations:

| Table | Group use |
| --- | --- |
| `chats` | `current_epoch`, the encrypted group info (`encrypted_info`, `info_nonce`, `info_signature`, `info_epoch`, `info_updated_by`) and `rotation_required` |
| `chat_members` | One row per membership: `role` (`admin` or `member`), `joined_at`, `left_at` and `joined_epoch` |
| `chat_epoch_keys` | One sealed copy of the chat key per member and epoch |
| `messages` | Encrypted messages, exactly as in direct conversations |

`dm_pair_key` is `NULL` for groups. The new columns are added at startup with
`ALTER TABLE … ADD COLUMN IF NOT EXISTS` (`ensureGroupSchema`), so existing
databases need no manual migration.

## API

All endpoints require a session and answer `404` to anyone who is not an active
member, so that outsiders cannot tell whether a group exists.

| Endpoint | Purpose |
| --- | --- |
| `POST /api/groups` | Create a group |
| `GET /api/groups/:id` | Encrypted info, members with their public keys, former members, epoch state |
| `PUT /api/groups/:id/info` | Admins change the encrypted name and description |
| `GET /api/groups/:id/key?epoch=` | The caller's sealed chat key for an epoch |
| `GET /api/groups/:id/messages` | History, with the same paging as direct conversations |
| `POST /api/groups/:id/messages` | Send an encrypted message |

`GET /api/chats` lists groups next to direct conversations. Every item has a
`type` (`direct` or `group`) and an `activity_at` timestamp, and the list is
ordered by latest activity. A group item has `role`, `member_count`,
`rotation_required`, the encrypted `info` and the latest message the caller can
read.

The direct-conversation endpoints (`/api/chats/:id/key`, `/messages`) refuse
group chats with `404`, and the group endpoints refuse direct chats.

### Creating a group

The creator's browser:

1. creates a chat ID and a random chat key for epoch 1;
2. encrypts and signs the name and description;
3. seals the chat key to itself and to each chosen friend.

```json
{
  "chat_id": "<uuid>",
  "member_ids": ["<friend uuid>", "..."],
  "wrapped_keys": [{ "user_id": "<uuid>", "wrapped_key": "<sealed box>" }],
  "info": { "ciphertext": "...", "nonce": "...", "signature": "..." }
}
```

The server requires:

- at least one member, and at most 250 including the creator (`FR-GRP-11`);
- every member to be an active account, an accepted friend of the creator and
  not blocked by or blocking the creator (`FR-GRP-01`, `FR-GRP-02`);
- exactly one 80-byte sealed key for every member, the creator included.

The creator becomes the group's admin. Every member is told about the new group
with a `group_changed` event.

### Sending

A message must use the group's current epoch. The server answers `409` when the
epoch is stale or the key must be rotated first; the client reloads the group
and the user sends again. The stored message is pushed to every active member.

### Members

`GET /api/groups/:id` returns the active members in the order they joined, each
with `id`, `username`, `role`, `joined_at`, `joined_epoch` and both public keys.
Members who left are returned separately as `former_members`, only so that their
earlier messages can still be verified. The group info panel in the chat page
lists the members with admins first, marks the viewer and shows each member's
key verification status; selecting it opens the safety number.

### Editing the name and description

An admin's browser encrypts and signs the new info for the current epoch and
sends

```json
{ "expected_epoch": 3, "info": { "ciphertext": "...", "nonce": "...", "signature": "..." } }
```

Members get `403`. The server answers `409` if the epoch moved on or a key
rotation is pending, so the info is always readable with the current key; the
client reloads and asks the admin to save again. Members are notified with
`group_changed`. Avatars are not supported yet, as there is no media storage.

The signature shows which member wrote the info. The server, not the signature,
enforces that only admins can change it: a key rotation by any member re-signs
the same info (see below).

## History visibility

`chat_members.joined_epoch` is the first epoch a member can read. History and
keys from earlier epochs are not returned to them, so a new member cannot read
what was sent before they joined (`FR-GRP-10`, `FR-KEY-11`). The conversation
list previews only messages the caller can read.

## Real-time events

Besides `message` events, members receive

```json
{ "type": "group_changed", "chat_id": "<uuid>" }
```

whenever a group's members, info or key epoch change. The client reloads the
conversation list and the open group's history. Clients that were offline reload
everything when they reconnect.

## Trust and key changes

The server supplies the members' public keys, so the client checks them against
the keys it has accepted, as for direct conversations. Friends whose keys
changed cannot be added to a group, and sending to a group is disabled while
any member's keys have changed and were not accepted again.

The server can see who is in a group, who sends each message and when, the
number of members and the size of each ciphertext. It cannot read the group
name, description or messages.
