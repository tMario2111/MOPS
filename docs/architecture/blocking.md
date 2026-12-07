# User blocking

Blocking is a directional relationship: the user's block list records whom they
have blocked. Either direction is sufficient to prevent interactions between
the two accounts.

## Behavior

- Blocking requires confirmation in the client. The confirmation explains that
  neither user can send messages or friend requests to the other, the blocked
  user is removed from the blocker's friend list, and existing chat history is
  retained.
- A block also removes any current friendship or pending friend request between
  the two users.
- User search and friend lists hide users when either account has blocked the
  other. Friend requests, opening a direct chat, and sending messages are
  rejected while a block exists.
- Existing conversations remain readable, but the composer is disabled with a
  reason when either user has blocked the other or the friendship was removed.
  Restoring messaging after unblocking requires sending and accepting a new
  friend request.
- The application does not currently expose online presence. Blocked users do
  not gain access to presence information if presence is added later.
- Unblocking removes only the blocker's block. It does not restore a
  friendship or any prior friend request. A remaining block in the opposite
  direction continues to prevent interactions.

## API

All endpoints require an authenticated session:

| Method | Path | Purpose |
|---|---|---|
| `POST` | `/api/users/:id/block` | Block a user and remove the friendship/request relationship. Repeating the operation is safe. |
| `GET` | `/api/blocks` | List accounts blocked by the current user. |
| `DELETE` | `/api/blocks/:id` | Unblock an account. Repeating the operation is safe. |

Block rows are unique per `(blocker_id, blocked_id)` pair. Server startup
ensures the unique index exists for both fresh and existing databases.
