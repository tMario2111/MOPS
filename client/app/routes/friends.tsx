import { useEffect, useState } from 'react';
import { useNavigate } from 'react-router';
import { ApiError, apiRequest } from '../lib/api';
import { clearActivePrivateKeys } from '../lib/crypto-session';
import { ShieldIcon } from '~/components/auth-layout';
import { Sidebar } from '~/components/sidebar';
import { UserSearch, type UserSearchResult } from '~/components/user-search';

interface CurrentUser {
  id: string;
  username: string;
  email: string;
}

interface Friend {
  id: string;
  username: string;
  public_key: string;
  signing_public_key: string;
  since: string;
}

interface FriendRequest {
  id: number;
  from_username: string;
  from_user_id: string;
  created_at: string;
  is_incoming: boolean;
}

interface BlockedUser {
  id: string;
  username: string;
  blocked_at: string;
}

export function meta() {
  return [{ title: 'Friends' }, { name: 'description', content: 'Your people and connections' }];
}

export default function Friends() {
  const navigate = useNavigate();
  const [currentUser, setCurrentUser] = useState<CurrentUser | null>(null);
  const [activeTab, setActiveTab] = useState<'all' | 'requests' | 'blocked'>('all');
  const [friends, setFriends] = useState<Friend[]>([]);
  const [requests, setRequests] = useState<FriendRequest[]>([]);
  const [blockedUsers, setBlockedUsers] = useState<BlockedUser[]>([]);
  const [loading, setLoading] = useState<boolean>(true);
  const [friendQuery, setFriendQuery] = useState('');
  const [removingFriendID, setRemovingFriendID] = useState<string | null>(null);
  const [removeError, setRemoveError] = useState<string | null>(null);
  const [removeSuccess, setRemoveSuccess] = useState<string | null>(null);

  // Add friend state
  const [showAddModal, setShowAddModal] = useState<boolean>(false);
  const [pendingUsername, setPendingUsername] = useState<string | null>(null);
  // Remounting the search box clears its query after a request is sent.
  const [searchKey, setSearchKey] = useState<number>(0);
  const [actionError, setActionError] = useState<string | null>(null);
  const [actionSuccess, setActionSuccess] = useState<string | null>(null);
  const [blockTarget, setBlockTarget] = useState<{ id: string; username: string } | null>(null);
  const [blockError, setBlockError] = useState<string | null>(null);
  const [blockSuccess, setBlockSuccess] = useState<string | null>(null);
  const [isBlocking, setIsBlocking] = useState(false);
  const [unblockingID, setUnblockingID] = useState<string | null>(null);
  const [blockedError, setBlockedError] = useState<string | null>(null);

  useEffect(() => {
    const fetchData = async () => {
      try {
        const [userRes, friendsRes, requestsRes, blockedRes] = await Promise.all([
          apiRequest<CurrentUser>('/api/auth/me', { method: 'GET' }),
          apiRequest<{ friends: Friend[] }>('/api/friends', { method: 'GET' }),
          apiRequest<{ requests: FriendRequest[] }>('/api/friends/requests', { method: 'GET' }),
          apiRequest<{ blocked_users: BlockedUser[] }>('/api/blocks', { method: 'GET' }),
        ]);
        setCurrentUser(userRes);
        setFriends(friendsRes.friends || []);
        setRequests(requestsRes.requests || []);
        setBlockedUsers(blockedRes.blocked_users || []);
      } catch (err) {
        if (err instanceof ApiError && err.status === 401) {
          clearActivePrivateKeys();
          void navigate('/login', { replace: true });
          return;
        }
        console.error('Failed to load friends data', err);
      } finally {
        setLoading(false);
      }
    };

    void fetchData();
  }, [navigate]);

  const refreshFriendsData = async () => {
    const [friendsRes, requestsRes, blockedRes] = await Promise.all([
      apiRequest<{ friends: Friend[] }>('/api/friends', { method: 'GET' }),
      apiRequest<{ requests: FriendRequest[] }>('/api/friends/requests', { method: 'GET' }),
      apiRequest<{ blocked_users: BlockedUser[] }>('/api/blocks', { method: 'GET' }),
    ]);
    setFriends(friendsRes.friends || []);
    setRequests(requestsRes.requests || []);
    setBlockedUsers(blockedRes.blocked_users || []);
  };

  const handleSendRequest = async (user: UserSearchResult) => {
    setActionError(null);
    setActionSuccess(null);
    setPendingUsername(user.username);
    try {
      await apiRequest('/api/friends/request', {
        method: 'POST',
        body: { recipient_username: user.username },
      });
      setActionSuccess(`Friend request sent to @${user.username}.`);
      setSearchKey((key) => key + 1);

      // Re-fetch data upon sending request
      await refreshFriendsData();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Failed to send request');
    } finally {
      setPendingUsername(null);
    }
  };

  const handleRespondRequest = async (requestId: number, action: 'accept' | 'decline') => {
    try {
      await apiRequest(`/api/friends/requests/${requestId}`, {
        method: 'PUT',
        body: { action },
      });
      await refreshFriendsData();
    } catch (err) {
      alert(err instanceof Error ? err.message : 'Failed to process request');
    }
  };

  const handleRemoveFriend = async (friend: Friend) => {
    if (
      !window.confirm(
        `Remove @${friend.username} from your friends? Your chat history will remain.`
      )
    ) {
      return;
    }

    setRemoveError(null);
    setRemoveSuccess(null);
    setRemovingFriendID(friend.id);
    try {
      await apiRequest(`/api/friends/${encodeURIComponent(friend.id)}`, { method: 'DELETE' });
      setFriends((current) => current.filter((item) => item.id !== friend.id));
      setRemoveSuccess(`@${friend.username} was removed from your friends.`);
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        clearActivePrivateKeys();
        void navigate('/login', { replace: true });
        return;
      }
      setRemoveError(err instanceof Error ? err.message : 'Could not remove friend.');
    } finally {
      setRemovingFriendID(null);
    }
  };

  const handleBlockUser = async () => {
    if (!blockTarget || isBlocking) return;
    setBlockError(null);
    setBlockSuccess(null);
    setIsBlocking(true);
    try {
      await apiRequest(`/api/users/${encodeURIComponent(blockTarget.id)}/block`);
      setFriends((current) => current.filter((friend) => friend.id !== blockTarget.id));
      setRequests((current) =>
        current.filter((request) => request.from_user_id !== blockTarget.id)
      );
      setBlockedUsers((current) =>
        current.some((item) => item.id === blockTarget.id)
          ? current
          : [...current, { ...blockTarget, blocked_at: new Date().toISOString() }].sort((a, b) =>
              a.username.localeCompare(b.username)
            )
      );
      setBlockSuccess(`@${blockTarget.username} was blocked.`);
      setBlockTarget(null);
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        clearActivePrivateKeys();
        void navigate('/login', { replace: true });
        return;
      }
      setBlockError(err instanceof Error ? err.message : 'Could not block this user.');
    } finally {
      setIsBlocking(false);
    }
  };

  const handleUnblockUser = async (user: BlockedUser) => {
    setBlockedError(null);
    setUnblockingID(user.id);
    try {
      await apiRequest(`/api/blocks/${encodeURIComponent(user.id)}`, { method: 'DELETE' });
      setBlockedUsers((current) => current.filter((item) => item.id !== user.id));
      setBlockSuccess(`@${user.username} was unblocked. You are not friends again automatically.`);
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        clearActivePrivateKeys();
        void navigate('/login', { replace: true });
        return;
      }
      setBlockedError(err instanceof Error ? err.message : 'Could not unblock this user.');
    } finally {
      setUnblockingID(null);
    }
  };

  const incomingRequests = requests.filter((r) => r.is_incoming);
  const friendUsernames = new Set(friends.map((friend) => friend.username));
  const normalizedFriendQuery = friendQuery.trim().toLowerCase();
  const filteredFriends = friends.filter((friend) =>
    friend.username.toLowerCase().includes(normalizedFriendQuery)
  );

  const searchActionFor = (user: UserSearchResult) => {
    if (pendingUsername === user.username) {
      return { label: 'Sending…', disabled: true };
    }
    if (friendUsernames.has(user.username)) {
      return { label: 'Friends', disabled: true };
    }
    return { label: 'Add', disabled: false };
  };

  return (
    <div className="flex h-screen w-screen overflow-hidden bg-canvas text-fg">
      {/* Left Navigation Sidebar */}
      <Sidebar currentUser={currentUser} />

      {/* Main View Wrapper */}
      <div className="flex flex-1 flex-col overflow-hidden">
        {/* Full-Width Top Header (Extends all the way across to the right edge) */}
        <header className="flex items-center justify-between border-b border-line px-10 py-6">
          <div>
            <p className="text-[11px] font-medium uppercase tracking-wider text-muted">
              Your private space
            </p>
            <h1 className="mt-1 text-3xl font-semibold tracking-tight">Better, together.</h1>
            <p className="mt-1 text-sm text-muted">
              Your people. Your conversations. Always private.
            </p>
          </div>

          <div className="flex items-center gap-4">
            <span className="inline-flex items-center gap-1.5 rounded-full border border-line bg-card px-3 py-1.5 font-mono text-[11px] text-accent">
              🔒 End-to-end encrypted
            </span>
            <button
              onClick={() => setShowAddModal(!showAddModal)}
              className="rounded-lg bg-accent px-4 py-2 text-sm font-medium text-on-accent transition hover:bg-accent-hover"
            >
              + Add friend
            </button>
            <button
              type="button"
              onClick={() => setActiveTab('blocked')}
              className="rounded-lg border border-line bg-card px-4 py-2 text-sm font-medium transition hover:bg-field"
            >
              Blocked users
            </button>
          </div>
        </header>

        {/* Content Area split into Main List and Right Panel */}
        <div className="flex flex-1 overflow-hidden">
          {/* Main Friends List Pane */}
          <main className="flex flex-1 flex-col overflow-y-auto px-10 py-8 space-y-6">
            {/* Add Friend Panel */}
            {showAddModal && (
              <div className="rounded-xl border border-line bg-card p-4 shadow-sm">
                <h3 className="text-sm font-medium">Add a friend</h3>
                <p className="mt-1 text-xs text-muted">
                  Search by full or partial username, or by exact email if they allow it, then pick
                  the person you want to connect with.
                </p>
                <div className="mt-3">
                  <UserSearch
                    key={searchKey}
                    inputId="friend-search"
                    placeholder="Username or email"
                    onSelect={(user) => void handleSendRequest(user)}
                    getAction={searchActionFor}
                  />
                </div>
                {actionError && (
                  <p className="mt-2 text-xs text-danger" role="alert">
                    {actionError}
                  </p>
                )}
                {actionSuccess && <p className="mt-2 text-xs text-accent">{actionSuccess}</p>}
              </div>
            )}

            {/* Tabs Bar */}
            <div className="flex flex-wrap items-center justify-between gap-4 border-b border-line">
              <button
                onClick={() => setActiveTab('all')}
                className={`pb-3 text-sm font-medium transition border-b-2 ${
                  activeTab === 'all' ? 'border-accent text-fg' : 'border-transparent text-muted'
                }`}
              >
                All friends{' '}
                <span className="ml-1.5 rounded-full bg-field px-2 py-0.5 text-xs">
                  {friends.length}
                </span>
              </button>
              <button
                onClick={() => setActiveTab('blocked')}
                className={`pb-3 text-sm font-medium transition border-b-2 ${
                  activeTab === 'blocked'
                    ? 'border-accent text-fg'
                    : 'border-transparent text-muted'
                }`}
              >
                Blocked{' '}
                <span className="ml-1.5 rounded-full bg-field px-2 py-0.5 text-xs">
                  {blockedUsers.length}
                </span>
              </button>
              <button
                onClick={() => setActiveTab('requests')}
                className={`pb-3 text-sm font-medium transition border-b-2 ${
                  activeTab === 'requests'
                    ? 'border-accent text-fg'
                    : 'border-transparent text-muted'
                }`}
              >
                Requests{' '}
                <span className="ml-1.5 rounded-full bg-field px-2 py-0.5 text-xs">
                  {requests.length}
                </span>
              </button>
              {activeTab === 'all' && (
                <label className="mb-2 block w-full sm:mb-0 sm:w-56">
                  <span className="sr-only">Search friends</span>
                  <input
                    className="h-9 w-full rounded-lg border border-line bg-field px-3 text-xs text-fg outline-none placeholder:text-muted focus:border-accent"
                    type="search"
                    placeholder="Find a friend"
                    value={friendQuery}
                    onChange={(event) => setFriendQuery(event.currentTarget.value)}
                  />
                </label>
              )}
            </div>

            {/* Table Content */}
            <div className="flex-1">
              {removeError && (
                <p
                  className="mb-3 rounded-lg bg-danger/10 px-3 py-2 text-xs text-danger"
                  role="alert"
                >
                  {removeError}
                </p>
              )}
              {removeSuccess && (
                <p
                  className="mb-3 rounded-lg bg-accent-soft px-3 py-2 text-xs text-accent"
                  role="status"
                >
                  {removeSuccess}
                </p>
              )}
              {blockSuccess && (
                <p
                  className="mb-3 rounded-lg bg-accent-soft px-3 py-2 text-xs text-accent"
                  role="status"
                >
                  {blockSuccess}
                </p>
              )}
              {loading ? (
                <p className="text-sm text-muted">Loading...</p>
              ) : activeTab === 'all' ? (
                <div className="overflow-hidden rounded-xl border border-line bg-card shadow-card">
                  <table className="w-full text-left text-sm">
                    <thead className="border-b border-line text-[11px] uppercase tracking-wider text-muted">
                      <tr>
                        <th className="px-6 py-4 font-medium">Name</th>
                        <th className="px-6 py-4 font-medium">Friends since</th>
                        <th className="px-6 py-4 text-right font-medium">Actions</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-line">
                      {friends.length === 0 ? (
                        <tr>
                          <td colSpan={3} className="px-6 py-8 text-center text-muted">
                            No friends added yet.
                          </td>
                        </tr>
                      ) : filteredFriends.length === 0 ? (
                        <tr>
                          <td colSpan={3} className="px-6 py-8 text-center text-muted">
                            No friends match your search.
                          </td>
                        </tr>
                      ) : (
                        filteredFriends.map((friend) => (
                          <tr key={friend.id} className="transition hover:bg-field/50">
                            <td className="flex items-center gap-3 px-6 py-4">
                              <div className="flex size-9 items-center justify-center rounded-full bg-accent-soft text-xs font-bold text-accent">
                                {friend.username.substring(0, 2).toUpperCase()}
                              </div>
                              <div>
                                <p className="font-medium">{friend.username}</p>
                                <p className="text-xs text-muted">@{friend.username}</p>
                              </div>
                            </td>
                            <td className="px-6 py-4">
                              <span className="text-xs text-muted">
                                {formatFriendSince(friend.since)}
                              </span>
                            </td>
                            <td className="px-6 py-4 text-right">
                              <button
                                onClick={() =>
                                  void navigate(`/chats?friend=${encodeURIComponent(friend.id)}`)
                                }
                                className="rounded-lg border border-line bg-field px-3 py-1.5 text-xs font-medium transition hover:bg-card"
                              >
                                Message
                              </button>
                              <button
                                type="button"
                                onClick={() => void handleRemoveFriend(friend)}
                                disabled={removingFriendID === friend.id}
                                aria-label={`Remove @${friend.username}`}
                                className="ml-2 rounded-lg border border-line px-3 py-1.5 text-xs font-medium text-danger transition hover:bg-danger/10 disabled:cursor-not-allowed disabled:opacity-50"
                              >
                                {removingFriendID === friend.id ? 'Removing…' : 'Remove'}
                              </button>
                              <button
                                type="button"
                                onClick={() => {
                                  setBlockError(null);
                                  setBlockTarget({ id: friend.id, username: friend.username });
                                }}
                                aria-label={`Block @${friend.username}`}
                                className="ml-2 rounded-lg border border-danger/40 px-3 py-1.5 text-xs font-medium text-danger transition hover:bg-danger/10"
                              >
                                Block
                              </button>
                            </td>
                          </tr>
                        ))
                      )}
                    </tbody>
                  </table>
                </div>
              ) : activeTab === 'requests' ? (
                <div className="space-y-3">
                  {requests.length === 0 ? (
                    <p className="text-sm text-muted">No pending requests.</p>
                  ) : (
                    requests.map((req) => (
                      <div
                        key={req.id}
                        className="flex items-center justify-between rounded-xl border border-line bg-card p-4"
                      >
                        <div>
                          <p className="font-medium">{req.from_username}</p>
                          <p className="text-xs text-muted">
                            {req.is_incoming ? 'Wants to connect with you' : 'Outgoing request'}
                          </p>
                        </div>
                        {req.is_incoming && (
                          <div className="flex gap-2">
                            <button
                              onClick={() => void handleRespondRequest(req.id, 'accept')}
                              className="rounded-lg bg-accent px-3 py-1.5 text-xs font-medium text-on-accent"
                            >
                              Accept
                            </button>
                            <button
                              onClick={() => void handleRespondRequest(req.id, 'decline')}
                              className="rounded-lg border border-line bg-field px-3 py-1.5 text-xs font-medium"
                            >
                              Decline
                            </button>
                          </div>
                        )}
                      </div>
                    ))
                  )}
                </div>
              ) : (
                <div className="space-y-5">
                  <div>
                    <h2 className="text-sm font-semibold">Block someone</h2>
                    <p className="mt-1 text-xs text-muted">
                      Blocking prevents messages, friend requests, and access to your presence.
                    </p>
                    <div className="mt-3">
                      <UserSearch
                        inputId="block-user-search"
                        placeholder="Search usernames to block..."
                        onBlock={(user) => {
                          setBlockError(null);
                          setBlockTarget(user);
                        }}
                      />
                    </div>
                  </div>
                  {blockedError && (
                    <p className="text-xs text-danger" role="alert">
                      {blockedError}
                    </p>
                  )}
                  {blockedUsers.length === 0 ? (
                    <p className="text-sm text-muted">You have not blocked anyone.</p>
                  ) : (
                    <ul className="divide-y divide-line rounded-xl border border-line bg-card">
                      {blockedUsers.map((user) => (
                        <li key={user.id} className="flex items-center justify-between gap-4 p-4">
                          <div>
                            <p className="text-sm font-medium">@{user.username}</p>
                            <p className="text-xs text-muted">
                              Blocked {formatFriendSince(user.blocked_at)}
                            </p>
                          </div>
                          <button
                            type="button"
                            disabled={unblockingID === user.id}
                            onClick={() => void handleUnblockUser(user)}
                            className="rounded-lg border border-line px-3 py-1.5 text-xs font-medium hover:bg-field disabled:opacity-50"
                          >
                            {unblockingID === user.id ? 'Unblocking…' : 'Unblock'}
                          </button>
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
              )}
            </div>
          </main>

          {/* Right Sidebar Panel (Docked on the right under the header) */}
          <aside className="w-80 flex-col gap-6 border-l border-line bg-card p-6 overflow-y-auto hidden lg:flex">
            {/* Friend Requests Widget */}
            <div className="rounded-xl border border-line bg-field p-4">
              <div className="flex items-center justify-between mb-2">
                <h3 className="text-sm font-semibold">Friend requests</h3>
                <span className="rounded-full bg-card px-2 py-0.5 text-xs">
                  {incomingRequests.length}
                </span>
              </div>
              <p className="text-xs text-muted mb-4">A couple of new connections.</p>

              {incomingRequests.length === 0 ? (
                <p className="text-xs text-muted">No pending requests right now.</p>
              ) : (
                <div className="space-y-4">
                  {incomingRequests.map((req) => (
                    <div key={req.id} className="border-b border-line pb-3 last:border-0 last:pb-0">
                      <div className="flex items-center gap-3 mb-3">
                        <div className="flex size-8 items-center justify-center rounded-full bg-accent-soft text-xs font-bold text-accent">
                          {req.from_username.substring(0, 2).toUpperCase()}
                        </div>
                        <div>
                          <p className="text-xs font-semibold">{req.from_username}</p>
                          <p className="text-[10px] text-muted">Wants to connect with you</p>
                        </div>
                      </div>
                      <div className="flex gap-2">
                        <button
                          onClick={() => void handleRespondRequest(req.id, 'accept')}
                          className="flex-1 rounded-lg bg-accent py-1.5 text-xs font-medium text-on-accent"
                        >
                          Accept
                        </button>
                        <button
                          onClick={() => void handleRespondRequest(req.id, 'decline')}
                          className="flex-1 rounded-lg border border-line bg-card py-1.5 text-xs font-medium text-fg"
                        >
                          Decline
                        </button>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>

            {/* Privacy Note Box */}
            <div className="rounded-xl border border-line bg-accent-soft/30 p-4 text-xs text-accent">
              <p className="font-semibold mb-1 flex items-center gap-1.5">
                <ShieldIcon className="size-5 text-accent" />
                <span>Connection, not collection.</span>{' '}
              </p>
              <p className="text-[11px] leading-relaxed opacity-90">
                We don’t upload your address book or suggest people from your data. Add friends on
                your own terms.
              </p>
            </div>
          </aside>
        </div>
      </div>
      {blockTarget && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4">
          <section
            role="dialog"
            aria-modal="true"
            aria-labelledby="block-confirm-title"
            className="w-full max-w-md space-y-4 rounded-xl border border-line bg-card p-6 shadow-card"
          >
            <div>
              <h2 id="block-confirm-title" className="text-lg font-semibold">
                Block @{blockTarget.username}?
              </h2>
              <p className="mt-2 text-sm text-muted">
                They will not be able to message you, send you friend requests, or see your online
                presence. You will not be able to message them or send them friend requests, and
                they will be removed from your friend list. Existing chat history is retained.
              </p>
            </div>
            {blockError && (
              <p className="text-sm text-danger" role="alert">
                {blockError}
              </p>
            )}
            <div className="flex justify-end gap-3">
              <button
                type="button"
                disabled={isBlocking}
                onClick={() => setBlockTarget(null)}
                className="rounded-lg border border-line px-4 py-2 text-sm"
              >
                Cancel
              </button>
              <button
                type="button"
                disabled={isBlocking}
                onClick={() => void handleBlockUser()}
                className="rounded-lg bg-danger px-4 py-2 text-sm font-medium text-white disabled:opacity-50"
              >
                {isBlocking ? 'Blocking…' : 'Block user'}
              </button>
            </div>
          </section>
        </div>
      )}
    </div>
  );
}

function formatFriendSince(value: string): string {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) {
    return 'Date unavailable';
  }
  return date.toLocaleDateString([], { month: 'short', day: 'numeric', year: 'numeric' });
}
