import { useEffect, useState } from 'react';
import { Link, useNavigate } from 'react-router';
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
  display_name?: string;
  is_online?: boolean;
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

type FriendsTab = 'all' | 'requests' | 'blocked';

const iconPaths = {
  add: 'M12 4v16M4 12h16',
  close: 'M5 5l14 14M19 5 5 19',
  search: 'M17 10a7 7 0 1 1-14 0 7 7 0 0 1 14 0ZM15 15l6 6',
  lock: 'M8 10V7a4 4 0 1 1 8 0v3M5 10h14v11H5zM12 14v3',
  chat: 'M21 11.5a9 9 0 0 1-9 9 10 10 0 0 1-4-.9L3 21l1.4-5A9 9 0 1 1 21 11.5Z',
  chevron: 'm6 9 6 6 6-6',
};

function Icon({
  name,
  className = 'size-5',
}: {
  name: keyof typeof iconPaths;
  className?: string;
}) {
  return (
    <svg
      aria-hidden="true"
      className={className}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.7"
      strokeLinecap="round"
      strokeLinejoin="round"
    >
      <path d={iconPaths[name]} />
    </svg>
  );
}

function initials(name: string) {
  const parts = name
    .trim()
    .split(/[\s._-]+/)
    .filter(Boolean);
  const first = parts[0];
  const last = parts[parts.length - 1];
  if (parts.length > 1 && first && last) {
    return [Array.from(first)[0], Array.from(last)[0]].join('').toUpperCase();
  }
  return Array.from(name).slice(0, 2).join('').toUpperCase();
}

const avatarColors = [
  'bg-[#d9ebe5] text-[#35695e]',
  'bg-[#e0e9ef] text-[#47667b]',
  'bg-[#f0e2e8] text-[#855c70]',
  'bg-[#e4e9ef] text-[#586b79]',
  'bg-[#ede7dc] text-[#756345]',
];

function Avatar({ name, online }: { name: string; online?: boolean }) {
  const index = Array.from(name).reduce((sum, char) => sum + char.charCodeAt(0), 0);
  return (
    <span
      aria-hidden="true"
      className={`relative grid size-11 shrink-0 place-items-center rounded-full text-sm font-semibold ${avatarColors[index % avatarColors.length]}`}
    >
      {initials(name)}
      {online && (
        <span className="absolute bottom-0 right-0 size-2.5 rounded-full border-2 border-canvas bg-accent" />
      )}
    </span>
  );
}

export function meta() {
  return [{ title: 'Friends' }, { name: 'description', content: 'Your people and connections' }];
}

export default function Friends() {
  const navigate = useNavigate();
  const [currentUser, setCurrentUser] = useState<CurrentUser | null>(null);
  const [activeTab, setActiveTab] = useState<FriendsTab>('all');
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

  const openBlockDialog = ({ id, username }: { id: string; username: string }) => {
    setBlockError(null);
    setBlockTarget({ id, username });
  };

  const tabs: { id: FriendsTab; label: string; count: number }[] = [
    { id: 'all', label: 'All friends', count: friends.length },
    { id: 'requests', label: 'Requests', count: requests.length },
    { id: 'blocked', label: 'Blocked', count: blockedUsers.length },
  ];

  const incomingRequests = requests.filter((r) => r.is_incoming);
  const friendUsernames = new Set(friends.map((friend) => friend.username));
  const normalizedFriendQuery = friendQuery.trim().replace(/^@/, '').toLowerCase();
  const filteredFriends = friends.filter(
    (friend) =>
      friend.username.toLowerCase().includes(normalizedFriendQuery) ||
      friend.display_name?.toLowerCase().includes(normalizedFriendQuery)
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
    <div className="flex h-screen w-full flex-col overflow-hidden bg-canvas text-fg supports-[height:100dvh]:h-[100dvh] lg:flex-row">
      <Sidebar currentUser={currentUser} responsive />

      {/* Main View Wrapper */}
      <div className="flex min-h-0 min-w-0 flex-1 flex-col overflow-hidden">
        {/* Full-Width Top Header (Extends all the way across to the right edge) */}
        <header className="hidden shrink-0 flex-wrap items-center justify-between gap-4 border-b border-line px-10 py-6 lg:flex">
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
              <Icon name="lock" className="size-3" /> End-to-end encrypted
            </span>
            <button
              type="button"
              aria-expanded={showAddModal}
              onClick={() => setShowAddModal((open) => !open)}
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
        <div className="flex min-h-0 flex-1 overflow-hidden">
          {/* Main Friends List Pane */}
          <main className="mx-auto w-full min-w-0 max-w-2xl flex-1 overflow-y-auto overscroll-contain px-[clamp(1rem,6vw,1.5rem)] pb-5 pt-[calc(1rem+env(safe-area-inset-top))] [overflow-wrap:anywhere] max-lg:[&_input]:text-base lg:max-w-none lg:px-10 lg:py-8">
            <header className="mb-5 lg:hidden">
              <div className="mb-5 flex items-center justify-between">
                <div className="flex items-center gap-2 text-[26px] font-bold leading-none tracking-tight">
                  <ShieldIcon className="size-5 text-accent" />
                  <span>
                    still<span className="text-accent">.</span>
                  </span>
                </div>
                <span
                  className="grid size-8 place-items-center rounded-full bg-[#e0e9ef] text-[11px] font-semibold text-[#47667b]"
                  title={currentUser?.username}
                >
                  {currentUser && initials(currentUser.username)}
                </span>
              </div>
              <div className="flex items-center justify-between">
                <h1 className="text-[28px] font-semibold leading-tight tracking-tight">Friends</h1>
                <button
                  type="button"
                  aria-expanded={showAddModal}
                  aria-label={showAddModal ? 'Close add friend' : 'Add friend'}
                  onClick={() => setShowAddModal((open) => !open)}
                  className="-mr-1.5 grid size-11 place-items-center"
                >
                  <span className="grid size-8 place-items-center rounded-lg border border-line">
                    <Icon name={showAddModal ? 'close' : 'add'} />
                  </span>
                </button>
              </div>
              <p className="mt-1 text-[13px] text-muted">Your people. Always private.</p>
              <span className="mt-3 inline-flex items-center gap-1.5 rounded-full border border-line px-3 py-1 text-[11px] text-accent">
                <Icon name="lock" className="size-3" />
                End-to-end encrypted
              </span>
            </header>

            {/* Add Friend Panel */}
            {showAddModal && (
              <div className="mb-5 rounded-xl border border-line bg-card p-4 shadow-sm">
                <h2 className="text-sm font-medium">Add a friend</h2>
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

            <div className="mb-2 flex flex-col gap-2 lg:mb-6 lg:flex-row lg:flex-wrap lg:items-center lg:justify-between lg:gap-4 lg:border-b lg:border-line">
              {activeTab === 'all' && (
                <label className="relative block w-full lg:order-last lg:mb-2 lg:w-56">
                  <span className="sr-only">Search friends</span>
                  <span className="pointer-events-none absolute inset-y-0 left-3.5 flex items-center text-muted">
                    <Icon name="search" className="size-4" />
                  </span>
                  <input
                    className="h-11 w-full rounded-lg border border-transparent bg-field pl-10 pr-3 text-base text-fg outline-none placeholder:text-sm placeholder:text-muted focus:border-accent lg:h-9 lg:border-line lg:text-xs lg:placeholder:text-xs"
                    type="search"
                    placeholder="Find a friend"
                    value={friendQuery}
                    onChange={(event) => setFriendQuery(event.currentTarget.value)}
                  />
                </label>
              )}
              <div
                role="group"
                aria-label="Friends lists"
                className="flex items-stretch gap-1 lg:gap-5"
              >
                {tabs.map(({ id, label, count }) => (
                  <button
                    key={id}
                    type="button"
                    aria-label={`${label} (${count})`}
                    aria-pressed={activeTab === id}
                    onClick={() => setActiveTab(id)}
                    className="flex min-h-11 min-w-0 items-center text-[length:clamp(0.75rem,3.4vw,0.875rem)] font-medium lg:border-b-2 lg:border-transparent lg:text-sm lg:aria-pressed:border-accent"
                  >
                    <span
                      className={`flex min-h-8 min-w-0 flex-wrap items-center justify-center gap-x-1.5 rounded-md px-[clamp(0.375rem,2vw,0.75rem)] py-1 lg:px-0 ${
                        activeTab === id ? 'bg-field text-fg lg:bg-transparent' : 'text-muted'
                      }`}
                    >
                      <span className="break-normal">{label}</span>
                      <span className="rounded-full text-[11px] tabular-nums text-muted lg:bg-field lg:px-2 lg:py-0.5 lg:text-xs">
                        {count}
                      </span>
                    </span>
                  </button>
                ))}
              </div>
            </div>

            <div>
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
                <>
                  <ul className="divide-y divide-line border-b border-line lg:hidden">
                    {filteredFriends.length === 0 && (
                      <li className="py-8 text-center text-sm text-muted">
                        {friends.length ? 'No friends match your search.' : 'No friends added yet.'}
                      </li>
                    )}
                    {filteredFriends.map((friend) => (
                      <li key={friend.id} className="relative">
                        <details className="group">
                          <summary className="flex min-h-[68px] cursor-pointer list-none items-center gap-3 py-3 pr-12 [&::-webkit-details-marker]:hidden">
                            <Avatar
                              name={friend.display_name || friend.username}
                              online={friend.is_online === true}
                            />
                            <span className="min-w-0">
                              <span className="flex items-center gap-1">
                                <span className="truncate text-sm font-medium">
                                  {friend.display_name || friend.username}
                                </span>
                                <Icon
                                  name="chevron"
                                  className="size-3.5 shrink-0 text-muted group-open:rotate-180"
                                />
                              </span>
                              <span className="mt-0.5 block truncate text-xs text-muted">
                                {friend.is_online === true ? 'Online now' : `@${friend.username}`}
                              </span>
                            </span>
                          </summary>
                          <div className="pb-3">
                            <p className="mb-2 text-xs text-muted">
                              @{friend.username} · Friends since {formatFriendSince(friend.since)}
                            </p>
                            <div className="flex gap-2">
                              <button
                                type="button"
                                onClick={() => void handleRemoveFriend(friend)}
                                disabled={removingFriendID === friend.id}
                                aria-label={`Remove @${friend.username}`}
                                className="min-h-11 flex-1 rounded-lg border border-line text-sm text-danger disabled:opacity-50"
                              >
                                {removingFriendID === friend.id ? 'Removing…' : 'Remove'}
                              </button>
                              <button
                                type="button"
                                onClick={() => openBlockDialog(friend)}
                                aria-label={`Block @${friend.username}`}
                                className="min-h-11 flex-1 rounded-lg border border-danger/40 text-sm text-danger"
                              >
                                Block
                              </button>
                            </div>
                          </div>
                        </details>
                        <Link
                          to={`/chats?friend=${encodeURIComponent(friend.id)}`}
                          aria-label={`Message @${friend.username}`}
                          className="absolute -right-1 top-3 grid size-11 place-items-center text-accent"
                        >
                          <span className="grid size-9 place-items-center rounded-lg border border-line">
                            <Icon name="chat" className="size-[18px]" />
                          </span>
                        </Link>
                      </li>
                    ))}
                  </ul>
                  <div className="hidden overflow-hidden rounded-xl border border-line bg-card shadow-card lg:block">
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
                                <div className="flex shrink-0 size-9 items-center justify-center rounded-full bg-accent-soft text-xs font-bold text-accent">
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
                                  onClick={() => openBlockDialog(friend)}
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
                </>
              ) : activeTab === 'requests' ? (
                <div className="space-y-3">
                  {requests.length === 0 ? (
                    <p className="text-sm text-muted">No pending requests.</p>
                  ) : (
                    requests.map((req) => (
                      <div
                        key={req.id}
                        className="flex flex-col gap-3 rounded-xl border border-line bg-card p-4 sm:flex-row sm:items-center sm:justify-between"
                      >
                        <div className="flex min-w-0 items-center gap-3">
                          <span className="shrink-0 lg:hidden">
                            <Avatar name={req.from_username} />
                          </span>
                          <div className="min-w-0">
                            <p className="text-sm font-medium">{req.from_username}</p>
                            <p className="text-xs text-muted">
                              {req.is_incoming ? 'Wants to connect with you' : 'Outgoing request'}
                            </p>
                          </div>
                        </div>
                        {req.is_incoming && (
                          <div className="flex shrink-0 gap-2 max-lg:[&_button]:min-h-11 max-sm:[&_button]:flex-1">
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
                        onBlock={openBlockDialog}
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
                        <li
                          key={user.id}
                          className="flex items-center justify-between gap-3 p-3 lg:p-4"
                        >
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
                            className="shrink-0 rounded-lg border border-line px-3 py-1.5 text-xs font-medium hover:bg-field disabled:opacity-50 max-lg:min-h-11"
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
          <aside className="hidden w-80 shrink-0 flex-col gap-6 overflow-y-auto border-l border-line bg-card p-6 [overflow-wrap:anywhere] xl:flex">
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
            className="max-h-full w-full max-w-md space-y-4 overflow-y-auto rounded-xl border border-line bg-card p-4 shadow-card [overflow-wrap:anywhere] sm:p-6"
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
            <div className="flex flex-wrap justify-end gap-3 max-lg:[&_button]:min-h-11">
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
