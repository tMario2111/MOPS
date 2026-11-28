import React, { useState, useRef, useEffect } from 'react';
import { useNavigate, useLocation } from 'react-router';
import { ApiError, apiRequest } from '../lib/api';
import { clearActivePrivateKeys } from '../lib/crypto-session';

interface SidebarProps {
  currentUser?: {
    username: string;
  } | null;
}

type SidebarIconName = 'chats' | 'friends' | 'settings' | 'shield' | 'more';

function SidebarIcon({ name }: { name: SidebarIconName }) {
  const paths: Record<SidebarIconName, React.ReactNode> = {
    chats: <path d="M20 11.5a8 8 0 0 1-8 8H4l1.6-4A8 8 0 1 1 20 11.5Z" />,
    friends: (
      <>
        <circle cx="9" cy="8" r="3" />
        <path d="M3 20v-2a6 6 0 0 1 12 0v2m1-14a3 3 0 0 1 0 6m2 2a5 5 0 0 1 3 4v2" />
      </>
    ),
    settings: (
      <>
        <circle cx="12" cy="12" r="3" />
        <path d="m19.4 15 .1.1 1.4 1.1-1.4 2.4-1.7-.7a8 8 0 0 1-1.7 1l-.3 1.8h-2.8l-.3-1.8a8 8 0 0 1-1.7-1l-1.7.7-1.4-2.4 1.4-1.1a7 7 0 0 1 0-2l-1.4-1.1 1.4-2.4 1.7.7a8 8 0 0 1 1.7-1l.3-1.8h2.8l.3 1.8a8 8 0 0 1 1.7 1l1.7-.7 1.4 2.4-1.4 1.1a7 7 0 0 1 0 2Z" />
      </>
    ),
    shield: (
      <>
        <path d="M12 3 4 6v6c0 5 8 9 8 9s8-4 8-9V6l-8-3Z" />
        <path d="m8.5 12 2.5 2.5 4.5-5" />
      </>
    ),
    more: (
      <>
        <circle cx="5" cy="12" r="1" />
        <circle cx="12" cy="12" r="1" />
        <circle cx="19" cy="12" r="1" />
      </>
    ),
  };

  return (
    <svg
      className="size-[18px] shrink-0"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.7"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      {paths[name]}
    </svg>
  );
}

export const Sidebar: React.FC<SidebarProps> = ({ currentUser }) => {
  const navigate = useNavigate();
  const location = useLocation();
  const [showMenu, setShowMenu] = useState(false);
  const [isLoggingOut, setIsLoggingOut] = useState(false);
  const [logoutError, setLogoutError] = useState<string | null>(null);
  const menuRef = useRef<HTMLDivElement>(null);

  const isActive = (path: string) => location.pathname === path;

  // Extract initials for the avatar (fallback to 'JL')
  const username = currentUser?.username || 'Jamie Lewis';
  const initials = username.substring(0, 2).toUpperCase();

  useEffect(() => {
    function handleClickOutside(event: MouseEvent) {
      if (menuRef.current && !menuRef.current.contains(event.target as Node)) {
        setShowMenu(false);
      }
    }
    document.addEventListener('mousedown', handleClickOutside);
    return () => document.removeEventListener('mousedown', handleClickOutside);
  }, []);

  async function handleLogout() {
    setIsLoggingOut(true);
    setLogoutError(null);
    try {
      await apiRequest('/api/auth/logout');
      clearActivePrivateKeys();
      void navigate('/login');
    } catch (logoutError) {
      // A 401 means the session is already gone, which is what logout wants.
      if (logoutError instanceof ApiError && logoutError.status === 401) {
        clearActivePrivateKeys();
        void navigate('/login');
        return;
      }
      setIsLoggingOut(false);
      setShowMenu(false);
      setLogoutError('Could not log out. Please check your connection and try again.');
    }
  }

  return (
    <aside className="chat-sidebar flex h-full w-[216px] shrink-0 flex-col justify-between border-r border-line p-[18px]">
      <div>
        <div className="flex items-center gap-2.5">
          <SidebarIcon name="shield" />
          <span className="text-lg font-semibold tracking-tight">
            still<span className="text-accent">.</span>
          </span>
        </div>

        <div className="mt-8 space-y-1">
          <p className="px-2.5 pb-1 text-[9px] font-medium uppercase tracking-[0.14em] text-muted">
            Your space
          </p>
          {(
            [
              { label: 'Chats', path: '/chats', icon: 'chats' },
              { label: 'Friends', path: '/friends', icon: 'friends' },
              { label: 'Settings', path: '/account', icon: 'settings' },
            ] as const
          ).map((item) => (
            <button
              key={item.path}
              type="button"
              onClick={() => void navigate(item.path)}
              aria-current={isActive(item.path) ? 'page' : undefined}
              className={`flex w-full items-center gap-2.5 rounded-lg px-2.5 py-2 text-[13px] font-medium transition ${
                isActive(item.path)
                  ? 'bg-accent-soft text-accent'
                  : 'text-muted hover:bg-field hover:text-fg'
              }`}
            >
              <SidebarIcon name={item.icon} />
              {item.label}
            </button>
          ))}
        </div>
      </div>

      <div ref={menuRef}>
        {logoutError && (
          <p className="mb-3 text-xs text-danger" role="alert">
            {logoutError}
          </p>
        )}
        {/* Popup Menu */}
        {showMenu && (
          <div className="absolute bottom-full left-0 z-50 mb-2 w-full rounded-lg border border-line bg-card py-1 shadow-card">
            <button
              onClick={() => {
                void handleLogout();
              }}
              disabled={isLoggingOut}
              className="flex w-full items-center px-4 py-2 text-xs font-medium text-danger transition hover:bg-field disabled:opacity-50"
            >
              {isLoggingOut ? 'Logging out...' : 'Log out'}
            </button>
          </div>
        )}

        <div className="mb-4 rounded-lg border border-line/80 bg-field/60 p-3">
          <div className="flex items-center gap-2 text-accent">
            <SidebarIcon name="shield" />
            <p className="text-[11px] font-medium text-fg">A little more private.</p>
          </div>
          <p className="mt-1.5 text-[10px] leading-4 text-muted">
            Your conversations are protected between you and your friends.
          </p>
        </div>

        <div className="relative -mx-[18px] border-t border-line px-[18px] pt-3">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-3 overflow-hidden">
              <div className="flex size-8 shrink-0 items-center justify-center rounded-full bg-accent-soft text-xs font-bold text-accent">
                {initials}
              </div>
              <div className="truncate text-xs">
                <p className="truncate font-medium">{username}</p>
                <p className="truncate text-muted">Personal account</p>
              </div>
            </div>
            <button
              onClick={() => setShowMenu((prev) => !prev)}
              className="flex size-8 shrink-0 items-center justify-center rounded-lg text-muted transition hover:bg-field hover:text-fg"
              aria-label="Account options"
            >
              <SidebarIcon name="more" />
            </button>
          </div>
        </div>
      </div>
    </aside>
  );
};
