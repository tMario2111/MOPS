import { useEffect, useId, useRef } from 'react';
import type { ReactNode } from 'react';

import type { ContactKeyStatus } from '../lib/contact-keys';
import type { GroupConversation, GroupMember } from '../lib/groups';
import { ContactKeyBadge } from './contact-verification';
import { groupInitials } from './group-conversation';

/** Admins first, then in the order people joined. */
export function sortMembers(members: GroupMember[]): GroupMember[] {
  return members
    .map((member, index) => ({ member, index }))
    .sort(
      (a, b) =>
        Number(b.member.role === 'admin') - Number(a.member.role === 'admin') || a.index - b.index
    )
    .map(({ member }) => member);
}

function formatJoined(value: string): string {
  const date = new Date(value);
  return Number.isNaN(date.getTime())
    ? ''
    : `Joined ${date.toLocaleDateString([], { month: 'short', day: 'numeric', year: 'numeric' })}`;
}

/** Group details: name, description and the members with their roles (#54). */
export function GroupInfoPanel({
  group,
  viewerID,
  keyStatusOf,
  onVerify,
  onClose,
  memberActions,
  children,
}: {
  group: GroupConversation;
  viewerID: string;
  keyStatusOf: (memberID: string) => ContactKeyStatus | null;
  onVerify: (memberID: string) => void;
  onClose: () => void;
  /** Extra controls for one member row, such as removing them. */
  memberActions?: (member: GroupMember) => ReactNode;
  /** Sections shown below the member list. */
  children?: ReactNode;
}) {
  const titleID = useId();
  const closeButton = useRef<HTMLButtonElement>(null);
  const isAdmin = group.role === 'admin';

  useEffect(() => {
    closeButton.current?.focus();
    function closeOnEscape(event: globalThis.KeyboardEvent) {
      if (event.key === 'Escape') onClose();
    }
    document.addEventListener('keydown', closeOnEscape);
    return () => document.removeEventListener('keydown', closeOnEscape);
  }, [onClose]);

  return (
    <div className="fixed inset-0 z-40 flex justify-end bg-black/50">
      <aside
        className="flex h-full w-full max-w-sm flex-col border-l border-line bg-card shadow-card"
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleID}
      >
        <header className="flex items-start gap-3 border-b border-line p-5">
          <span className="flex size-12 shrink-0 items-center justify-center rounded-xl bg-accent-soft text-sm font-semibold text-accent">
            {groupInitials(group.name)}
          </span>
          <div className="min-w-0 flex-1">
            <h2 id={titleID} className="break-words text-base font-semibold">
              {group.name}
            </h2>
            {group.description ? (
              <p className="mt-1 whitespace-pre-line break-words text-xs leading-5 text-muted">
                {group.description}
              </p>
            ) : (
              <p className="mt-1 text-xs text-muted">No description</p>
            )}
          </div>
          <button
            ref={closeButton}
            type="button"
            onClick={onClose}
            className="rounded-lg px-2 py-1 text-sm text-muted hover:bg-field hover:text-fg"
            aria-label="Close group info"
          >
            ✕
          </button>
        </header>
        <div className="flex-1 overflow-y-auto p-5">
          <h3 className="text-xs font-semibold uppercase tracking-[0.12em] text-muted">
            {group.members.length} {group.members.length === 1 ? 'member' : 'members'}
          </h3>
          <ul className="mt-3 space-y-1" aria-label="Group members">
            {sortMembers(group.members).map((member) => {
              const isSelf = member.id === viewerID;
              const status = isSelf ? null : keyStatusOf(member.id);
              return (
                <li key={member.id} className="flex items-center gap-3 rounded-lg px-2 py-2">
                  <span className="flex size-8 shrink-0 items-center justify-center rounded-full bg-accent-soft text-[10px] font-semibold text-accent">
                    {member.username.slice(0, 2).toUpperCase()}
                  </span>
                  <span className="min-w-0 flex-1">
                    <span className="flex items-center gap-1.5 text-sm">
                      <span className="truncate font-medium">{member.username}</span>
                      {isSelf && <span className="text-[11px] text-muted">(you)</span>}
                      {member.role === 'admin' && (
                        <span className="rounded bg-accent-soft px-1.5 py-0.5 text-[9px] font-medium uppercase text-accent">
                          Admin
                        </span>
                      )}
                    </span>
                    <span className="block text-[10px] text-muted">
                      {formatJoined(member.joined_at)}
                    </span>
                  </span>
                  {status && (
                    <ContactKeyBadge
                      status={status}
                      username={member.username}
                      onClick={() => onVerify(member.id)}
                    />
                  )}
                  {!isSelf && memberActions?.(member)}
                </li>
              );
            })}
          </ul>
          {!isAdmin && (
            <p className="mt-4 text-[11px] leading-5 text-muted">
              Only admins can change the group or its members.
            </p>
          )}
          {children}
        </div>
      </aside>
    </div>
  );
}
