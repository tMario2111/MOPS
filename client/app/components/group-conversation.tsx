import { useEffect, useRef, useState } from 'react';
import type { FormEvent, KeyboardEvent, ReactNode } from 'react';

import { ApiError, apiRequest } from '../lib/api';
import { catchUpCursor, mergeMessages } from '../lib/chat-sync';
import { getActivePrivateKeys } from '../lib/crypto-session';
import {
  decryptGroupMessage,
  getGroupKey,
  groupMessagesPath,
  memberName,
  UNREADABLE_MESSAGE,
  type GroupConversation as Group,
  type GroupMessage,
  type GroupViewer,
} from '../lib/groups';
import { encryptTextMessage } from '../lib/message-crypto';

const MESSAGE_PAGE_SIZE = 50;

interface RenderedGroupMessage {
  id: string;
  sender_id: string;
  text: string;
  client_timestamp: string;
  server_seq: number;
}

export type GroupMessageListener = (message: GroupMessage) => void;

export function groupInitials(name: string): string {
  const words = name.trim().split(/\s+/).filter(Boolean);
  const initials =
    words.length > 1 ? `${words[0][0]}${words[1][0]}` : (words[0] ?? '?').slice(0, 2);
  return initials.toUpperCase();
}

/** The right-hand panel for a group conversation. Mount it with `key={group.id}`. */
export function GroupConversationPanel({
  group,
  viewer,
  keyCache,
  subscribe,
  reloadToken,
  canSend,
  notice,
  onOpenInfo,
  onBack,
  onSent,
  onStale,
  onUnauthorized,
}: {
  group: Group;
  viewer: GroupViewer;
  keyCache: Map<string, Uint8Array>;
  /** Registers a listener for live messages in this group. */
  subscribe: (chatID: string, listener: GroupMessageListener) => () => void;
  /** Changes when the group or the connection changed and history must be refetched. */
  reloadToken: number;
  canSend: boolean;
  notice?: ReactNode;
  /** Opens the group's settings. */
  onOpenInfo?: () => void;
  onBack: () => void;
  onSent: (message: GroupMessage, text: string) => void;
  /** The server refused a send because the key epoch moved on. */
  onStale: () => void;
  onUnauthorized: () => void;
}) {
  const [messages, setMessages] = useState<RenderedGroupMessage[]>([]);
  const [isLoading, setIsLoading] = useState(true);
  const [draft, setDraft] = useState('');
  const [isSending, setIsSending] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const messagesRef = useRef<RenderedGroupMessage[]>([]);
  const groupRef = useRef(group);
  const endRef = useRef<HTMLDivElement>(null);
  const callbacks = useRef({ onUnauthorized, onStale });
  const groupID = group.id;

  useEffect(() => {
    groupRef.current = group;
    callbacks.current = { onUnauthorized, onStale };
  });

  useEffect(() => {
    messagesRef.current = messages;
    endRef.current?.scrollIntoView?.({ behavior: 'smooth', block: 'end' });
  }, [messages]);

  async function render(message: GroupMessage, privateKey: Uint8Array) {
    let text: string;
    try {
      text = await decryptGroupMessage(message, groupRef.current, viewer, privateKey, keyCache);
    } catch {
      text = UNREADABLE_MESSAGE;
    }
    return {
      id: message.id,
      sender_id: message.sender_id,
      text,
      client_timestamp: message.client_timestamp,
      server_seq: message.server_seq,
    };
  }

  // Loads the latest page, then anything newer than what is already shown.
  useEffect(() => {
    let active = true;
    const privateKeys = getActivePrivateKeys();
    if (!privateKeys) {
      callbacks.current.onUnauthorized();
      return;
    }
    const privateKey = privateKeys.x25519PrivateKey;
    void (async () => {
      try {
        let cursor = catchUpCursor(messagesRef.current);
        let hasMore = true;
        while (active && hasMore) {
          const query = cursor === null ? '' : `?after=${cursor}`;
          const response = await apiRequest<{ messages: GroupMessage[] }>(
            `${groupMessagesPath(groupID)}${query}`,
            { method: 'GET' }
          );
          const rendered = await Promise.all(
            response.messages.map((message) => render(message, privateKey))
          );
          if (!active) return;
          setMessages((current) => mergeMessages(current, rendered));
          hasMore = cursor !== null && response.messages.length === MESSAGE_PAGE_SIZE;
          cursor = response.messages.at(-1)?.server_seq ?? cursor;
        }
      } catch (loadError) {
        if (loadError instanceof ApiError && loadError.status === 401) {
          callbacks.current.onUnauthorized();
          return;
        }
        if (active) {
          setError(loadError instanceof Error ? loadError.message : 'Could not load messages.');
        }
      } finally {
        if (active) setIsLoading(false);
      }
    })();
    return () => {
      active = false;
    };
    // `render` only reads refs and stable props.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [groupID, reloadToken]);

  useEffect(
    () =>
      subscribe(groupID, (message) => {
        const privateKeys = getActivePrivateKeys();
        if (!privateKeys) return;
        void render(message, privateKeys.x25519PrivateKey).then((rendered) =>
          setMessages((current) => mergeMessages(current, [rendered]))
        );
      }),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [groupID, subscribe]
  );

  async function send(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const text = draft.trim();
    const privateKeys = getActivePrivateKeys();
    if (!text || !canSend || isSending) return;
    if (!privateKeys) {
      onUnauthorized();
      return;
    }
    const target = group;
    setIsSending(true);
    setError(null);
    try {
      const key = await getGroupKey(
        target.id,
        target.current_epoch,
        viewer,
        privateKeys.x25519PrivateKey,
        keyCache
      );
      const encrypted = await encryptTextMessage(
        text,
        target.id,
        target.current_epoch,
        crypto.randomUUID(),
        viewer.id,
        key,
        privateKeys.ed25519PrivateKey
      );
      const saved = await apiRequest<GroupMessage>(groupMessagesPath(target.id), {
        body: {
          id: encrypted.id,
          epoch: encrypted.epoch,
          type: encrypted.type,
          ciphertext: encrypted.ciphertext,
          nonce: encrypted.nonce,
          signature: encrypted.signature,
          client_timestamp: encrypted.client_timestamp,
        },
      });
      if (groupRef.current.id === target.id) {
        setMessages((current) =>
          mergeMessages(current, [
            {
              id: saved.id,
              sender_id: saved.sender_id,
              text,
              client_timestamp: saved.client_timestamp,
              server_seq: saved.server_seq,
            },
          ])
        );
        setDraft('');
      }
      onSent(saved, text);
    } catch (sendError) {
      if (sendError instanceof ApiError && sendError.status === 401) {
        onUnauthorized();
        return;
      }
      if (sendError instanceof ApiError && sendError.status === 409) {
        setError('The group changed. Updating, then try sending again.');
        onStale();
        return;
      }
      setError(sendError instanceof Error ? sendError.message : 'Could not send this message.');
    } finally {
      setIsSending(false);
    }
  }

  function handleKeyDown(event: KeyboardEvent<HTMLTextAreaElement>) {
    if (event.key === 'Enter' && !event.shiftKey) {
      event.preventDefault();
      event.currentTarget.form?.requestSubmit();
    }
  }

  return (
    <>
      <header className="flex items-center gap-3 border-b border-line px-4 py-4 sm:px-7">
        <button
          className="rounded-lg px-2 py-1 text-sm text-muted hover:bg-field sm:hidden"
          type="button"
          onClick={onBack}
          aria-label="Back to conversations"
        >
          ←
        </button>
        <div className="relative -mx-2 flex min-w-0 flex-1 items-center gap-3 rounded-xl px-2 py-1 transition hover:bg-accent-soft/40 has-[button:focus-visible]:outline-2 has-[button:focus-visible]:outline-accent">
          {/* Covers the avatar and name, so the whole area opens the group's settings. */}
          <button
            type="button"
            onClick={onOpenInfo}
            className="absolute inset-0 cursor-pointer rounded-xl outline-none"
            aria-label="Group info"
            title="Group settings"
          />
          <span className="pointer-events-none flex size-10 shrink-0 items-center justify-center rounded-xl bg-accent-soft text-xs font-semibold text-accent">
            {groupInitials(group.name)}
          </span>
          <div className="pointer-events-none min-w-0 flex-1">
            <h2 className="truncate text-sm font-semibold">{group.name}</h2>
            <p className="truncate text-[11px] text-muted">
              {group.members.length} {group.members.length === 1 ? 'member' : 'members'}
              {group.description ? ` · ${group.description}` : ''}
            </p>
          </div>
        </div>
        <span className="hidden items-center gap-1.5 rounded-full border border-line px-2.5 py-1.5 text-[10px] text-accent sm:inline-flex">
          End-to-end encrypted
        </span>
      </header>

      <div className="flex-1 overflow-y-auto px-4 py-5 sm:px-10 sm:py-7">
        {isLoading && messages.length === 0 ? (
          <p className="text-center text-xs text-muted">Loading messages...</p>
        ) : messages.length === 0 ? (
          <div className="flex h-full flex-col items-center justify-center px-6 text-center">
            <h3 className="text-lg font-medium">No messages yet.</h3>
            <p className="mt-2 max-w-sm text-sm leading-6 text-muted">
              Messages are end-to-end encrypted for the members of {group.name}. New members cannot
              read messages sent before they joined.
            </p>
          </div>
        ) : (
          <ol className="mx-auto max-w-3xl space-y-2" aria-label="Group messages">
            {messages.map((message, index) => {
              const isOutgoing = message.sender_id === viewer.id;
              const previous = messages[index - 1];
              const startsRun = previous === undefined || previous.sender_id !== message.sender_id;
              return (
                <li key={message.id} className={isOutgoing ? 'text-right' : ''}>
                  {!isOutgoing && startsRun && (
                    <p className="mb-1 px-1 text-[10px] font-medium text-accent">
                      {memberName(group, message.sender_id)}
                    </p>
                  )}
                  <p
                    className={`inline-block max-w-[85%] rounded-2xl px-4 py-2.5 text-left text-sm leading-6 sm:max-w-[70%] ${
                      isOutgoing ? 'bg-[#214e49] text-[#e0f3ed]' : 'bg-[#1d2a36] text-fg'
                    }`}
                  >
                    {message.text}
                  </p>
                  <time className="mt-1 block px-1 text-[9px] text-muted">
                    {formatTime(message.client_timestamp)}
                  </time>
                </li>
              );
            })}
          </ol>
        )}
        <div ref={endRef} />
      </div>

      <footer className="border-t border-line px-4 py-4 sm:px-7">
        {notice && <div className="mb-3">{notice}</div>}
        <form onSubmit={(event) => void send(event)}>
          <div
            className={`mx-auto flex max-w-3xl items-center gap-2 rounded-xl border border-line p-2 ${
              canSend ? 'bg-[#101820]' : 'bg-field opacity-70'
            }`}
          >
            <textarea
              className="min-h-9 flex-1 resize-none bg-transparent px-1 py-2 text-xs text-fg outline-none placeholder:text-muted"
              aria-label="Message"
              placeholder={`Message ${group.name}`}
              rows={1}
              value={draft}
              onChange={(event) => setDraft(event.currentTarget.value)}
              onKeyDown={handleKeyDown}
              disabled={isSending || !canSend}
            />
            <button
              className="rounded-lg bg-accent px-3 py-2 text-xs font-medium text-on-accent transition hover:bg-accent-hover disabled:cursor-not-allowed disabled:opacity-50"
              type="submit"
              aria-label="Send message"
              disabled={!draft.trim() || isSending || !canSend}
            >
              Send
            </button>
          </div>
          {error && (
            <p className="mx-auto mt-2 max-w-3xl text-xs text-danger" role="alert">
              {error}
            </p>
          )}
        </form>
      </footer>
    </>
  );
}

function formatTime(value: string): string {
  const date = new Date(value);
  return Number.isNaN(date.getTime())
    ? 'Time unavailable'
    : date.toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' });
}
