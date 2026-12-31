import { useCallback, useEffect, useRef, useState } from 'react';
import type { FormEvent, KeyboardEvent, ReactNode } from 'react';

import { ApiError, apiRequest } from '../lib/api';
import { catchUpCursor, mergeMessages } from '../lib/chat-sync';
import { getActivePrivateKeys } from '../lib/crypto-session';
import {
  canReadGroupEpoch,
  decryptGroupContent,
  getGroupKey,
  groupMessagesPath,
  memberName,
  UNREADABLE_MESSAGE,
  type GroupConversation as Group,
  type GroupMessage,
  type GroupViewer,
} from '../lib/groups';
import { encryptTextMessage, MAX_IMAGE_LABEL } from '../lib/message-crypto';
import {
  encryptGroupPhoto,
  GROUP_IMAGE_TYPES,
  GroupPhotoQueue,
  validateGroupPhoto,
  type GroupPhoto,
  type PhotoResult,
} from '../lib/group-images';
import { ChatPhoto, PaperclipIcon } from './chat-photo';
import { jumpToMessage, MessageBubble, Quote, type RenderedMessage } from './message-bubble';

const MESSAGE_PAGE_SIZE = 50;

interface RenderedGroupMessage extends RenderedMessage {
  epoch: number;
  photo?: GroupPhoto;
}

function availableRows(rows: Array<RenderedGroupMessage | null>) {
  return rows.filter((row): row is RenderedGroupMessage => row !== null);
}

export type GroupMessageListener = (message: GroupMessage) => void;

export function groupInitials(name: string): string {
  const words = name.trim().split(/\s+/).filter(Boolean);
  const initials =
    words.length > 1 ? `${words[0][0]}${words[1][0]}` : (words[0] ?? '?').slice(0, 2);
  return initials.toUpperCase();
}

/** The right-hand panel for a group conversation. Remount when the viewer or membership changes. */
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
  const [replyId, setReplyId] = useState<string | null>(null);
  const [loadingEarlier, setLoadingEarlier] = useState(false);
  const [reachedStart, setReachedStart] = useState(false);
  const fileInput = useRef<HTMLInputElement>(null);
  const photoQueue = useRef<GroupPhotoQueue | null>(null);
  const [photos, setPhotos] = useState<Map<string, PhotoResult>>(new Map());
  const inputRef = useRef<HTMLTextAreaElement>(null);
  const pendingJump = useRef<string | null>(null);
  const endRef = useRef<HTMLDivElement>(null);
  const groupID = group.id;
  const enabled =
    canSend && !group.rotation_required && canReadGroupEpoch(group, viewer, group.current_epoch);
  const context = useRef({ group, viewer, enabled, onUnauthorized });
  const mounted = useRef(false);
  const visible = messages.map((message): RenderedGroupMessage => {
    if (!message.photo) return message;
    const result = photos.get(message.photo.message.signature);
    if (!result) return message;
    if ('error' in result) return { ...message, text: result.error, unavailable: true };
    return { ...message, imageUrl: result.url };
  });
  const byId = new Map(visible.map((message) => [message.id, message] as const));
  const replyTo = replyId ? byId.get(replyId) : undefined;
  const first = messages[0]?.server_seq;
  const last = messages.at(-1)?.server_seq;

  useEffect(() => {
    context.current = { group, viewer, enabled, onUnauthorized };
  });

  useEffect(() => {
    mounted.current = true;
    const queue = new GroupPhotoQueue();
    photoQueue.current = queue;
    return () => {
      mounted.current = false;
      queue.dispose();
      photoQueue.current = null;
    };
  }, []);

  useEffect(() => {
    messagesRef.current = messages;
    if (pendingJump.current) {
      jumpToMessage(pendingJump.current, 'group');
      pendingJump.current = null;
    }
  }, [messages]);

  // Prepending older history must not scroll the user back to the newest message.
  useEffect(() => {
    if (last !== undefined) endRef.current?.scrollIntoView?.({ behavior: 'smooth', block: 'end' });
  }, [last]);

  // The text and signed metadata appear immediately. Fetch the actual photos
  // separately so an unavailable attachment cannot delay the whole thread.
  useEffect(() => {
    for (const row of messages) {
      if (!row.photo) continue;
      const key = keyCache.get(`${groupID}:${row.epoch}`);
      if (!key) continue;
      const signature = row.photo.message.signature;
      photoQueue.current?.add(
        groupID,
        row.photo,
        key,
        (result) => setPhotos((current) => new Map(current).set(signature, result)),
        () => context.current.onUnauthorized()
      );
    }
  }, [groupID, keyCache, messages]);

  const render = useCallback(
    async (message: GroupMessage, privateKey: Uint8Array): Promise<RenderedGroupMessage | null> => {
      const { group: room, viewer: reader } = context.current;
      if (!canReadGroupEpoch(room, reader, message.epoch)) return null;
      const base = {
        id: message.id,
        chat_id: room.id,
        epoch: message.epoch,
        kind: message.type,
        sender_id: message.sender_id,
        client_timestamp: message.client_timestamp,
        server_seq: message.server_seq,
      };
      try {
        const content = await decryptGroupContent(message, room, reader, privateKey, keyCache);
        return { ...base, ...content };
      } catch (cause) {
        if (cause instanceof ApiError && cause.status === 401) throw cause;
        return {
          ...base,
          text:
            message.type === 'image'
              ? 'Unable to verify or decrypt this image'
              : UNREADABLE_MESSAGE,
          unavailable: true,
        };
      }
    },
    [keyCache]
  );

  // Loads the latest page, then anything newer than what is already shown.
  useEffect(() => {
    let active = true;
    const privateKeys = getActivePrivateKeys();
    if (!privateKeys) {
      context.current.onUnauthorized();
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
          if (!active) return;
          const rendered = await Promise.all(
            response.messages.map((message) => render(message, privateKey))
          );
          if (!active) return;
          const rows = availableRows(rendered);
          setMessages((current) => mergeMessages(current, rows));
          if (cursor === null) {
            setReachedStart(rows.length < MESSAGE_PAGE_SIZE);
          }
          const next = response.messages.at(-1)?.server_seq;
          hasMore =
            cursor !== null &&
            next !== undefined &&
            next > cursor &&
            response.messages.length === MESSAGE_PAGE_SIZE;
          cursor = next ?? cursor;
        }
      } catch (loadError) {
        if (!active) return;
        if (loadError instanceof ApiError && loadError.status === 401) {
          context.current.onUnauthorized();
          return;
        }
        setError(loadError instanceof Error ? loadError.message : 'Could not load messages.');
      } finally {
        if (active) setIsLoading(false);
      }
    })();
    return () => {
      active = false;
    };
  }, [groupID, reloadToken, render]);

  useEffect(() => {
    let active = true;
    const unsubscribe = subscribe(groupID, (message) => {
      const privateKeys = getActivePrivateKeys();
      if (!privateKeys) return;
      void render(message, privateKeys.x25519PrivateKey)
        .then((row) => {
          if (active && row) setMessages((current) => mergeMessages(current, [row]));
        })
        .catch((cause: unknown) => {
          if (!active) return;
          if (cause instanceof ApiError && cause.status === 401) {
            context.current.onUnauthorized();
          } else {
            setError('Could not receive this group message.');
          }
        });
    });
    return () => {
      active = false;
      unsubscribe();
    };
  }, [groupID, subscribe, render]);

  async function loadEarlier(targetId: string) {
    if (loadingEarlier || reachedStart || !first || first <= 1) return;
    const keys = getActivePrivateKeys();
    if (!keys) return onUnauthorized();
    setLoadingEarlier(true);
    setError(null);
    try {
      const page = await apiRequest<{ messages: GroupMessage[] }>(
        `${groupMessagesPath(groupID)}?before=${first}`,
        { method: 'GET' }
      );
      if (!mounted.current) return;
      const older = page.messages.filter((message) => message.server_seq < first);
      const rows = availableRows(
        await Promise.all(older.map((message) => render(message, keys.x25519PrivateKey)))
      );
      if (!mounted.current) return;
      if (rows.some((row) => row.id === targetId && !row.unavailable)) {
        pendingJump.current = targetId;
      }
      setMessages((current) => mergeMessages(current, rows));
      setReachedStart(rows.length < MESSAGE_PAGE_SIZE);
    } catch (cause) {
      if (!mounted.current) return;
      if (cause instanceof ApiError && cause.status === 401) return onUnauthorized();
      setError('Could not load earlier messages. Please try again.');
    } finally {
      if (mounted.current) setLoadingEarlier(false);
    }
  }

  function quoteAuthor(message: RenderedGroupMessage, composing = false) {
    if (message.sender_id === viewer.id) return composing ? 'yourself' : 'You';
    return memberName(group, message.sender_id);
  }

  function cancelReply() {
    setReplyId(null);
    inputRef.current?.focus({ preventScroll: true });
  }

  function submitText(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    void send();
  }

  async function send(file?: File) {
    const text = draft.trim();
    const privateKeys = getActivePrivateKeys();
    if ((!file && !text) || !enabled || isSending) return;
    if (replyId && (!replyTo || replyTo.unavailable)) return;
    if (!privateKeys) {
      onUnauthorized();
      return;
    }
    const target = group;
    setIsSending(true);
    setError(null);
    try {
      if (file) validateGroupPhoto(file);
      const key = await getGroupKey(
        target.id,
        target.current_epoch,
        viewer,
        privateKeys.x25519PrivateKey,
        keyCache
      );
      const messageId = crypto.randomUUID();
      const { envelope: encrypted, encoded } = file
        ? await encryptGroupPhoto(
            file,
            target.id,
            target.current_epoch,
            messageId,
            viewer.id,
            key,
            privateKeys.ed25519PrivateKey,
            replyTo?.id
          )
        : {
            envelope: await encryptTextMessage(
              text,
              target.id,
              target.current_epoch,
              messageId,
              viewer.id,
              key,
              privateKeys.ed25519PrivateKey,
              replyTo?.id
            ),
            encoded: undefined,
          };
      if (!mounted.current) return;
      if (
        !context.current.enabled ||
        context.current.group.current_epoch !== target.current_epoch
      ) {
        setError('The group changed. Review your message and try again.');
        return;
      }
      const path = groupMessagesPath(target.id) + (file ? '?image=1' : '');
      const saved = await apiRequest<GroupMessage>(path, {
        body: {
          id: encrypted.id,
          epoch: encrypted.epoch,
          type: encrypted.type,
          ciphertext: encrypted.ciphertext,
          nonce: encrypted.nonce,
          signature: encrypted.signature,
          client_timestamp: encrypted.client_timestamp,
          ...(encoded && { encrypted_image: encoded }),
        },
      });
      if (!mounted.current) return;
      if (
        saved.id !== encrypted.id ||
        saved.sender_id !== viewer.id ||
        saved.epoch !== encrypted.epoch ||
        saved.type !== encrypted.type
      ) {
        throw new Error('Unexpected group message confirmation.');
      }
      const row = await render(saved, privateKeys.x25519PrivateKey);
      if (!mounted.current) return;
      if (!row || row.unavailable) throw new Error('Could not verify the saved group message.');
      setMessages((current) => mergeMessages(current, [row]));
      if (!file) setDraft('');
      setReplyId(null);
      onSent(saved, row.text);
    } catch (sendError) {
      if (!mounted.current) return;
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
      if (mounted.current) setIsSending(false);
    }
  }

  function handleKeyDown(event: KeyboardEvent<HTMLTextAreaElement>) {
    if (event.nativeEvent.isComposing) return;
    if (event.key === 'Escape' && replyId) {
      event.preventDefault();
      cancelReply();
    } else if (event.key === 'Enter' && !event.shiftKey) {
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
            {visible.map((message, index) => {
              const isOutgoing = message.sender_id === viewer.id;
              const previous = visible[index - 1];
              const startsRun =
                !previous || previous.unavailable || previous.sender_id !== message.sender_id;
              const reference = message.replyToId;
              const target = reference ? byId.get(reference) : undefined;
              const original =
                target &&
                !target.unavailable &&
                target.epoch <= message.epoch &&
                target.chat_id === groupID &&
                target.server_seq < message.server_seq
                  ? target
                  : undefined;
              const canLoad = !target && !reachedStart && (first ?? 0) > 1;
              return (
                <li key={message.id}>
                  {!isOutgoing && startsRun && !message.unavailable && (
                    <p className="mb-1 px-1 text-[10px] font-medium text-accent">
                      <bdi>{memberName(group, message.sender_id)}</bdi>
                    </p>
                  )}
                  <div className={`flex ${isOutgoing ? 'justify-end' : ''}`}>
                    <MessageBubble
                      scope="group"
                      message={message}
                      photo={
                        message.imageUrl ? (
                          <ChatPhoto src={message.imageUrl} bubbleStyle="" />
                        ) : message.photo && !message.unavailable ? (
                          <span className="block p-4 text-xs" role="status">
                            Loading photo…
                          </span>
                        ) : undefined
                      }
                      original={original}
                      outgoing={isOutgoing}
                      author={original ? quoteAuthor(original) : ''}
                      bubbleStyle={
                        isOutgoing ? 'bg-[#214e49] text-[#e0f3ed]' : 'bg-[#1d2a36] text-fg'
                      }
                      onReply={
                        enabled &&
                        !isSending &&
                        !message.unavailable &&
                        (!message.photo || message.imageUrl)
                          ? () => {
                              setReplyId(message.id);
                              inputRef.current?.focus({ preventScroll: true });
                            }
                          : undefined
                      }
                      onLoadEarlier={
                        reference && canLoad ? () => void loadEarlier(reference) : undefined
                      }
                      loadingEarlier={loadingEarlier}
                    />
                  </div>
                </li>
              );
            })}
          </ol>
        )}
        <div ref={endRef} />
      </div>

      <footer className="border-t border-line px-4 py-4 sm:px-7">
        {notice && <div className="mb-3">{notice}</div>}
        <form onSubmit={submitText}>
          <input
            ref={fileInput}
            type="file"
            accept={GROUP_IMAGE_TYPES}
            className="hidden"
            aria-label={`Attach image (max ${MAX_IMAGE_LABEL})`}
            disabled={!enabled || isSending}
            onChange={(event) => {
              const file = event.currentTarget.files?.[0];
              event.currentTarget.value = '';
              if (file) void send(file);
            }}
          />
          {replyTo && !replyTo.unavailable && (
            <div
              role="group"
              aria-label="Reply preview"
              className="mx-auto mb-2 flex max-w-3xl items-center gap-2"
            >
              <Quote
                scope="group"
                composing
                original={replyTo}
                author={quoteAuthor(replyTo, true)}
              />
              <button
                type="button"
                aria-label="Cancel reply"
                className="size-9 shrink-0 rounded-lg text-xl text-muted hover:bg-field"
                disabled={isSending}
                onClick={cancelReply}
              >
                ×
              </button>
            </div>
          )}
          <div
            className={`mx-auto flex max-w-3xl items-center gap-2 rounded-xl border border-line p-2 ${
              enabled ? 'bg-[#101820]' : 'bg-field opacity-70'
            }`}
          >
            <button
              type="button"
              className="flex size-8 shrink-0 items-center justify-center rounded-lg text-muted hover:bg-field hover:text-fg disabled:opacity-50"
              aria-label={`Attach image (max ${MAX_IMAGE_LABEL})`}
              title={`Attach image (max ${MAX_IMAGE_LABEL})`}
              disabled={!enabled || isSending}
              onClick={() => fileInput.current?.click()}
            >
              <PaperclipIcon />
            </button>
            <textarea
              ref={inputRef}
              className="min-h-9 flex-1 resize-none bg-transparent px-1 py-2 text-xs text-fg outline-none placeholder:text-muted"
              aria-label="Message"
              placeholder={`Message ${group.name}`}
              rows={1}
              value={draft}
              onChange={(event) => setDraft(event.currentTarget.value)}
              onKeyDown={handleKeyDown}
              disabled={isSending || !enabled}
            />
            <button
              className="rounded-lg bg-accent px-3 py-2 text-xs font-medium text-on-accent transition hover:bg-accent-hover disabled:cursor-not-allowed disabled:opacity-50"
              type="submit"
              aria-label="Send message"
              disabled={!draft.trim() || isSending || !enabled}
            >
              <SendIcon />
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

function SendIcon() {
  return (
    <svg
      className="size-[18px]"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.7"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <path d="m22 2-7 20-4-9-9-4Z" />
      <path d="M22 2 11 13" />
    </svg>
  );
}
