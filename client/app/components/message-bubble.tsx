import type { ReactNode } from 'react';

export interface RenderedMessage {
  id: string;
  chat_id: string;
  sender_id: string;
  kind: 'text' | 'image';
  text: string;
  imageUrl?: string;
  imageAlt?: string;
  replyToId?: string;
  unavailable?: boolean;
  client_timestamp: string;
  server_seq: number;
}

type Scope = 'direct' | 'group';

export function jumpToMessage(id: string, scope: Scope = 'direct') {
  const element = document.getElementById(`${scope}-message-${id}`);
  if (!element) return;
  const reduced = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  element.scrollIntoView({ block: 'center', behavior: reduced ? 'instant' : 'smooth' });
  element.focus({ preventScroll: true });
  element.animate(
    [
      { boxShadow: '0 0 0 2px #69e1bd' },
      { boxShadow: '0 0 0 2px #69e1bd' },
      { boxShadow: '0 0 0 2px transparent' },
    ],
    { duration: 1500, easing: 'ease-out' }
  );
}

// Get the author and excerpt from the verified original, never from a claim
// made by the person replying. Only one level of quoting is displayed.
export function Quote({
  scope = 'direct',
  original,
  author,
  composing = false,
}: {
  scope?: Scope;
  original: RenderedMessage;
  author: string;
  composing?: boolean;
}) {
  const isPhoto = original.kind === 'image';
  const excerpt = isPhoto ? 'Photo' : original.text.slice(0, 256).replace(/\s+/g, ' ').trim();
  return (
    <button
      type="button"
      onClick={() => jumpToMessage(original.id, scope)}
      className="flex w-full min-w-0 items-center gap-2 rounded-lg border-l-[3px] border-[#73dfc1] bg-black/20 py-2 pr-3 pl-2.5 text-left hover:bg-black/30 focus-visible:outline-2 focus-visible:outline-accent"
      title="Go to original message"
    >
      {isPhoto && original.imageUrl && (
        <img src={original.imageUrl} alt="" className="size-9 shrink-0 rounded object-cover" />
      )}
      <span className="min-w-0 flex-1">
        <span className="block truncate text-xs font-semibold text-[#89e7cf]">
          {composing ? 'Replying to ' : ''}
          <bdi>{author}</bdi>
        </span>
        <span className="mt-0.5 block truncate text-xs text-[#c2d4d8]" dir="auto">
          {excerpt}
        </span>
      </span>
    </button>
  );
}

export function MessageBubble({
  scope = 'direct',
  photo,
  message,
  original,
  outgoing,
  author,
  bubbleStyle,
  onReply,
  onLoadEarlier,
  loadingEarlier,
}: {
  scope?: Scope;
  photo?: ReactNode;
  message: RenderedMessage;
  original: RenderedMessage | undefined;
  outgoing: boolean;
  author: string;
  bubbleStyle: string;
  onReply: (() => void) | undefined;
  onLoadEarlier: (() => void) | undefined;
  loadingEarlier: boolean;
}) {
  const quoted =
    original &&
    original.chat_id === message.chat_id &&
    original.id === message.replyToId &&
    !original.unavailable &&
    original.server_seq < message.server_seq;
  const loadable = !original && onLoadEarlier;
  return (
    <div
      className={`group/reply relative flex min-w-0 max-w-[calc(100%-2.5rem)] items-center sm:max-w-[70%] ${outgoing ? 'flex-row-reverse' : ''}`}
    >
      <div className="min-w-0">
        <div
          id={`${scope}-message-${message.id}`}
          tabIndex={-1}
          className={`rounded-2xl outline-none ${bubbleStyle}`}
        >
          {message.replyToId && (
            <div className="w-64 max-w-full px-1.5 pt-1.5">
              {quoted && original ? (
                <Quote scope={scope} original={original} author={author} />
              ) : (
                <button
                  type="button"
                  className="block w-full rounded-lg border-l-[3px] border-accent bg-black/20 p-2 text-left text-xs text-[#c2d4d8] enabled:hover:bg-black/30"
                  disabled={!loadable || loadingEarlier}
                  onClick={loadable || undefined}
                >
                  {loadable
                    ? loadingEarlier
                      ? 'Loading earlier messages…'
                      : 'Load earlier messages to see quote'
                    : 'Original message unavailable'}
                </button>
              )}
            </div>
          )}
          {photo ?? (
            <p className="px-4 py-2.5 text-left text-sm leading-6 whitespace-pre-wrap [overflow-wrap:anywhere]">
              {message.text}
            </p>
          )}
        </div>
        <time className={`mt-1 block px-1 text-[9px] text-muted ${outgoing ? 'text-right' : ''}`}>
          {formatMessageTime(message.client_timestamp)}
        </time>
      </div>
      {onReply && (
        <button
          type="button"
          title="Reply"
          aria-label="Reply"
          onClick={onReply}
          className="mb-4 flex size-10 shrink-0 items-center justify-center rounded-full text-muted transition hover:bg-field hover:text-accent focus-visible:opacity-100 focus-visible:outline-2 focus-visible:outline-accent [@media(hover:hover)]:opacity-0 group-hover/reply:opacity-100 group-focus-within/reply:opacity-100"
        >
          <svg
            width="18"
            height="18"
            viewBox="0 0 24 24"
            fill="none"
            stroke="currentColor"
            strokeWidth="1.8"
            strokeLinecap="round"
            strokeLinejoin="round"
            aria-hidden="true"
          >
            <path d="M10 5 3 12l7 7v-4c5.5 0 8.5 1 11 4-1-6-4-10-11-10V5Z" />
          </svg>
        </button>
      )}
    </div>
  );
}

function formatMessageTime(value: string): string {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) {
    return 'Time unavailable';
  }
  return date.toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' });
}
