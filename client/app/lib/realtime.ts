import { ApiError, apiRequest, getApiBaseUrl } from './api';
import type { EncryptedTextMessage } from './message-crypto';

/** Close code the server uses when the session behind a connection has ended. */
export const SESSION_ENDED_CODE = 4001;

const MIN_RECONNECT_DELAY_MS = 1000;
const MAX_RECONNECT_DELAY_MS = 30000;

export interface RealtimeMessageEvent {
  type: 'message';
  chat_id: string;
  message: EncryptedTextMessage & { server_seq: number };
}

/** A group's members, info or key epoch changed; reload it. */
export interface RealtimeGroupChangedEvent {
  type: 'group_changed';
  chat_id: string;
}

export type RealtimeEvent = RealtimeMessageEvent | RealtimeGroupChangedEvent;

export interface RealtimeHandlers {
  /** Called on every successful (re)connection; fetch anything missed here. */
  onConnected: () => void;
  onDisconnected: () => void;
  onMessage: (event: RealtimeMessageEvent) => void;
  onGroupChanged?: (event: RealtimeGroupChangedEvent) => void;
  onSessionEnded: () => void;
}

export function getRealtimeUrl(): string {
  const url = new URL(`${getApiBaseUrl().replace(/\/$/, '')}/api/ws`, window.location.href);
  url.protocol = url.protocol === 'https:' ? 'wss:' : 'ws:';
  return url.toString();
}

function parseEvent(data: unknown): RealtimeEvent | null {
  if (typeof data !== 'string') {
    return null;
  }
  try {
    const event = JSON.parse(data) as Partial<RealtimeMessageEvent> | null;
    if (
      (event as { type?: unknown } | null)?.type === 'group_changed' &&
      typeof event?.chat_id === 'string'
    ) {
      return { type: 'group_changed', chat_id: event.chat_id };
    }
    if (
      event?.type === 'message' &&
      typeof event.chat_id === 'string' &&
      typeof event.message?.id === 'string' &&
      typeof event.message.server_seq === 'number'
    ) {
      return event as RealtimeMessageEvent;
    }
  } catch {
    // Ignore frames that are not JSON.
  }
  return null;
}

/**
 * Keeps a WebSocket to the server open, reconnecting with exponential backoff.
 * Returns a function that closes it for good.
 */
export function connectRealtime(handlers: RealtimeHandlers): () => void {
  let socket: WebSocket | null = null;
  let timer: ReturnType<typeof setTimeout> | undefined;
  let delay = MIN_RECONNECT_DELAY_MS;
  let stopped = false;

  function endSession() {
    stopped = true;
    handlers.onSessionEnded();
  }

  function open() {
    socket = new WebSocket(getRealtimeUrl());
    socket.onopen = () => {
      delay = MIN_RECONNECT_DELAY_MS;
      handlers.onConnected();
    };
    socket.onmessage = (message: MessageEvent) => {
      const event = parseEvent(message.data);
      if (event?.type === 'message') {
        handlers.onMessage(event);
      } else if (event?.type === 'group_changed') {
        handlers.onGroupChanged?.(event);
      }
    };
    socket.onclose = (close: CloseEvent) => {
      if (stopped) {
        return;
      }
      if (close.code === SESSION_ENDED_CODE) {
        endSession();
        return;
      }
      handlers.onDisconnected();
      timer = setTimeout(() => void reconnect(), delay);
      delay = Math.min(delay * 2, MAX_RECONNECT_DELAY_MS);
    };
  }

  async function reconnect() {
    // A rejected handshake does not expose its HTTP status to the page, so ask
    // the API whether the session is still valid before trying again.
    try {
      await apiRequest('/api/auth/me', { method: 'GET' });
    } catch (error) {
      if (!stopped && error instanceof ApiError && error.status === 401) {
        endSession();
        return;
      }
    }
    if (!stopped) {
      open();
    }
  }

  open();

  return () => {
    stopped = true;
    clearTimeout(timer);
    socket?.close();
  };
}
