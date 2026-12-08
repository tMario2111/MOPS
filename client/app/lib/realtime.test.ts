// @vitest-environment jsdom

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { ApiError } from './api';
import { connectRealtime, getRealtimeUrl, SESSION_ENDED_CODE } from './realtime';

const mocks = vi.hoisted(() => ({ apiRequest: vi.fn() }));

vi.mock('./api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('./api')>();
  return { ...actual, apiRequest: mocks.apiRequest };
});

class FakeSocket {
  static instances: FakeSocket[] = [];
  onopen: (() => void) | null = null;
  onmessage: ((event: { data: unknown }) => void) | null = null;
  onclose: ((event: { code: number }) => void) | null = null;
  close = vi.fn();
  readonly url: string;

  constructor(url: string) {
    this.url = url;
    FakeSocket.instances.push(this);
  }
}

function latestSocket(): FakeSocket {
  return FakeSocket.instances[FakeSocket.instances.length - 1];
}

describe('connectRealtime', () => {
  const handlers = {
    onConnected: vi.fn(),
    onDisconnected: vi.fn(),
    onMessage: vi.fn(),
    onGroupChanged: vi.fn(),
    onSessionEnded: vi.fn(),
  };

  beforeEach(() => {
    vi.useFakeTimers();
    vi.stubGlobal('WebSocket', FakeSocket);
    FakeSocket.instances = [];
    mocks.apiRequest.mockReset().mockResolvedValue(undefined);
    Object.values(handlers).forEach((handler) => handler.mockReset());
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.unstubAllGlobals();
  });

  it('connects to the API over the WebSocket protocol', () => {
    expect(getRealtimeUrl()).toBe('ws://localhost:8080/api/ws');
  });

  it('passes on message events and ignores anything else', () => {
    connectRealtime(handlers);
    const event = { type: 'message', chat_id: 'chat-1', message: { id: 'm-1', server_seq: 1 } };

    latestSocket().onopen?.();
    latestSocket().onmessage?.({ data: JSON.stringify(event) });
    for (const data of ['not json', 'null', '{"type":"other"}', new ArrayBuffer(1)]) {
      latestSocket().onmessage?.({ data });
    }

    expect(handlers.onConnected).toHaveBeenCalledTimes(1);
    expect(handlers.onMessage).toHaveBeenCalledTimes(1);
    expect(handlers.onMessage).toHaveBeenCalledWith(event);
  });

  it('passes on group change events', () => {
    connectRealtime(handlers);

    latestSocket().onmessage?.({ data: JSON.stringify({ type: 'group_changed', chat_id: 'g-1' }) });
    latestSocket().onmessage?.({ data: JSON.stringify({ type: 'group_changed', chat_id: 7 }) });

    expect(handlers.onGroupChanged).toHaveBeenCalledTimes(1);
    expect(handlers.onGroupChanged).toHaveBeenCalledWith({ type: 'group_changed', chat_id: 'g-1' });
    expect(handlers.onMessage).not.toHaveBeenCalled();
  });

  it('reconnects with a growing delay', async () => {
    connectRealtime(handlers);

    latestSocket().onclose?.({ code: 1006 });
    expect(handlers.onDisconnected).toHaveBeenCalledTimes(1);
    await vi.advanceTimersByTimeAsync(1000);
    expect(FakeSocket.instances).toHaveLength(2);

    latestSocket().onclose?.({ code: 1006 });
    await vi.advanceTimersByTimeAsync(1999);
    expect(FakeSocket.instances).toHaveLength(2);
    await vi.advanceTimersByTimeAsync(1);
    expect(FakeSocket.instances).toHaveLength(3);
  });

  it('keeps retrying while the server is unreachable', async () => {
    mocks.apiRequest.mockRejectedValue(new Error('offline'));
    connectRealtime(handlers);

    latestSocket().onclose?.({ code: 1006 });
    await vi.advanceTimersByTimeAsync(1000);

    expect(FakeSocket.instances).toHaveLength(2);
    expect(handlers.onSessionEnded).not.toHaveBeenCalled();
  });

  it('stops when the server ends the session', async () => {
    connectRealtime(handlers);

    latestSocket().onclose?.({ code: SESSION_ENDED_CODE });
    await vi.advanceTimersByTimeAsync(60000);

    expect(handlers.onSessionEnded).toHaveBeenCalledTimes(1);
    expect(FakeSocket.instances).toHaveLength(1);
  });

  it('stops when reconnecting finds the session expired', async () => {
    mocks.apiRequest.mockRejectedValue(new ApiError('expired', 401));
    connectRealtime(handlers);

    latestSocket().onclose?.({ code: 1006 });
    await vi.advanceTimersByTimeAsync(60000);

    expect(handlers.onSessionEnded).toHaveBeenCalledTimes(1);
    expect(FakeSocket.instances).toHaveLength(1);
  });

  it('uses a secure socket for an HTTPS API', () => {
    vi.stubEnv('VITE_API_BASE_URL', 'https://chat.example/');
    expect(getRealtimeUrl()).toBe('wss://chat.example/api/ws');
    vi.unstubAllEnvs();
  });

  it('does not reopen when closed while checking the session', async () => {
    let finishCheck: () => void = () => undefined;
    mocks.apiRequest.mockReturnValue(
      new Promise<void>((resolve) => {
        finishCheck = resolve;
      })
    );
    const disconnect = connectRealtime(handlers);

    latestSocket().onclose?.({ code: 1006 });
    await vi.advanceTimersByTimeAsync(1000);
    disconnect();
    finishCheck();
    await vi.advanceTimersByTimeAsync(0);

    expect(FakeSocket.instances).toHaveLength(1);
  });

  it('does not reconnect after being closed by the caller', async () => {
    const disconnect = connectRealtime(handlers);

    disconnect();
    latestSocket().onclose?.({ code: 1000 });
    await vi.advanceTimersByTimeAsync(60000);

    expect(latestSocket().close).toHaveBeenCalled();
    expect(FakeSocket.instances).toHaveLength(1);
    expect(handlers.onDisconnected).not.toHaveBeenCalled();
  });
});
