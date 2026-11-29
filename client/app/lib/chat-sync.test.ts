import { describe, expect, it } from 'vitest';

import { catchUpCursor, mergeConversations, mergeMessages } from './chat-sync';

const at = (sequence: number) => ({ id: `m-${sequence}`, server_seq: sequence });

describe('chat sync helpers', () => {
  it('merges messages in sequence order without duplicates', () => {
    expect(mergeMessages([at(1), at(3)], [at(2), at(3)])).toEqual([at(1), at(2), at(3)]);
  });

  it('catches up from the last message before a gap', () => {
    expect(catchUpCursor([])).toBeNull();
    expect(catchUpCursor([at(4), at(5), at(6)])).toBe(6);
    expect(catchUpCursor([at(4), at(5), at(8)])).toBe(5);
  });

  it('keeps newer and not yet listed conversations when a list is applied', () => {
    const conversation = (id: string, sequence: number | null) => ({
      id,
      latest_message: sequence === null ? null : { server_seq: sequence },
    });
    const current = [conversation('live', 5), conversation('stale', 1), conversation('new', 1)];
    const loaded = [conversation('stale', 2), conversation('live', 4)];

    expect(mergeConversations(current, loaded)).toEqual([
      conversation('new', 1),
      conversation('stale', 2),
      conversation('live', 5),
    ]);
  });
});
