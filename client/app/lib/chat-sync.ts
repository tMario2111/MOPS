interface Sequenced {
  id: string;
  server_seq: number;
}

/** Combines two message lists, dropping duplicate IDs and ordering by sequence. */
export function mergeMessages<T extends Sequenced>(current: T[], incoming: T[]): T[] {
  const byID = new Map(current.map((message) => [message.id, message]));
  for (const message of incoming) {
    byID.set(message.id, message);
  }
  return [...byID.values()].sort((a, b) => a.server_seq - b.server_seq);
}

/**
 * Returns the sequence to catch up from: the last one before the first gap, so
 * that a message which never arrived is requested again. Expects ordered input.
 */
export function catchUpCursor(messages: Sequenced[]): number | null {
  let cursor: number | null = null;
  for (const message of messages) {
    if (cursor !== null && message.server_seq > cursor + 1) {
      break;
    }
    cursor = message.server_seq;
  }
  return cursor;
}

interface ConversationSnapshot {
  id: string;
  latest_message: { server_seq: number } | null;
}

/**
 * Applies a freshly loaded conversation list without losing anything newer that
 * arrived over the live connection while it was loading.
 */
export function mergeConversations<T extends ConversationSnapshot>(current: T[], loaded: T[]): T[] {
  const currentByID = new Map(current.map((conversation) => [conversation.id, conversation]));
  const loadedIDs = new Set(loaded.map((conversation) => conversation.id));
  return [
    ...current.filter((conversation) => !loadedIDs.has(conversation.id)),
    ...loaded.map((conversation) => {
      const known = currentByID.get(conversation.id);
      const knownSequence = known?.latest_message?.server_seq ?? 0;
      return known && knownSequence > (conversation.latest_message?.server_seq ?? 0)
        ? known
        : conversation;
    }),
  ];
}
