import { useEffect, useId, useRef, useState } from 'react';
import type { FormEvent } from 'react';

import {
  MAX_GROUP_DESCRIPTION_LENGTH,
  MAX_GROUP_NAME_LENGTH,
  normalizeGroupInfo,
  type GroupInfo,
} from '../lib/group-crypto';

export interface GroupCandidate {
  id: string;
  username: string;
  /** False when the friend's keys changed and have not been accepted again. */
  selectable: boolean;
}

/** The most people one group can hold, the creator included (FR-GRP-11). */
export const MAX_GROUP_MEMBERS = 250;

export function GroupCreateDialog({
  candidates,
  onCreate,
  onClose,
}: {
  candidates: GroupCandidate[];
  onCreate: (info: GroupInfo, memberIDs: string[]) => Promise<void>;
  onClose: () => void;
}) {
  const [name, setName] = useState('');
  const [description, setDescription] = useState('');
  const [query, setQuery] = useState('');
  const [selected, setSelected] = useState<string[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [isCreating, setIsCreating] = useState(false);
  const titleID = useId();
  const nameInput = useRef<HTMLInputElement>(null);

  useEffect(() => {
    nameInput.current?.focus();
    function closeOnEscape(event: globalThis.KeyboardEvent) {
      if (event.key === 'Escape') onClose();
    }
    document.addEventListener('keydown', closeOnEscape);
    return () => document.removeEventListener('keydown', closeOnEscape);
  }, [onClose]);

  const visible = candidates.filter((candidate) =>
    candidate.username.toLowerCase().includes(query.trim().toLowerCase())
  );

  function toggle(id: string) {
    setSelected((current) =>
      current.includes(id) ? current.filter((item) => item !== id) : [...current, id]
    );
  }

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError(null);
    let info: GroupInfo;
    try {
      info = normalizeGroupInfo({ name, description });
    } catch (validationError) {
      setError(validationError instanceof Error ? validationError.message : 'Invalid group.');
      return;
    }
    if (selected.length === 0) {
      setError('Choose at least one friend.');
      return;
    }
    if (selected.length + 1 > MAX_GROUP_MEMBERS) {
      setError(`A group can have at most ${MAX_GROUP_MEMBERS} members.`);
      return;
    }
    setIsCreating(true);
    try {
      await onCreate(info, selected);
    } catch (createError) {
      setError(createError instanceof Error ? createError.message : 'Could not create the group.');
    } finally {
      setIsCreating(false);
    }
  }

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4">
      <form
        className="flex max-h-[90dvh] w-full max-w-md flex-col rounded-xl border border-line bg-card p-5 shadow-card"
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleID}
        onSubmit={(event) => void submit(event)}
      >
        <h2 id={titleID} className="text-base font-semibold">
          New group
        </h2>
        <p className="mt-1 text-xs leading-5 text-muted">
          The name and description are encrypted, so only members can read them.
        </p>
        <label className="mt-4 block text-xs font-medium">
          Name
          <input
            ref={nameInput}
            className="mt-1 h-10 w-full rounded-lg border border-line bg-field px-3 text-sm outline-none focus:border-accent"
            value={name}
            maxLength={MAX_GROUP_NAME_LENGTH}
            onChange={(event) => setName(event.currentTarget.value)}
            aria-label="Group name"
          />
        </label>
        <label className="mt-3 block text-xs font-medium">
          Description <span className="font-normal text-muted">(optional)</span>
          <textarea
            className="mt-1 w-full resize-none rounded-lg border border-line bg-field px-3 py-2 text-sm outline-none focus:border-accent"
            rows={2}
            value={description}
            maxLength={MAX_GROUP_DESCRIPTION_LENGTH}
            onChange={(event) => setDescription(event.currentTarget.value)}
            aria-label="Group description"
          />
        </label>
        <fieldset className="mt-3 flex min-h-0 flex-1 flex-col">
          <legend className="text-xs font-medium">
            Members <span className="font-normal text-muted">({selected.length} selected)</span>
          </legend>
          <input
            className="mt-1 h-9 w-full rounded-lg border border-transparent bg-field px-3 text-xs outline-none placeholder:text-muted focus:border-accent"
            type="search"
            placeholder="Search friends"
            aria-label="Search friends"
            value={query}
            onChange={(event) => setQuery(event.currentTarget.value)}
          />
          <ul className="mt-2 max-h-56 min-h-0 overflow-y-auto" aria-label="Friends">
            {candidates.length === 0 ? (
              <li className="px-1 py-3 text-xs text-muted">Add friends first to start a group.</li>
            ) : visible.length === 0 ? (
              <li className="px-1 py-3 text-xs text-muted">No friends match your search.</li>
            ) : (
              visible.map((candidate) => (
                <li key={candidate.id}>
                  <label
                    className={`flex items-center gap-3 rounded-lg px-2 py-2 text-sm ${
                      candidate.selectable ? 'cursor-pointer hover:bg-field' : 'opacity-60'
                    }`}
                  >
                    <input
                      type="checkbox"
                      checked={selected.includes(candidate.id)}
                      disabled={!candidate.selectable}
                      onChange={() => toggle(candidate.id)}
                    />
                    <span className="min-w-0 flex-1 truncate">{candidate.username}</span>
                    {!candidate.selectable && (
                      <span className="text-[10px] text-danger">Keys changed</span>
                    )}
                  </label>
                </li>
              ))
            )}
          </ul>
        </fieldset>
        {error && (
          <p className="mt-3 text-xs text-danger" role="alert">
            {error}
          </p>
        )}
        <div className="mt-4 flex justify-end gap-2">
          <button
            type="button"
            className="rounded-lg px-3 py-2 text-xs text-muted hover:bg-field hover:text-fg"
            onClick={onClose}
          >
            Cancel
          </button>
          <button
            type="submit"
            className="rounded-lg bg-accent px-3 py-2 text-xs font-medium text-on-accent hover:bg-accent-hover disabled:opacity-50"
            disabled={isCreating}
          >
            {isCreating ? 'Creating…' : 'Create group'}
          </button>
        </div>
      </form>
    </div>
  );
}
