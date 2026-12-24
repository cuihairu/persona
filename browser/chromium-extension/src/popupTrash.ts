/**
 * Trash rail rendering (bridge protocol v12, EXT-1P-062): the pure half of
 * popup/trash.ts — row construction, the empty/truncated status text, the
 * purge confirmation gate, and the deleted-at display formatting. No bridge
 * calls live here so the whole face can be tested with jsdom only.
 */

import type { DeletedItem } from './nativeBridge.js';

/** The strings the trash face needs, resolved by the caller (chrome.i18n in
 * production, a table in tests). */
export interface TrashStrings {
    (key: string, fallback: string): string;
}

/** One row of the Trash list: name + kind + deleted time on the left,
 * Restore and Delete-forever on the right. The destructive button does not
 * call `onPurge` directly — it asks first via `confirm`. */
export function trashRow(
    item: DeletedItem,
    strings: TrashStrings,
    onRestore: (item: DeletedItem) => void,
    onPurge: (item: DeletedItem) => void,
    confirm: (question: string) => boolean
): HTMLElement {
    const row = document.createElement('div');
    row.className = 'item';

    const meta = document.createElement('div');
    meta.className = 'meta';
    const title = document.createElement('div');
    title.className = 't';
    title.textContent = item.name;
    const subtitle = document.createElement('div');
    subtitle.className = 's';
    const deletedAt = formatDeletedAt(item.deleted_at);
    subtitle.textContent = deletedAt
        ? `${item.credential_type} • ${strings('popupTrashDeletedAt', 'Deleted')} ${deletedAt}`
        : item.credential_type;
    meta.appendChild(title);
    meta.appendChild(subtitle);

    const tail = document.createElement('div');
    tail.className = 'tail';

    const restoreBtn = document.createElement('button');
    restoreBtn.type = 'button';
    restoreBtn.className = 'action secondary';
    restoreBtn.textContent = strings('popupTrashRestore', 'Restore');
    restoreBtn.addEventListener('click', (ev) => {
        ev.stopPropagation();
        onRestore(item);
    });

    const purgeBtn = document.createElement('button');
    purgeBtn.type = 'button';
    purgeBtn.className = 'danger';
    purgeBtn.textContent = strings('popupTrashDeleteForever', 'Delete forever');
    purgeBtn.addEventListener('click', (ev) => {
        ev.stopPropagation();
        // The destructive path: an explicit confirmation before the
        // irreversible call (the bridge still gesture-gates it).
        const question =
            strings('popupTrashDeleteConfirm', 'Permanently delete this item? This cannot be undone.') +
            `\n${item.name}`;
        if (confirm(question)) onPurge(item);
    });

    tail.appendChild(restoreBtn);
    tail.appendChild(purgeBtn);
    row.appendChild(meta);
    row.appendChild(tail);
    return row;
}

/** The status line: the empty state when nothing is in the Trash, a
 * truncation note when the host cap cut the list, otherwise blank. */
export function trashStatusText(items: DeletedItem[], total: number, strings: TrashStrings): string {
    if (!items.length) return strings('popupTrashEmpty', 'Trash is empty.');
    if (total > items.length) return strings('popupTrashTruncated', 'Showing the most recent items');
    return '';
}

/** RFC3339 → short local display; unparseable stamps render verbatim so a
 * host clock glitch never hides the row. */
export function formatDeletedAt(stamp: string): string {
    const date = new Date(stamp);
    if (Number.isNaN(date.getTime())) return stamp;
    return date.toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });
}
