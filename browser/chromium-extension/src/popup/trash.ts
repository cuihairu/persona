import { listDeleted, restoreTrashed, purgeTrashed, type DeletedItem } from "../nativeBridge.js";
import { trashRow, trashStatusText, type TrashStrings } from "../popupTrash.js";

/**
 * Trash rail (bridge protocol v12, EXT-1P-062): a card that lists the active
 * identity's soft-deleted items (metadata + deleted_at only — the bridge's
 * list_deleted carries no secrets), with a Restore action per row and a
 * permanently-delete action behind an explicit confirmation.
 *
 * The card stays hidden while the Trash is empty or the bridge cannot be
 * reached (a locked vault refuses list_deleted — an unavailable trash must
 * not look like an empty vault), exactly like the Watchtower card's
 * availability rule.
 */
export function setupTrash() {
    const trashCard = document.getElementById('trashCard');
    const trashItems = document.getElementById('trashItems');
    const trashStatus = document.getElementById('trashStatus');
    const trashRefresh = document.getElementById('trashRefresh');

    const strings: TrashStrings = (key, fallback) => chrome.i18n.getMessage(key) || fallback;

    function setStatus(text: string): void {
        if (trashStatus) trashStatus.textContent = text;
    }

    /**
     * Load the Trash listing from the bridge and render the rows. Any
     * failure (bridge asleep, locked vault, old protocol) hides the card —
     * an unavailable trash must not look like a clean vault.
     */
    async function refresh(): Promise<void> {
        if (!trashCard || !trashItems) return;
        const resp = await listDeleted().catch(() => null);
        if (!resp?.ok || !resp.payload) {
            trashCard.hidden = true;
            return;
        }
        renderItems(resp.payload.items, resp.payload.total);
        trashCard.hidden = false;
    }

    function renderItems(items: DeletedItem[], total: number): void {
        if (!trashItems) return;
        trashItems.textContent = '';
        setStatus(trashStatusText(items, total, strings));
        for (const item of items) {
            trashItems.appendChild(
                trashRow(item, strings, onRestore, onPurge, (question) => window.confirm(question))
            );
        }
    }

    async function onRestore(item: DeletedItem): Promise<void> {
        setStatus(strings('popupTrashRestoring', 'Restoring…'));
        const resp = await restoreTrashed(item.item_id).catch(() => null);
        if (!resp?.ok || !resp.payload?.restored) {
            setStatus(
                strings('popupTrashRestoreFailed', 'Restore failed') +
                    (resp?.error ? ` — ${resp.error}` : '')
            );
            return;
        }
        setStatus(strings('popupTrashRestored', 'Item restored'));
        await refresh();
    }

    async function onPurge(item: DeletedItem): Promise<void> {
        setStatus(strings('popupTrashDeleting', 'Deleting…'));
        const resp = await purgeTrashed(item.item_id).catch(() => null);
        if (!resp?.ok || !resp.payload?.purged) {
            setStatus(
                strings('popupTrashDeleteFailed', 'Delete failed') +
                    (resp?.error ? ` — ${resp.error}` : '')
            );
            return;
        }
        setStatus(strings('popupTrashDeleted', 'Item permanently deleted'));
        await refresh();
    }

    trashRefresh?.addEventListener('click', () => void refresh());

    return { refresh };
}
