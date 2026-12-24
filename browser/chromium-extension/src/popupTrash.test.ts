/**
 * Trash rail rendering (EXT-1P-062): row shape, the deleted-at display,
 * the empty/truncated status text, and the destructive-path confirmation
 * gate (purge only fires after an explicit confirm).
 */

import { formatDeletedAt, trashRow, trashStatusText, type TrashStrings } from './popupTrash.js';
import type { DeletedItem } from './nativeBridge.js';

const EN_STRINGS: Record<string, string> = {
    popupTrashDeletedAt: 'Deleted',
    popupTrashRestore: 'Restore',
    popupTrashDeleteForever: 'Delete forever',
    popupTrashDeleteConfirm: 'Permanently delete this item? This cannot be undone.',
    popupTrashEmpty: 'Trash is empty.',
    popupTrashTruncated: 'Showing the most recent items'
};

const strings: TrashStrings = (key, fallback) => EN_STRINGS[key] ?? fallback;

function item(partial: Partial<DeletedItem>): DeletedItem {
    return {
        item_id: 'itm-1',
        name: 'Old login',
        credential_type: 'password',
        deleted_at: '2026-12-20T10:15:00.000Z',
        updated_at: '2026-12-19T08:00:00.000Z',
        ...partial
    };
}

describe('trashRow', () => {
    it('renders metadata only: name, kind and the deleted time, never secrets', () => {
        const row = trashRow(item({}), strings, () => {}, () => {}, () => false);
        expect(row.className).toBe('item');
        expect(row.querySelector('.t')?.textContent).toBe('Old login');
        const subtitle = row.querySelector('.s')?.textContent ?? '';
        expect(subtitle).toContain('password');
        expect(subtitle).toContain('Deleted');
        // The row carries no secret material — nothing beyond metadata.
        expect(row.textContent).not.toContain('s3cret');
        expect(row.textContent).not.toContain('password-value');
    });

    it('falls back to the kind alone when the stamp is unparseable', () => {
        const row = trashRow(
            item({ deleted_at: 'not-a-date' }),
            strings,
            () => {},
            () => {},
            () => false
        );
        const subtitle = row.querySelector('.s')?.textContent ?? '';
        // An unparseable stamp renders verbatim (never hides the row), so the
        // "Deleted" label is dropped in favour of the raw value.
        expect(subtitle).toContain('password');
        expect(subtitle).toContain('not-a-date');
    });

    it('restore fires without confirmation', () => {
        const target = item({});
        let restored: DeletedItem | null = null;
        const row = trashRow(target, strings, (it) => (restored = it), () => {}, () => false);
        const btn = row.querySelectorAll('button')[0];
        expect(btn.textContent).toBe('Restore');
        btn.click();
        expect(restored).toEqual(target);
    });

    it('purge requires the confirm gate: declined confirm fires nothing', () => {
        let purged: DeletedItem | null = null;
        const confirm = jest.fn(() => false);
        const row = trashRow(item({}), strings, () => {}, (it) => (purged = it), confirm);
        const btn = row.querySelectorAll('button')[1];
        expect(btn.textContent).toBe('Delete forever');
        btn.click();
        expect(confirm).toHaveBeenCalledTimes(1);
        expect(purged).toBeNull();
    });

    it('purge fires after an accepted confirm', () => {
        let purged: DeletedItem | null = null;
        const row = trashRow(item({}), strings, () => {}, (it) => (purged = it), () => true);
        row.querySelectorAll('button')[1].click();
        expect(purged).not.toBeNull();
    });
});

describe('trashStatusText', () => {
    it('reports the empty state with no rows', () => {
        expect(trashStatusText([], 0, strings)).toBe('Trash is empty.');
    });

    it('reports truncation only when the host cap cut the list', () => {
        const rows = [item({}), item({ item_id: 'itm-2' })];
        expect(trashStatusText(rows, 2, strings)).toBe('');
        expect(trashStatusText(rows, 5, strings)).toBe('Showing the most recent items');
    });
});

describe('formatDeletedAt', () => {
    it('formats an RFC3339 stamp into a local date-time string', () => {
        const out = formatDeletedAt('2026-12-20T10:15:00.000Z');
        expect(out.length).toBeGreaterThan(0);
        expect(out).not.toBe('2026-12-20T10:15:00.000Z');
    });

    it('keeps unparseable stamps verbatim', () => {
        expect(formatDeletedAt('garbage')).toBe('garbage');
        expect(formatDeletedAt('')).toBe('');
    });
});
