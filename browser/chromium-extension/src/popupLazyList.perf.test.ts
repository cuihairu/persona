// EXT-1P-039 perf gate: a 500-item vault render through the same batch
// scheduler the popup uses, with the real per-row node budget. The
// ceiling is on NODES PER BATCH (what one frame must build+layout), not
// total nodes — chunked append trades a bounded slice per frame for the
// old single 3.5k-node synchronous pass.

import { appendBatches, VAULT_RENDER_BATCH_SIZE } from './popupLazyList';
import { makeLargeVaultItems, LARGE_VAULT_SIZE } from './__fixtures__/largeVault';

/** One popup vault row = row > glyph + meta > (t + s) + tail > star(+host
 * text) = 7 elements; +2 slack for conflict-copy rows riding the same
 * batch. Text nodes excluded (no layout boxes). */
const NODES_PER_ROW_MAX = 9;

/** Replica of the popup row structure (renderCloudItems) with the same
 * element count per row — the scheduler is the unit under test, the
 * fixture fixes the workload. */
function buildRowLikePopup(name: string): HTMLElement {
    const row = document.createElement('div');
    row.className = 'item';
    const glyph = document.createElement('div');
    glyph.className = 'glyph';
    glyph.textContent = 'L';
    const meta = document.createElement('div');
    meta.className = 'meta';
    const t = document.createElement('div');
    t.className = 't';
    t.textContent = name;
    const s = document.createElement('div');
    s.className = 's';
    s.textContent = 'Password';
    meta.appendChild(t);
    meta.appendChild(s);
    const tail = document.createElement('div');
    tail.className = 'tail';
    const star = document.createElement('button');
    star.type = 'button';
    tail.appendChild(star);
    tail.appendChild(document.createTextNode('example.com'));
    row.appendChild(glyph);
    row.appendChild(meta);
    row.appendChild(tail);
    return row;
}

describe('appendBatches — 500-item vault render budget', () => {
    const items = makeLargeVaultItems();

    function render(batchSize = VAULT_RENDER_BATCH_SIZE) {
        const container = document.createElement('div');
        const sliceNodeCounts: number[] = [];
        let prevTotal = 0;
        const totalEls = () => container.getElementsByTagName('*').length;
        const run = appendBatches(
            container,
            (i) => {
                const item = items[i];
                if (item.deleted) return null;
                return buildRowLikePopup(item.meta?.name ?? item.item_id);
            },
            items.length,
            {
                batchSize,
                yield: async () => {
                    sliceNodeCounts.push(totalEls() - prevTotal);
                    prevTotal = totalEls();
                }
            }
        );
        return { run, container, sliceNodeCounts };
    }

    it('caps the nodes one frame must build+append', async () => {
        const { run, sliceNodeCounts } = render();
        const consumed = await run.done;
        expect(consumed).toBe(LARGE_VAULT_SIZE);
        // one slice per batch: 500 / 60 → 9 (last one short)
        expect(sliceNodeCounts).toHaveLength(Math.ceil(LARGE_VAULT_SIZE / VAULT_RENDER_BATCH_SIZE));
        const worst = Math.max(...sliceNodeCounts);
        expect(worst).toBeGreaterThan(0);
        expect(worst).toBeLessThanOrEqual(VAULT_RENDER_BATCH_SIZE * NODES_PER_ROW_MAX);
    });

    it('lands every live row in order (tombstones skipped)', async () => {
        const { run, container } = render();
        await run.done;
        const rows = container.getElementsByClassName('item');
        const liveCount = items.filter((item) => !item.deleted).length;
        expect(rows.length).toBe(liveCount);
        expect(rows[0].querySelector('.t')?.textContent).toBe('Item 0');
        // 499 is the tombstone; the last live row 498 also sits on the
        // i%97===13 decrypt-failure line, so its title falls back to item_id.
        expect(rows[rows.length - 1].querySelector('.t')?.textContent).toBe('itm-0498');
    });

    it('stop scheduling after cancel (appended rows remain)', async () => {
        const container = document.createElement('div');
        let yields = 0;
        const run = appendBatches(
            container,
            (i) => buildRowLikePopup(`Item ${i}`),
            items.length,
            {
                yield: async () => {
                    yields += 1;
                    if (yields === 2) run.cancel();
                }
            }
        );
        const consumed = await run.done;
        expect(consumed).toBeLessThan(LARGE_VAULT_SIZE);
        expect(container.getElementsByClassName('item').length).toBe(consumed);
        expect(consumed).toBeGreaterThan(0);
    });

    it('completes a 500-item render promptly in jsdom', async () => {
        const started = Date.now();
        const { run } = render();
        await run.done;
        // loose wall guard (scheduler, not layout, is the unit here)
        expect(Date.now() - started).toBeLessThan(5000);
    });
});
