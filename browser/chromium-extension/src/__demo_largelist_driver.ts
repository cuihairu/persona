// EXT-1P-039 demo/measurement driver (untracked demo artifact): exposes
// the real appendBatches scheduler + the 500-item fixture to the demo
// page, and runs sync-vs-batched renders with longtask attribution so
// the ledger evidence line has real-Chromium numbers.

import { appendBatches, yieldToBrowser } from './popupLazyList';
import { makeLargeVaultItems, LARGE_VAULT_SIZE } from './__fixtures__/largeVault';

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

interface ModeMetrics {
    wallMs: number;
    firstAppendMs: number | null;
    longtaskCount: number;
    longtaskTotalMs: number;
    rows: number;
}

function makeRowFor(items: ReturnType<typeof makeLargeVaultItems>, i: number) {
    const item = items[i];
    if (item.deleted) return null;
    return buildRowLikePopup(item.meta?.name ?? item.item_id);
}

async function runSync(container: HTMLElement, windowStart: number): Promise<ModeMetrics> {
    const items = makeLargeVaultItems();
    const t0 = performance.now();
    let firstAppendMs: number | null = null;
    const frag = document.createDocumentFragment();
    for (let i = 0; i < items.length; i++) {
        const row = makeRowFor(items, i);
        if (row) {
            if (firstAppendMs === null) firstAppendMs = performance.now() - t0;
            frag.appendChild(row);
        }
    }
    container.appendChild(frag);
    const wallMs = performance.now() - t0;
    const rows = container.getElementsByClassName('item').length;
    return metricsFor(wallMs, firstAppendMs, windowStart, performance.now(), rows);
}

async function runBatched(container: HTMLElement, windowStart: number): Promise<ModeMetrics> {
    const items = makeLargeVaultItems();
    const t0 = performance.now();
    let firstAppendMs: number | null = null;
    const run = appendBatches(
        container,
        async (i) => {
            const row = makeRowFor(items, i);
            if (row && firstAppendMs === null) firstAppendMs = performance.now() - t0;
            return row;
        },
        items.length
    );
    await run.done;
    const wallMs = performance.now() - t0;
    const rows = container.getElementsByClassName('item').length;
    return metricsFor(wallMs, firstAppendMs, windowStart, performance.now(), rows);
}

function metricsFor(
    wallMs: number,
    firstAppendMs: number | null,
    windowStart: number,
    windowEnd: number,
    rows: number
): ModeMetrics {
    const all = (window as unknown as { __longtasks: PerformanceEntry[] }).__longtasks;
    const inWindow = all.filter((e) => e.startTime >= windowStart && e.startTime < windowEnd);
    return {
        wallMs: Math.round(wallMs * 10) / 10,
        firstAppendMs: firstAppendMs === null ? null : Math.round(firstAppendMs * 10) / 10,
        longtaskCount: inWindow.length,
        longtaskTotalMs: Math.round(inWindow.reduce((a, e) => a + e.duration, 0) * 10) / 10,
        rows
    };
}

async function main(): Promise<void> {
    const w = window as unknown as {
        __longtasks: PerformanceEntry[];
        __metrics?: { sync: ModeMetrics; batched: ModeMetrics };
        __demoReady?: boolean;
    };
    w.__longtasks = [];
    try {
        const po = new PerformanceObserver((list) => {
            for (const e of list.getEntries()) w.__longtasks.push(e);
        });
        po.observe({ type: 'longtask', buffered: true } as PerformanceObserverInit);
    } catch {
        // longtask attribution unavailable in this engine; wall/firstAppend still valid
    }

    const syncEl = document.getElementById('sync-list') as HTMLElement;
    const batchedEl = document.getElementById('batched-list') as HTMLElement;

    const syncStart = performance.now() + 30;
    await new Promise((r) => requestAnimationFrame(() => r(null)));
    const sync = await runSync(syncEl, syncStart);

    const batchedStart = performance.now() + 30;
    await new Promise((r) => requestAnimationFrame(() => r(null)));
    const batched = await runBatched(batchedEl, batchedStart);

    w.__metrics = { sync, batched };
    document.getElementById('sync-metrics')!.textContent = JSON.stringify(sync);
    document.getElementById('batched-metrics')!.textContent = JSON.stringify(batched);
    w.__demoReady = true;
}

window.addEventListener('DOMContentLoaded', () => {
    void main();
});

export { LARGE_VAULT_SIZE, yieldToBrowser };
