// Chunked list append for large vault renders (pure scheduling, no DOM
// assumptions beyond Element). 1Password virtualizes its big lists; for
// persona's popup a row pool / virtual scroller is disproportionate, so
// the renderer builds + appends fixed-size slices and yields to the
// browser between them — first paint lands after one batch instead of
// after the whole vault, and each frame's DOM work stays bounded (the
// jest node-count ceiling pins that bound).

export const VAULT_RENDER_BATCH_SIZE = 60;

/** Yield control so the browser can paint between batches. */
export function yieldToBrowser(): Promise<void> {
    return new Promise((resolve) => {
        if (typeof requestAnimationFrame === 'function') {
            requestAnimationFrame(() => resolve());
        } else {
            setTimeout(resolve, 0);
        }
    });
}

export interface AppendBatchOptions {
    /** Rows per batch (default VAULT_RENDER_BATCH_SIZE). */
    batchSize?: number;
    /** Yield between batches; injectable so tests run synchronously. */
    yield?: () => Promise<void>;
}

export interface AppendBatchRun {
    /** Resolves with the number of consumed indexes after the last batch. */
    done: Promise<number>;
    /** Stops scheduling further batches; already-appended rows remain. */
    cancel(): void;
}

export type BatchNode = HTMLElement | DocumentFragment;

/**
 * Drive `makeRow(i)` for i in [0, count) in fixed-size batches, appending
 * each batch's nodes before yielding. Rows may return null (nothing to
 * show for that index) or a DocumentFragment (a row plus its extra rows,
 * e.g. conflict copies). Index order is preserved — each batch builds
 * sequentially before its append.
 */
export function appendBatches(
    container: HTMLElement,
    makeRow: (index: number) => BatchNode | null | Promise<BatchNode | null>,
    count: number,
    opts: AppendBatchOptions = {}
): AppendBatchRun {
    const batchSize = Math.max(1, opts.batchSize ?? VAULT_RENDER_BATCH_SIZE);
    const yieldFn = opts.yield ?? yieldToBrowser;
    let cancelled = false;
    let consumed = 0;
    const done = (async () => {
        for (let start = 0; start < count; start += batchSize) {
            if (cancelled) break;
            const end = Math.min(start + batchSize, count);
            const nodes: (BatchNode | null)[] = [];
            for (let i = start; i < end; i++) {
                nodes.push(await makeRow(i));
            }
            if (cancelled) break;
            for (const node of nodes) {
                if (node) container.appendChild(node);
            }
            consumed = end;
            await yieldFn();
        }
        return consumed;
    })();
    return { done, cancel: () => { cancelled = true; } };
}
