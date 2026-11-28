/**
 * Generator history persistence tests: the pure trim/dedupe/sanitize logic
 * plus the failure-tolerant read/write/clear semantics over an in-memory
 * chrome.storage.local (promise area, same shape popup.ts consumes).
 */

import {
    GEN_HISTORY_CAP,
    GEN_HISTORY_KEY,
    clearGenHistory,
    loadGenHistory,
    pushGenHistory,
    sanitizeGenHistory,
    saveGenHistory
} from './genHistoryStore.js';

type LocalArea = {
    get: (key: string) => Promise<Record<string, unknown>>;
    set: (items: Record<string, unknown>) => Promise<void>;
    remove: (key: string) => Promise<void>;
};

/** In-memory chrome.storage.local (promise style) with an optional failure mode. */
function installStorageMock(mode: 'ok' | 'throws' = 'ok'): {
    area: LocalArea;
    seed: (key: string, value: unknown) => void;
    dump: () => Map<string, unknown>;
} {
    const data = new Map<string, unknown>();
    const area: LocalArea = {
        get: async (key: string) => {
            if (mode === 'throws') throw new Error('storage dead');
            return data.has(key) ? { [key]: data.get(key) } : {};
        },
        set: async (items: Record<string, unknown>) => {
            if (mode === 'throws') throw new Error('storage dead');
            for (const [key, value] of Object.entries(items)) data.set(key, value);
        },
        remove: async (key: string) => {
            if (mode === 'throws') throw new Error('storage dead');
            data.delete(key);
        }
    };
    (globalThis as any).chrome = { storage: { local: area } };
    return { area, seed: (key, value) => data.set(key, value), dump: () => data };
}

describe('pushGenHistory', () => {
    it('adds newest first and collapses duplicates to the front', () => {
        let list = pushGenHistory([], 'a');
        list = pushGenHistory(list, 'b');
        list = pushGenHistory(list, 'a');
        expect(list).toEqual(['a', 'b']);
    });

    it(`caps at ${GEN_HISTORY_CAP} entries, dropping the oldest`, () => {
        let list: string[] = [];
        for (let i = 0; i < GEN_HISTORY_CAP + 5; i++) {
            list = pushGenHistory(list, `pw-${i}`);
        }
        expect(list).toHaveLength(GEN_HISTORY_CAP);
        expect(list[0]).toBe('pw-24');
        expect(list).not.toContain('pw-0');
    });
});

describe('sanitizeGenHistory', () => {
    it('rejects non-arrays and non-string entries', () => {
        expect(sanitizeGenHistory('nope')).toEqual([]);
        expect(sanitizeGenHistory(null)).toEqual([]);
        expect(sanitizeGenHistory(['a', 42, 'b', null])).toEqual(['a', 'b']);
    });

    it('caps an over-long stored list', () => {
        const stored = Array.from({ length: 30 }, (_, i) => `s-${i}`);
        expect(sanitizeGenHistory(stored)).toHaveLength(GEN_HISTORY_CAP);
        expect(sanitizeGenHistory(stored)[0]).toBe('s-0');
    });
});

describe('storage round-trip', () => {
    let mock: ReturnType<typeof installStorageMock>;
    beforeEach(() => {
        mock = installStorageMock();
    });

    it('save then load returns the same list under the history key', async () => {
        const list = pushGenHistory(pushGenHistory([], 'first'), 'second');
        await saveGenHistory(list);
        expect(mock.dump().has(GEN_HISTORY_KEY)).toBe(true);
        await expect(loadGenHistory()).resolves.toEqual(['second', 'first']);
    });

    it('save stores a capped copy, not the caller array', async () => {
        const list = Array.from({ length: 25 }, (_, i) => `pw-${i}`);
        await saveGenHistory(list);
        expect(mock.dump().get(GEN_HISTORY_KEY)).toHaveLength(GEN_HISTORY_CAP);
    });

    it('load returns [] when the key is absent or corrupt', async () => {
        await expect(loadGenHistory()).resolves.toEqual([]);
        mock.seed(GEN_HISTORY_KEY, { not: 'an array' });
        await expect(loadGenHistory()).resolves.toEqual([]);
    });

    it('clear removes the stored key', async () => {
        await saveGenHistory(['a', 'b']);
        await clearGenHistory();
        await expect(loadGenHistory()).resolves.toEqual([]);
    });
});

describe('storage failures degrade to session-only', () => {
    it('load swallows the error and returns []', async () => {
        installStorageMock('throws');
        await expect(loadGenHistory()).resolves.toEqual([]);
    });

    it('save and clear swallow the error', async () => {
        installStorageMock('throws');
        await expect(saveGenHistory(['a'])).resolves.toBeUndefined();
        await expect(clearGenHistory()).resolves.toBeUndefined();
    });
});
