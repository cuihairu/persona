/**
 * Generator history persistence (chrome.storage.local). Generated passwords
 * are not vault items — they never enter the vault snapshot — so this recap
 * list rides the non-secret local area instead of the bridge protocol. All
 * storage access is failure-tolerant: a dead storage area degrades to the
 * session-only behavior this list had before EXT-1P-041.
 */

import { pushRecent } from './genStrength.js';

export const GEN_HISTORY_KEY = 'genHistory';
export const GEN_HISTORY_CAP = 20;

/** Newest-first, duplicates collapsed to the front, capped at 20. */
export function pushGenHistory(list: string[], item: string): string[] {
    return pushRecent(list, item, GEN_HISTORY_CAP);
}

/** Keep only string entries in their stored (newest-first) order, capped. */
export function sanitizeGenHistory(value: unknown): string[] {
    if (!Array.isArray(value)) return [];
    return value.filter((entry): entry is string => typeof entry === 'string').slice(0, GEN_HISTORY_CAP);
}

export async function loadGenHistory(): Promise<string[]> {
    try {
        const stored = await chrome.storage.local.get(GEN_HISTORY_KEY);
        return sanitizeGenHistory(stored?.[GEN_HISTORY_KEY]);
    } catch {
        return [];
    }
}

export async function saveGenHistory(list: string[]): Promise<void> {
    try {
        await chrome.storage.local.set({ [GEN_HISTORY_KEY]: list.slice(0, GEN_HISTORY_CAP) });
    } catch {
        // storage unavailable: the in-session list still works
    }
}

export async function clearGenHistory(): Promise<void> {
    try {
        await chrome.storage.local.remove(GEN_HISTORY_KEY);
    } catch {
        // storage unavailable: nothing persisted to undo
    }
}
