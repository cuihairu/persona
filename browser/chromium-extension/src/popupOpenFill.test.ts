import {
    fillMessageTypeFor,
    openFillKindFor,
    openAndFill,
    waitForTabComplete,
    FILL_MESSAGE_TYPES,
    type OpenFillDeps,
    type TabUpdateApi
} from './popupOpenFill';

describe('fillMessageTypeFor', () => {
    it('mirrors the context-menu relay types', () => {
        expect(fillMessageTypeFor('password')).toBe('persona_popup_fill_password');
        expect(fillMessageTypeFor('card')).toBe('persona_popup_fill_card');
        expect(fillMessageTypeFor('totp')).toBe('persona_popup_fill_totp');
    });

    it('maps credential types including wire-name variants', () => {
        expect(openFillKindFor('BankCard')).toBe('card');
        expect(openFillKindFor('bank_card')).toBe('card');
        expect(openFillKindFor('TwoFactor')).toBe('totp');
        expect(openFillKindFor('totp')).toBe('totp');
        expect(openFillKindFor('Password')).toBe('password');
        expect(openFillKindFor(undefined)).toBe('password');
    });
});

describe('waitForTabComplete', () => {
    function fakeApi() {
        const listeners: ((tabId: number, info: { status?: string }) => void)[] = [];
        const api: TabUpdateApi = {
            addUpdateListener: (cb) => listeners.push(cb),
            removeUpdateListener: (cb) => {
                const i = listeners.indexOf(cb);
                if (i >= 0) listeners.splice(i, 1);
            }
        };
        return { api, listeners };
    }

    it('resolves when the tab reports complete', async () => {
        const { api, listeners } = fakeApi();
        const done = waitForTabComplete(7, 5000, api);
        expect(listeners).toHaveLength(1);
        listeners[0](7, { status: 'loading' });
        listeners[0](7, { status: 'complete' });
        await expect(done).resolves.toBeUndefined();
        expect(listeners).toHaveLength(0); // listener removed after resolve
    });

    it('ignores other tabs and non-complete updates', async () => {
        const { api, listeners } = fakeApi();
        const done = waitForTabComplete(7, 5000, api);
        listeners[0](8, { status: 'complete' });
        listeners[0](7, { status: 'loading' });
        listeners[0](7, { status: 'complete' });
        await expect(done).resolves.toBeUndefined();
    });

    it('rejects after the timeout and cleans up', async () => {
        jest.useFakeTimers();
        const { api, listeners } = fakeApi();
        const done = waitForTabComplete(7, 15000, api);
        const guard = done.catch((e) => e);
        jest.advanceTimersByTime(15000);
        await expect(guard).resolves.toEqual(new Error('tab load timed out'));
        expect(listeners).toHaveLength(0);
        jest.useRealTimers();
    });
});

describe('openAndFill orchestration', () => {
    function recordingDeps(overrides: Partial<OpenFillDeps> = {}) {
        const calls: string[] = [];
        const deps: OpenFillDeps = {
            createTab: async (url) => {
                calls.push(`create:${url}`);
                return { id: 42 };
            },
            waitForTabComplete: async (tabId) => {
                calls.push(`wait:${tabId}`);
            },
            sendMessage: async (tabId, message) => {
                calls.push(`send:${tabId}:${JSON.stringify(message)}`);
            },
            ...overrides
        };
        return { calls, deps };
    }

    it('creates the tab, waits for load, then sends the fill relay', async () => {
        const { calls, deps } = recordingDeps();
        const result = await openAndFill(
            { url: 'https://app.example.org/login', itemId: 'itm-1', credentialType: 'Password' },
            deps
        );
        expect(result).toEqual({ ok: true, tabId: 42 });
        expect(calls).toEqual([
            'create:https://app.example.org/login',
            'wait:42',
            `send:42:${JSON.stringify({ type: FILL_MESSAGE_TYPES.password, itemId: 'itm-1' })}`
        ]);
    });

    it('refuses items without a website url', async () => {
        const { calls, deps } = recordingDeps();
        const result = await openAndFill({ itemId: 'itm-2' }, deps);
        expect(result).toEqual({ ok: false, error: 'no website url on this item' });
        expect(calls).toEqual([]);
    });

    it('reports a tab without an id instead of relaying blindly', async () => {
        const { calls, deps } = recordingDeps({
            createTab: async (url) => {
                calls.push(`create:${url}`);
                return {};
            }
        });
        const result = await openAndFill({ url: 'https://x.example.org', itemId: 'itm-3' }, deps);
        expect(result).toEqual({ ok: false, error: 'tab closed before load' });
        expect(calls).toEqual(['create:https://x.example.org']);
    });

    it('survives a timed-out page load with an honest error', async () => {
        const { calls, deps } = recordingDeps({
            waitForTabComplete: async (tabId) => {
                calls.push(`wait:${tabId}`);
                throw new Error('tab load timed out');
            }
        });
        const result = await openAndFill({ url: 'https://slow.example.org', itemId: 'itm-4' }, deps);
        expect(result).toEqual({ ok: false, error: 'tab load timed out' });
        expect(calls).toEqual(['create:https://slow.example.org', 'wait:42']);
    });

    it('picks the card relay for card items', async () => {
        const { calls, deps } = recordingDeps();
        await openAndFill({ url: 'https://shop.example.org', itemId: 'itm-5', credentialType: 'BankCard' }, deps);
        expect(calls[2]).toContain(FILL_MESSAGE_TYPES.card);
    });
});
