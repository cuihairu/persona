/**
 * nativeBridge tests: sendNativeMessage error paths, the pairing state machine (hello/pairing/finalize/session refresh),
 * and HMAC-SHA256 signing — recomputing the signature input independently with node:crypto's createHmac,
 * verifying the canonical JSON key ordering (aligned with the Rust implementation in cli bridge.rs).
 */
import { createHmac, webcrypto } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { TextEncoder as NodeTextEncoder } from 'node:util';
import {
    sendNativeMessage,
    hello,
    getStatus,
    requestPairingCode,
    finalizePairing,
    getSuggestions,
    passkeyCreate,
    getPairingState,
    accountLogin,
    accountStatus,
    accountLogout,
    healthScan,
    setNativeHost,
    type NativeBridgeResponse
} from './nativeBridge';

const PAIRING_KEY = '0123456789abcdef';
const PAIRING_KEY_B64 = Buffer.from(PAIRING_KEY, 'utf8').toString('base64url');
const PAIRING_STORAGE_KEY = 'persona_native_pairing_v1';

interface NativeCall {
    host: string;
    message: Record<string, any>;
}

/** Minimal in-memory implementation of chrome.runtime (native messaging) + chrome.storage.local/session */
function installChromeBridgeMock() {
    // Pairing material goes only into session (memory area); local gets a separate Map so assertions can prove nothing lands on disk.
    const sessionData = new Map<string, unknown>();
    const localData = new Map<string, unknown>();
    const calls: NativeCall[] = [];
    let responder: ((call: NativeCall) => unknown) | null = null;
    let lastErrorMessage: string | null = null;
    let syncThrow: Error | null = null;

    (globalThis as any).chrome = {
        runtime: {
            id: 'ext-id-123',
            getManifest: () => ({ version: '0.1.0' }),
            sendNativeMessage: (
                host: string,
                message: Record<string, any>,
                cb: (response: any) => void
            ) => {
                if (syncThrow) throw syncThrow;
                const call = { host, message };
                calls.push(call);
                let response: unknown;
                try {
                    response = responder ? responder(call) : { ok: true, payload: {} };
                } catch (error) {
                    response = { ok: false, error: error instanceof Error ? error.message : String(error) };
                }
                Promise.resolve(response).then((resolved) => {
                    if (lastErrorMessage) {
                        (globalThis as any).chrome.runtime.lastError = { message: lastErrorMessage };
                    }
                    cb(resolved);
                    delete (globalThis as any).chrome.runtime.lastError;
                });
            }
        },
        storage: {
            local: {
                get: (keys: unknown, cb: (items: Record<string, unknown>) => void) => {
                    const key = keys as string;
                    setTimeout(() => cb(localData.has(key) ? { [key]: localData.get(key) } : {}), 0);
                },
                set: (items: Record<string, unknown>, cb?: () => void) => {
                    for (const [key, value] of Object.entries(items)) localData.set(key, value);
                    setTimeout(() => cb?.(), 0);
                },
                remove: (keys: string | string[], cb?: () => void) => {
                    for (const key of Array.isArray(keys) ? keys : [keys]) localData.delete(key);
                    setTimeout(() => cb?.(), 0);
                }
            },
            session: {
                get: (keys: unknown, cb: (items: Record<string, unknown>) => void) => {
                    const key = keys as string;
                    setTimeout(() => cb(sessionData.has(key) ? { [key]: sessionData.get(key) } : {}), 0);
                },
                set: (items: Record<string, unknown>, cb?: () => void) => {
                    for (const [key, value] of Object.entries(items)) sessionData.set(key, value);
                    setTimeout(() => cb?.(), 0);
                }
            }
        }
    };

    return {
        calls,
        setResponder: (fn: ((call: NativeCall) => unknown) | null) => {
            responder = fn;
        },
        failNextWithLastError: (message: string) => {
            lastErrorMessage = message;
        },
        throwNextSync: (error: Error) => {
            syncThrow = error;
        },
        seedPairing: async (sessionId: string, expiresAtMs: number) => {
            sessionData.set(PAIRING_STORAGE_KEY, {
                clientInstanceId: 'cid-1',
                pairingKeyB64: PAIRING_KEY_B64,
                sessionId,
                sessionExpiresAtMs: expiresAtMs
            });
        },
        /** Seed a legacy pairing state that exists only in the persistent area (simulating a pre-migration version). */
        seedLocalPairing: async () => {
            localData.set(PAIRING_STORAGE_KEY, {
                clientInstanceId: 'cid-1',
                pairingKeyB64: PAIRING_KEY_B64,
                sessionId: 'sess-legacy',
                sessionExpiresAtMs: Date.now() + 3_600_000
            });
        },
        /** Asserts that pairing material is never written to the persistent area. */
        localPairingStored: () => localData.get(PAIRING_STORAGE_KEY),
        stored: (key: string) => sessionData.get(key),
        teardown: () => {
            delete (globalThis as any).chrome;
        }
    };
}

let mock: ReturnType<typeof installChromeBridgeMock>;

beforeAll(() => {
    // jsdom's crypto has no subtle, swap in Node's webcrypto (randomUUID included); TextEncoder gets the same treatment
    Object.defineProperty(globalThis, 'crypto', {
        value: webcrypto,
        configurable: true
    });
    if (typeof globalThis.TextEncoder === 'undefined') {
        Object.defineProperty(globalThis, 'TextEncoder', {
            value: NodeTextEncoder,
            configurable: true,
            writable: true
        });
    }
});

beforeEach(() => {
    mock = installChromeBridgeMock();
});

afterEach(() => {
    mock.teardown();
});

/** Recompute the signature with an independent implementation: signature input is kind\nrequest_id\npayload\nsession_id\nts_ms\nnonce */
function expectedSignature(kind: string, requestId: string, payloadJson: string, sessionId: string, tsMs: number, nonce: string): string {
    const signingInput = [kind, requestId, payloadJson, sessionId, String(tsMs), nonce].join('\n');
    return createHmac('sha256', Buffer.from(PAIRING_KEY, 'utf8'))
        .update(signingInput, 'utf8')
        .digest('base64url');
}

function authedCall(kind: string): NativeCall {
    const call = mock.calls.find((c) => c.message.type === kind);
    if (!call) throw new Error(`expected a ${kind} native call, got: ${mock.calls.map((c) => c.message.type).join(', ')}`);
    return call;
}

describe('sendNativeMessage', () => {
    const contractCases = JSON.parse(readFileSync(
        join(__dirname, '../test-fixtures/native-bridge.json'), 'utf8'
    )) as { name: string; request: Record<string, unknown>; response: NativeBridgeResponse }[];

    it.each(contractCases)('preserves $name on the native wire', async ({ request, response }) => {
        mock.setResponder(() => response);
        expect(await sendNativeMessage(request)).toEqual(response);
        expect(mock.calls[0].message).toEqual(request);
    });

    it('resolves the raw response on the default host', async () => {
        mock.setResponder(() => ({ ok: true, payload: { locked: true } }));
        const response = await sendNativeMessage<{ locked: boolean }>({
            type: 'status',
            request_id: 'r1',
            payload: {}
        });
        expect(response).toEqual({ ok: true, payload: { locked: true } });
        expect(mock.calls[0].host).toBe('com.persona.native');
    });

    it('passes a custom host through', async () => {
        await sendNativeMessage({ type: 'status', request_id: 'r1', payload: {} }, 'com.persona.dev');
        expect(mock.calls[0].host).toBe('com.persona.dev');
    });

    it('surfaces chrome.runtime.lastError as a failed response', async () => {
        mock.failNextWithLastError('Native host has exited');
        const response: NativeBridgeResponse = await sendNativeMessage({
            type: 'status',
            request_id: 'r1',
            payload: {}
        });
        expect(response.ok).toBe(false);
        expect(response.error).toBe('Native host has exited');
    });

    it('surfaces synchronous send failures', async () => {
        mock.throwNextSync(new Error('Access to the native host denied'));
        const response = await sendNativeMessage({ type: 'status', request_id: 'r1', payload: {} });
        expect(response.ok).toBe(false);
        expect(response.error).toBe('Access to the native host denied');
    });
});

describe('pairing handshake', () => {
    it('hello sends the protocol v2 payload and persists clientInstanceId', async () => {
        mock.setResponder(() => ({
            ok: true,
            payload: { server_version: '2.0.1', capabilities: ['autofill'], pairing_required: true }
        }));

        const response = await hello();

        expect(response.ok).toBe(true);
        const call = mock.calls[0];
        expect(call.message.type).toBe('hello');
        expect(call.message.payload.protocol_version).toBe(11);
        expect(call.message.payload.extension_id).toBe('ext-id-123');
        expect(call.message.payload.extension_version).toBe('0.1.0');
        const state = await getPairingState();
        expect(call.message.payload.client_instance_id).toBe(state.clientInstanceId);
        // no session_id in the response -> nothing may be persisted
        expect(state.sessionId).toBeUndefined();
    });

    it('hello with a session id persists it for later signed requests', async () => {
        mock.setResponder(() => ({
            ok: true,
            payload: { session_id: 'sess-hello', session_expires_at_ms: 12345 }
        }));

        await hello();

        const state = await getPairingState();
        expect(state.sessionId).toBe('sess-hello');
        expect(state.sessionExpiresAtMs).toBe(12345);
    });

    it('requestPairingCode stores the code and expiry', async () => {
        mock.setResponder(() => ({
            ok: true,
            payload: { code: 'ABC-123', expires_at_ms: 999, approval_command: 'persona pair approve ABC-123' }
        }));

        const response = await requestPairingCode();

        expect(response.ok).toBe(true);
        const state = await getPairingState();
        expect(state.lastPairingCode).toBe('ABC-123');
        expect(state.lastPairingExpiresAtMs).toBe(999);
    });

    it('finalizePairing stores the pairing key + session and clears the code', async () => {
        mock.setResponder(() => ({
            ok: true,
            payload: {
                paired: true,
                pairing_key_b64: PAIRING_KEY_B64,
                session_id: 'sess-final',
                session_expires_at_ms: 4242
            }
        }));

        const response = await finalizePairing('ABC-123');

        expect(response.ok).toBe(true);
        const call = mock.calls[0];
        expect(call.message.type).toBe('pairing_finalize');
        expect(call.message.payload.code).toBe('ABC-123');
        const state = await getPairingState();
        expect(state.pairingKeyB64).toBe(PAIRING_KEY_B64);
        expect(state.sessionId).toBe('sess-final');
        expect(state.sessionExpiresAtMs).toBe(4242);
        expect(state.lastPairingCode).toBeUndefined();
        expect(state.lastPairingExpiresAtMs).toBeUndefined();
    });
});

describe('authed requests', () => {
    it('returns pairing_required without any native round-trip when unpaired', async () => {
        const response = await getSuggestions('https://example.com');
        expect(response).toEqual({ ok: false, error: 'pairing_required' });
        expect(mock.calls).toHaveLength(0);
    });

    it('signs requests over canonical JSON verifiable with an independent HMAC', async () => {
        await mock.seedPairing('sess-7', Date.now() + 3_600_000);

        const response = await getSuggestions('https://example.com');

        expect(response.ok).toBe(true);
        expect(mock.calls).toHaveLength(1); // valid session -> hello not triggered
        const call = authedCall('get_suggestions');
        expect(call.message.payload).toEqual({ origin: 'https://example.com', form_type: 'login' });

        const auth = call.message.auth;
        expect(auth.session_id).toBe('sess-7');
        expect(auth.signature).toBe(
            expectedSignature(
                'get_suggestions',
                call.message.request_id,
                // canonical: keys already sorted lexicographically (form_type < origin)
                JSON.stringify({ form_type: 'login', origin: 'https://example.com' }),
                'sess-7',
                auth.ts_ms,
                auth.nonce
            )
        );
    });

    it('canonicalizes nested payload keys recursively before signing', async () => {
        await mock.seedPairing('sess-7', Date.now() + 3_600_000);

        await passkeyCreate({
            origin: 'https://example.com',
            user_gesture: true,
            client_data_json_b64: 'x',
            request_json: { z: 1, a: { y: 2, b: 3 } }
        });

        const call = authedCall('passkey_create');
        // hand-written canonical string: top level c<o<r<u, within request_json a<z, within a b<y
        const canonical =
            '{"client_data_json_b64":"x","origin":"https://example.com","request_json":{"a":{"b":3,"y":2},"z":1},"user_gesture":true}';
        const auth = call.message.auth;
        expect(auth.signature).toBe(
            expectedSignature('passkey_create', call.message.request_id, canonical, 'sess-7', auth.ts_ms, auth.nonce)
        );
    });

    it('refreshes an expired session via hello before signing', async () => {
        await mock.seedPairing('sess-old', Date.now() - 1_000);
        mock.setResponder((call) => {
            if (call.message.type === 'hello') {
                return {
                    ok: true,
                    payload: { session_id: 'sess-new', session_expires_at_ms: Date.now() + 3_600_000 }
                };
            }
            return { ok: true, payload: {} };
        });

        await getSuggestions('https://example.com');

        expect(mock.calls.map((c) => c.message.type)).toEqual(['hello', 'get_suggestions']);
        expect(authedCall('get_suggestions').message.auth.session_id).toBe('sess-new');
        expect((await getPairingState()).sessionId).toBe('sess-new');
    });

    it('getStatus stays unsigned (no auth block) even when paired', async () => {
        await mock.seedPairing('sess-7', Date.now() + 3_600_000);

        await getStatus();

        expect(mock.calls).toHaveLength(1);
        expect(mock.calls[0].message.type).toBe('status');
        expect(mock.calls[0].message.auth).toBeUndefined();
    });
});

describe('account domain (protocol v7)', () => {
    it('accountLogin forces user_gesture true and signs the payload', async () => {
        await mock.seedPairing('sess-9', Date.now() + 3_600_000);

        const response = await accountLogin({
            account_id: 'acct-1',
            password: 'hunter2',
            device_name: 'browser'
        });

        expect(response.ok).toBe(true);
        const call = authedCall('account_login');
        expect(call.message.payload).toEqual({
            account_id: 'acct-1',
            password: 'hunter2',
            device_name: 'browser',
            user_gesture: true
        });
        expect(call.message.auth.session_id).toBe('sess-9');
    });

    it('accountStatus signs an empty payload', async () => {
        await mock.seedPairing('sess-9', Date.now() + 3_600_000);

        await accountStatus();

        const call = authedCall('account_status');
        expect(call.message.payload).toEqual({});
    });

    it('accountLogout carries account_id with user_gesture', async () => {
        await mock.seedPairing('sess-9', Date.now() + 3_600_000);

        await accountLogout('acct-1');

        const call = authedCall('account_logout');
        expect(call.message.payload).toEqual({ account_id: 'acct-1', user_gesture: true });
    });
});

describe('vault health scan (protocol v8)', () => {
    it('healthScan signs an empty payload over the authed channel', async () => {
        await mock.seedPairing('sess-8', Date.now() + 3_600_000);

        const response = await healthScan();

        expect(response.ok).toBe(true);
        const call = authedCall('health_scan');
        expect(call.message.payload).toEqual({});
        expect(call.message.auth.session_id).toBe('sess-8');
    });
});

describe('transport parity（chromium 与 Safari 同份，M5 批5a）', () => {
    /** Minimal browser.* implementation isomorphic to the chrome mock (the Safari shape: the message goes to
     * SafariWebExtensionHandler, not an NMH stdio process). */
    function installBrowserBridgeMock() {
        const data = new Map<string, unknown>();
        const calls: NativeCall[] = [];
        (globalThis as any).browser = {
            runtime: {
                id: 'safari-ext-id',
                getManifest: () => ({ version: '0.1.0' }),
                sendNativeMessage: (
                    host: string,
                    message: Record<string, any>,
                    cb: (response: any) => void
                ) => {
                    calls.push({ host, message });
                    setTimeout(() => cb({ ok: true, payload: { paired: true } }), 0);
                }
            },
            storage: {
                local: {
                    get: (keys: unknown, cb: (items: Record<string, unknown>) => void) => {
                        const key = keys as string;
                        setTimeout(() => cb(data.has(key) ? { [key]: data.get(key) } : {}), 0);
                    },
                    set: (items: Record<string, unknown>, cb?: () => void) => {
                        for (const [k, v] of Object.entries(items)) data.set(k, v);
                        setTimeout(() => cb?.(), 0);
                    }
                }
            }
        };
        return { calls, stored: (key: string) => data.get(key) };
    }

    afterEach(() => {
        delete (globalThis as any).browser;
        setNativeHost(null);
    });

    it('chrome 不在场时回落 browser.*（Safari 传输），报文同构', async () => {
        mock.teardown();
        const bmock = installBrowserBridgeMock();
        const response = await hello();
        expect(response.ok).toBe(true);
        expect(bmock.calls[0].host).toBe('com.persona.native');
        expect(bmock.calls[0].message.type).toBe('hello');
        expect(bmock.calls[0].message.payload.extension_id).toBe('safari-ext-id');
        expect(bmock.calls[0].message.payload.protocol_version).toBe(11);
    });

    it('setNativeHost 注入 Safari bundle id，null 恢复默认', async () => {
        mock.teardown();
        const bmock = installBrowserBridgeMock();
        setNativeHost('app.persona.safari');
        await hello();
        expect(bmock.calls[0].host).toBe('app.persona.safari');
        setNativeHost(null);
        await getStatus();
        expect(bmock.calls[1].host).toBe('com.persona.native');
    });

    it('两个全局都不在场 → native_messaging_unavailable（不抛）', async () => {
        mock.teardown();
        const response = await sendNativeMessage({ type: 'status', request_id: 'r1', payload: {} });
        expect(response.ok).toBe(false);
        expect(response.error).toBe('native_messaging_unavailable');
    });
});

describe('pairing storage safety (JS-2)', () => {
    it('finalizePairing never writes the pairing key to the persistent local area', async () => {
        mock.setResponder(() => ({
            ok: true,
            payload: {
                paired: true,
                pairing_key_b64: PAIRING_KEY_B64,
                session_id: 'sess-safe',
                session_expires_at_ms: 4242
            }
        }));

        await finalizePairing('ABC-123');
        const state = await getPairingState();
        expect(state.pairingKeyB64).toBe(PAIRING_KEY_B64);
        expect(state.sessionId).toBe('sess-safe');
        // Pairing material must live in the memory session area; the persistent area must hold no residue.
        expect(mock.localPairingStored()).toBeUndefined();
    });

    it('migrates a legacy on-disk pairing state into the session area and scrubs it', async () => {
        await mock.seedLocalPairing();

        const state = await getPairingState();

        expect(state.pairingKeyB64).toBe(PAIRING_KEY_B64);
        expect(state.sessionId).toBe('sess-legacy');
        // On-disk residue is scrubbed after migration.
        expect(mock.localPairingStored()).toBeUndefined();
    });
});
