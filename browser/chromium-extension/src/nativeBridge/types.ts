export interface NativeBridgeResponse<T = any> {
    request_id?: string;
    type?: string;
    ok?: boolean;
    error?: string;
    payload?: T;
}

export interface HelloResponsePayload {
    server_version?: string;
    capabilities?: string[];
    pairing_required?: boolean;
    paired?: boolean;
    session_id?: string | null;
    session_expires_at_ms?: number | null;
    /** Desktop/CLI Connect server available for unlock linkage (Batch D). */
    connect_available?: boolean;
    /** Connect server port if available. */
    connect_port?: number | null;
}

export interface SuggestionItem {
    item_id: string;
    title: string;
    username_hint?: string;
    match_strength: number;
    credential_type?: string;
    /** Stage 4 (protocol v7+): identity name owning the credential. */
    identity?: string;
}

/** Stage 4 (protocol v7+): the bridge's identity-level context suggestion. */
export interface ContextSuggestion {
    identity: string;
    score: number;
    reason: string;
}

export interface SuggestionsPayload {
    items: SuggestionItem[];
    suggesting_for: string;
    /** Omitted by the bridge when there is no candidate (v7 shape unchanged). */
    context?: ContextSuggestion;
}

export interface FillPayload {
    username?: string;
    password?: string;
}

export interface StatusPayload {
    locked: boolean;
    active_identity?: string;
    active_identity_name?: string;
    /** Desktop/CLI Connect server available for unlock linkage (Batch D). */
    connect_available?: boolean;
    /** Connect server port if available. */
    connect_port?: number | null;
}

/** Bridge status snapshot shared by popup/background (the HTTP probe of the former bridge.ts is gone —
 * that endpoint never had a server implementation, the extension uses the native messaging channel only). */
export interface BridgeStatus {
    connected: boolean;
    endpoint: string;
    lastChecked: number;
    message?: string;
    payload?: StatusPayload;
}
