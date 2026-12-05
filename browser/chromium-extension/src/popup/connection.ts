import { type BridgeStatus } from "../nativeBridge.js";
import { type DomainAssessment } from "../domainPolicy.js";
import { hello, requestPairingCode, finalizePairing, getPairingState } from "../nativeBridge.js";

export function setupConnection() {
    const statusEl = document.getElementById('status');

    const toggleButton = document.getElementById('toggle');

    const endpointInput = document.getElementById('endpoint') as HTMLInputElement | null;

    const formsContainer = document.getElementById('forms');

    const domainStatusEl = document.getElementById('domainStatus');

    const domainReasonsEl = document.getElementById('domainReasons');

    const trustButton = document.getElementById('trustDomain');

    const blockButton = document.getElementById('blockDomain');

    const clearPolicyButton = document.getElementById('clearDomainPolicy');

    const pairingStatusEl = document.getElementById('pairingStatus');

    const requestPairingButton = document.getElementById('requestPairing');

    const pairingCodeInput = document.getElementById('pairingCode') as HTMLInputElement | null;

    const pairingHintEl = document.getElementById('pairingHint');

    const finalizePairingButton = document.getElementById('finalizePairing');

    let currentAssessment: DomainAssessment | undefined;

    let currentHost: string | undefined;

    function describeStatus(status?: BridgeStatus | null) {
        if (!status) return 'Bridge unavailable';
        const ts = new Date(status.lastChecked).toLocaleTimeString();
        const base = status.connected ? 'Connected' : 'Disconnected';
        const connectInfo = status.payload?.connect_available
            ? ` • Desktop linked (port ${status.payload.connect_port})`
            : ' • Desktop not linked';
        const detail = status.message ? ` – ${status.message}` : '';
        return `${base}${connectInfo}${detail} (${ts})`;
    }

    function updateStatus(status?: BridgeStatus | null) {
        if (statusEl) {
            statusEl.textContent = describeStatus(status);
        }
        if (endpointInput && status?.endpoint) {
            endpointInput.value = status.endpoint;
        }
    }

    async function refreshStoredStatus() {
        const status = await chrome.runtime.sendMessage({ type: 'persona_status_request' }).catch(() => null);
        updateStatus(status);
    }

    function normalizeNativeHost(endpoint: string | undefined): string | undefined | null {
        if (!endpoint) return undefined;
        const trimmed = endpoint.trim();
        if (!trimmed) return undefined;
        if (trimmed.startsWith('native:')) return trimmed.slice('native:'.length);
        if (trimmed === 'native') return undefined;
        return null;
    }

    async function refreshPairing() {
        if (!pairingStatusEl) return;

        const host = normalizeNativeHost(endpointInput?.value);
        if (host === null) {
            pairingStatusEl.textContent = 'Pairing only works with native: endpoints';
            return;
        }
        const [state, helloResp] = await Promise.all([getPairingState(), hello(host)]);

        if (!helloResp?.ok) {
            pairingStatusEl.textContent = `Pairing unavailable – ${helloResp?.error ?? 'bridge not reachable'}`;
            return;
        }

        const pairingRequired = Boolean(helloResp.payload?.pairing_required);
        const paired = Boolean(state?.pairingKeyB64);

        if (paired) {
            pairingStatusEl.textContent = 'Paired (authenticated)';
        } else if (pairingRequired) {
            pairingStatusEl.textContent = 'Pairing required';
        } else {
            pairingStatusEl.textContent = 'Not paired';
        }
    }

    function renderForms(snapshot: any) {
        if (!formsContainer) return;
        if (!snapshot?.forms?.length) {
            formsContainer.textContent = 'No forms detected on the active tab yet.';
            return;
        }
        const lines = snapshot.forms
            .map((form: any) => {
                const fields = form.fields?.map((field: any) => field.type).join(', ');
                return `• [${form.method}] score ${form.score} – ${fields}`;
            })
            .join('\n');
        formsContainer.textContent = `Host: ${snapshot.host}\n${lines}`;
    }

    function renderDomainAssessment(assessment?: DomainAssessment) {
        const hostDisplay = currentHost ?? 'N/A';
        if (domainStatusEl) {
            if (!assessment) {
                domainStatusEl.textContent = `No domain data yet (host: ${hostDisplay})`;
            } else {
                domainStatusEl.textContent = `Host ${hostDisplay} → ${assessment.risk.toUpperCase()}`;
            }
        }
        if (domainReasonsEl) {
            if (!assessment?.reasons?.length) {
                domainReasonsEl.textContent = 'No heuristics triggered.';
            } else {
                domainReasonsEl.textContent = assessment.reasons.map((reason) => `• ${reason}`).join('\n');
            }
        }
        updatePolicyButtons();
    }

    function updatePolicyButtons() {
        const hasHost = Boolean(currentHost);
        const policy = currentAssessment?.policy;
        if (trustButton) {
            trustButton.toggleAttribute('disabled', !hasHost || currentAssessment?.risk === 'trusted');
        }
        if (blockButton) {
            blockButton.toggleAttribute('disabled', !hasHost || currentAssessment?.risk === 'blocked');
        }
        if (clearPolicyButton) {
            clearPolicyButton.toggleAttribute('disabled', !policy);
        }
    }

    async function refreshForms() {
        const snapshot = await chrome.runtime.sendMessage({ type: 'persona_forms_request' }).catch(() => null);
        currentHost = snapshot?.host;
        currentAssessment = snapshot?.assessment;
        renderForms(snapshot);
        renderDomainAssessment(snapshot?.assessment);
    }

    async function applyPolicy(trust: 'trusted' | 'blocked') {
        if (!currentHost) return;
        await chrome.runtime
            .sendMessage({
                type: 'persona_domain_trust',
                host: currentHost,
                trust
            })
            .catch(() => null);
        await refreshForms();
    }

    async function clearPolicy() {
        if (!currentHost) return;
        if (!currentAssessment?.policy) return;
        await chrome.runtime
            .sendMessage({
                type: 'persona_domain_remove',
                host: currentHost
            })
            .catch(() => null);
        await refreshForms();
    }

    if (toggleButton) {
        toggleButton.addEventListener('click', async () => {
            updateStatus({
                connected: false,
                endpoint: endpointInput?.value ?? '',
                lastChecked: Date.now(),
                message: 'Probing bridge...'
            } as BridgeStatus);
            const result = await chrome.runtime
                .sendMessage({
                    type: 'persona_ping',
                    endpoint: endpointInput?.value || undefined
                })
                .catch(() => null);
            updateStatus(result);
            await refreshPairing().catch(() => null);
        });
    }

    if (requestPairingButton) {
        requestPairingButton.addEventListener('click', async () => {
            const host = normalizeNativeHost(endpointInput?.value);
            if (host === null) {
                if (pairingHintEl) pairingHintEl.textContent = 'Set endpoint to native:com.persona.native first.';
                await refreshPairing().catch(() => null);
                return;
            }
            const resp = await requestPairingCode(host).catch((e) => ({ ok: false, error: String(e) }) as any);
            if (!resp?.ok) {
                if (pairingHintEl) pairingHintEl.textContent = `Pairing request failed: ${resp?.error ?? 'unknown error'}`;
                await refreshPairing().catch(() => null);
                return;
            }
            const code = (resp as any).payload?.code;
            const approval = (resp as any).payload?.approval_command;
            if (pairingCodeInput && code) pairingCodeInput.value = code;
            if (pairingHintEl) pairingHintEl.textContent = approval ?? 'Run `persona bridge --approve-code <CODE>` then click Finalize.';
            await refreshPairing().catch(() => null);
        });
    }

    if (finalizePairingButton) {
        finalizePairingButton.addEventListener('click', async () => {
            const code = pairingCodeInput?.value?.trim();
            if (!code) return;
            const host = normalizeNativeHost(endpointInput?.value);
            if (host === null) {
                if (pairingHintEl) pairingHintEl.textContent = 'Set endpoint to native:com.persona.native first.';
                await refreshPairing().catch(() => null);
                return;
            }
            const resp = await finalizePairing(code, host).catch((e) => ({ ok: false, error: String(e) }) as any);
            if (!resp?.ok) {
                if (pairingHintEl) pairingHintEl.textContent = `Finalize failed: ${resp?.error ?? 'unknown error'}`;
            } else {
                if (pairingHintEl) pairingHintEl.textContent = 'Paired successfully.';
            }
            await refreshPairing().catch(() => null);
        });
    }

    if (trustButton) {
        trustButton.addEventListener('click', () => applyPolicy('trusted'));
    }

    if (blockButton) {
        blockButton.addEventListener('click', () => applyPolicy('blocked'));
    }

    if (clearPolicyButton) {
        clearPolicyButton.addEventListener('click', () => clearPolicy());
    }

    return { refreshStoredStatus, refreshForms, refreshPairing, statusEl };
}
