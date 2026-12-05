import { accountLogin, accountStatus, accountLogout } from "../nativeBridge.js";

export function setupAccount() {
    // ============ Account (bridge protocol v7, M5 batch 2) ============

    const accountStatusEl = document.getElementById('accountStatus');

    const accountIdInput = document.getElementById('accountId') as HTMLInputElement | null;

    const accountPasswordInput = document.getElementById('accountPassword') as HTMLInputElement | null;

    const accountLoginButton = document.getElementById('accountLoginBtn') as HTMLButtonElement | null;

    const accountLogoutButton = document.getElementById('accountLogoutBtn') as HTMLButtonElement | null;

    function setAccountStatus(text: string) {
        if (accountStatusEl) accountStatusEl.textContent = text;
    }

    async function refreshAccountStatus() {
        const resp = await accountStatus().catch((e: unknown) => ({ ok: false, error: String(e) }) as any);
        if (!resp?.ok) {
            setAccountStatus(`Unavailable – ${resp?.error ?? 'bridge not reachable'}`);
            return;
        }
        const payload = resp.payload as { has_session: boolean; server_configured: boolean } | undefined;
        if (!payload) {
            setAccountStatus('Unavailable – malformed response');
            return;
        }
        if (payload.has_session) {
            setAccountStatus('Signed in');
        } else if (payload.server_configured) {
            setAccountStatus('Not signed in');
        } else {
            setAccountStatus('Not signed in (sync server not configured)');
        }
        if (accountLogoutButton) {
            accountLogoutButton.toggleAttribute('disabled', !payload.has_session);
        }
    }

    accountLoginButton?.addEventListener('click', async () => {
        const accountId = accountIdInput?.value?.trim();
        const password = accountPasswordInput?.value ?? '';
        if (!accountId || !password) {
            setAccountStatus('Account ID and password are required.');
            return;
        }
        accountLoginButton?.toggleAttribute('disabled', true);
        setAccountStatus('Signing in…');
        try {
            const resp = await accountLogin({
                account_id: accountId,
                password,
                device_name: 'browser-extension'
            });
            if (!resp?.ok) {
                setAccountStatus(`Sign-in failed – ${resp?.error ?? 'unknown error'}`);
                return;
            }
            const payload = resp.payload as { expires_in_secs: number; session_key_fingerprint: string };
            setAccountStatus(
                `Signed in • token valid ${Math.round(payload.expires_in_secs / 60)} min • fingerprint ${payload.session_key_fingerprint.slice(0, 12)}…`
            );
            if (accountPasswordInput) accountPasswordInput.value = '';
        } finally {
            accountLoginButton?.toggleAttribute('disabled', false);
            await refreshAccountStatus().catch(() => null);
        }
    });

    accountLogoutButton?.addEventListener('click', async () => {
        const accountId = accountIdInput?.value?.trim();
        if (!accountId) {
            setAccountStatus('Account ID is required to sign out.');
            return;
        }
        accountLogoutButton?.toggleAttribute('disabled', true);
        try {
            const resp = await accountLogout(accountId);
            if (!resp?.ok) {
                setAccountStatus(`Sign-out failed – ${resp?.error ?? 'unknown error'}`);
                return;
            }
            const payload = resp.payload as { revoked_on_server: boolean };
            setAccountStatus(
                payload.revoked_on_server ? 'Signed out (session revoked)' : 'Signed out (local token cleared)'
            );
        } finally {
            accountLogoutButton?.toggleAttribute('disabled', false);
            await refreshAccountStatus().catch(() => null);
        }
    });

    return { refreshAccountStatus };
}
