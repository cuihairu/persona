import { syncPushNow } from "../nativeBridge.js";
import { connectViaBridge, loadCloudConn, saveCloudConn, saveCloudCache, loadCloudCache, isUsableCache, pullCloudOps, buildItemViews, decryptItemViews, type CloudConn } from "../cloudSync.js";
import type { setupVaultList } from "./vaultList.js";

export function setupVaultSync(
    { renderCloudItems, loadLocalVault, useCloudList, setCloudStatus }: Pick<
        ReturnType<typeof setupVaultList>, "renderCloudItems" | "loadLocalVault" | "useCloudList" | "setCloudStatus"
    >
) {
    function setCloudConnected(conn: CloudConn | undefined) {
        cloudRefreshButton?.toggleAttribute('disabled', !conn);
        cloudPushButton?.toggleAttribute('disabled', !conn);
        setCloudStatus(
            conn ? `Connected • device ${conn.deviceName} • ${conn.serverUrl}` : 'Not connected'
        );
    }

    const cloudPushButton = document.getElementById('cloudPush') as HTMLButtonElement | null;

    const cloudRefreshButton = document.getElementById('cloudRefresh') as HTMLButtonElement | null;

    const cloudConnectButton = document.getElementById('cloudConnect') as HTMLButtonElement | null;

    function cloudErrorText(error: unknown): string {
        return error instanceof Error ? error.message : String(error);
    }

    async function pullAndRender(conn: CloudConn) {
        // The cloud face filters its own rows; stop routing the search box to the
        // bridge listing.
        useCloudList();
        try {
            setCloudStatus(`Pulling from ${conn.serverUrl}…`);
            const pull = await pullCloudOps(conn);
            await saveCloudCache({
                server_url: conn.serverUrl,
                ops: pull.ops,
                next_cursor: pull.next_cursor,
                synced_at: Date.now()
            });
            const views = buildItemViews(pull.ops);
            const items = await decryptItemViews(views, conn.groupKeyHex);
            await renderCloudItems(items, views, conn);
            const live = items.filter((item) => !item.deleted).length;
            const conflicts = views.filter((view) => view.conflicts.length > 0).length;
            const parts = [`Connected • ${live} items`, `${pull.ops.length} ops`];
            if (conflicts > 0) parts.push(`${conflicts} in conflict (pending adjudication)`);
            setCloudStatus(parts.join(' • '));
        } catch (error) {
            // Offline fallback (M5 batch 4a): the local ciphertext cache (chrome.storage.local) is still there —
            // re-decrypt and render, label the cache time honestly in the status line, never pose as live data
            const cache = await loadCloudCache().catch(() => undefined);
            if (isUsableCache(cache, conn) && cache) {
                const views = buildItemViews(cache.ops);
                const items = await decryptItemViews(views, conn.groupKeyHex);
                await renderCloudItems(items, views, conn);
                const live = items.filter((item) => !item.deleted).length;
                const ageMin = Math.max(0, Math.round((Date.now() - cache.synced_at) / 60000));
                setCloudStatus(
                    `Offline – showing ${live} cached items from ${ageMin} min ago – pull failed: ${cloudErrorText(error)}`
                );
            } else {
                setCloudStatus(`Pull failed – ${cloudErrorText(error)}`);
            }
        }
    }

    cloudConnectButton?.addEventListener('click', async () => {
        cloudConnectButton.toggleAttribute('disabled', true);
        setCloudStatus('Connecting via local bridge…');
        try {
            const conn = await connectViaBridge();
            // best-effort: request host permission for the sync server (while inside the user-click context);
            // a refusal does not block us — if the server sends CORS, fetch still works
            try {
                await chrome.permissions.request({ origins: [`${new URL(conn.serverUrl).origin}/*`] });
            } catch {
                // permissions API unavailable or denied: carry on, the pull phase reports errors honestly
            }
            await saveCloudConn(conn);
            setCloudConnected(conn);
            await pullAndRender(conn);
        } catch (error) {
            setCloudStatus(`Connect failed – ${cloudErrorText(error)}`);
        } finally {
            cloudConnectButton.toggleAttribute('disabled', false);
        }
    });

    cloudRefreshButton?.addEventListener('click', async () => {
        const conn = await loadCloudConn();
        if (!conn) {
            setCloudStatus('Not connected — connect via local bridge first.');
            setCloudConnected(undefined);
            return;
        }
        await pullAndRender(conn);
    });

    cloudPushButton?.addEventListener('click', async () => {
        cloudPushButton?.toggleAttribute('disabled', true);
        setCloudStatus('Running sync cycle via local bridge…');
        try {
            const resp = await syncPushNow();
            if (!resp?.ok || !resp.payload) {
                setCloudStatus(`Sync failed – ${resp?.error ?? 'unknown error'}`);
                return;
            }
            const r = resp.payload;
            const parts = [
                `pushed ${r.pushed}`,
                `pulled ${r.pulled} (materialized ${r.materialized})`
            ];
            if (r.backfilled > 0) parts.push(`backfilled ${r.backfilled}`);
            if (r.conflicts > 0) parts.push(`${r.conflicts} conflicts pending adjudication`);
            if (r.pending_identity > 0) parts.push(`${r.pending_identity} pending identity`);
            setCloudStatus(`Synced • ${parts.join(' • ')}`);
            // the push changed the remote oplog — pull once more to refresh the list
            const conn = await loadCloudConn();
            if (conn) await pullAndRender(conn);
        } finally {
            const conn = await loadCloudConn();
            cloudPushButton?.toggleAttribute('disabled', !conn);
        }
    });

    async function initCloudVault() {
        try {
            const conn = await loadCloudConn();
            setCloudConnected(conn);
            if (conn) await pullAndRender(conn);
            else await loadLocalVault();
        } catch {
            setCloudConnected(undefined);
            await loadLocalVault();
        }
    }

    return { initCloudVault, pullAndRender };
}
