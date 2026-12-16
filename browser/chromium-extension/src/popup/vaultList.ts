import { setFavorite, syncResolveConflict, listItems, listDeletedItems, restoreItem, type ListItem, type DeletedItem } from "../nativeBridge.js";
import { localFaceErrorText, localFaceStatus, localRowFacts, localRowSubtitle, localRowToCloudItem, localSearchDue, localSearchStart, localSearchStale, newLocalSearchState } from "../popupLocalList.js";
import { KIND_FILTERS, KIND_LABELS, collectTags, countByFacts, normalizeKind, rowVisible, type KindFilter, type RowFacts } from "../popupFilter.js";
import { appendBatches } from "../popupLazyList.js";
import { decryptItemViews, conflictCopyViews, type CloudConn, type CloudListItem, type CloudItemView } from "../cloudSync.js";

export function setupVaultList(
    { searchInput, openVaultDetail, pullAndRender }: {
        searchInput: HTMLInputElement | null;
        openVaultDetail: (item: CloudListItem) => Promise<void>;
        pullAndRender: (conn: CloudConn) => Promise<void>;
    }
) {
    function hostFromMeta(url?: string | null): string {
        if (!url) return '';
        try {
            return new URL(url).host;
        } catch {
            return '';
        }
    }

    // ============ Cloud vault (bridge protocol v6, M5 batch 1) ============

    const cloudStatusEl = document.getElementById('cloudStatus');

    const cloudItemsEl = document.getElementById('cloudItems');

    const kindBarEl = document.getElementById('kindBar');

    const tagBarEl = document.getElementById('tagBar');

    const filterEmptyEl = document.getElementById('filterEmpty');

    // ============ Vault kind filter (chips + combined search) ============
    // Filter state is module-level so the chip bar and the search box both feed
    // one combined pass (category AND tag AND text); rows carry their kind on
    // data-kind and their tags on data-tags (JSON).

    let kindFilter: KindFilter = 'all';

    // 1P Tags nav: null = every row; a tag name = only rows carrying it.
    let activeTag: string | null = null;

    // Live batched render pass — cancelled when a newer render starts so two
    // concurrent passes cannot interleave their batches into one list.
    let activeListRun: { cancel(): void } | null = null;

    // Local face search rounds (EXT-1P-058): the search box asks the bridge for a
    // filtered list instead of filtering the truncated 500-row reply client-side.
    let localSearch = newLocalSearchState();

    // True while the vault list is served by the local (bridge) face — set by
    // loadLocalVault, cleared by pullAndRender (the cloud face filters itself).
    let localFaceActive = false;
    let showingTrash = false;

    let localSearchTimer: ReturnType<typeof setTimeout> | null = null;

    const LOCAL_SEARCH_DEBOUNCE_MS = 120;

    const KIND_GLYPHS: Record<string, string> = {
        password: 'L',
        totp: 'T',
        bank_card: 'C',
        secure_note: 'N',
        identity: 'I',
        ssh_key: 'S',
        api_key: 'A',
        other: '•'
    };

    function refreshKindBar(rows: RowFacts[]): void {
        if (!kindBarEl) return;
        const counts = countByFacts(rows);
        kindBarEl.textContent = '';
        for (const filter of KIND_FILTERS) {
            const chip = document.createElement('button');
            chip.type = 'button';
            chip.className = 'chip';
            chip.textContent = `${KIND_LABELS[filter]} (${counts[filter]})`;
            chip.setAttribute('aria-pressed', String(kindFilter === filter));
            chip.addEventListener('click', () => {
                kindFilter = filter;
                for (const other of kindBarEl.querySelectorAll('button')) {
                    other.setAttribute('aria-pressed', String(other === chip));
                }
                applyVaultFilters();
            });
            kindBarEl.appendChild(chip);
        }
    }

    /** 1P Tags nav face (EXT-1P-027): one chip per distinct tag with the hit
     * count, toggling the tag dimension of the combined filter. Hidden
     * entirely when no item carries tags — a tag-less vault must not show an
     * empty nav section. */
    function refreshTagBar(rows: RowFacts[]): void {
        if (!tagBarEl) return;
        const tags = collectTags(rows);
        tagBarEl.hidden = tags.length === 0;
        if (activeTag !== null && !tags.includes(activeTag)) activeTag = null;
        tagBarEl.textContent = '';
        for (const tag of tags) {
            const count = rows.filter((r) => (r.tags ?? []).includes(tag)).length;
            const chip = document.createElement('button');
            chip.type = 'button';
            chip.className = 'chip';
            chip.textContent = `#${tag} (${count})`;
            chip.setAttribute('aria-pressed', String(activeTag === tag));
            chip.addEventListener('click', () => {
                activeTag = activeTag === tag ? null : tag;
                for (const other of tagBarEl.querySelectorAll('button')) {
                    other.setAttribute('aria-pressed', String(other === chip && activeTag !== null));
                }
                applyVaultFilters();
            });
            tagBarEl.appendChild(chip);
        }
    }

    /** Combined category+text visibility for the vault list. Hides conflict
     * sub-rows together with their parent item; toggles the filter empty-state
     * hint when rows exist but the current filters match none. Returns the
     * number of rows left visible. */
    function applyVaultFilters(): number {
        if (!cloudItemsEl) return 0;
        const query = searchInput?.value ?? '';
        let visible = 0;
        let rows = 0;
        let parentVisible = true;
        for (const child of Array.from(cloudItemsEl.children)) {
            const el = child as HTMLElement;
            if (el.classList.contains('item')) {
                rows += 1;
                let rowTags: string[] = [];
                try {
                    rowTags = JSON.parse(el.dataset.tags ?? '[]') as string[];
                } catch {
                    // a corrupted payload filters as tag-less, never throws
                }
                const facts: RowFacts = { kind: el.dataset.kind, favorite: el.dataset.favorite === 'true', tags: rowTags, hasAttachments: el.dataset.hasAttachments === 'true' };
                parentVisible = rowVisible(facts, el.textContent ?? '', kindFilter, query, activeTag);
                el.style.display = parentVisible ? '' : 'none';
                if (parentVisible) visible += 1;
            } else {
                // conflict copies ride along with their parent row
                el.style.display = parentVisible ? '' : 'none';
            }
        }
        const filtered = visible === 0 && rows > 0 && (kindFilter !== 'all' || query.trim() !== '' || activeTag !== null);
        if (filterEmptyEl) filterEmptyEl.hidden = !filtered;
        return visible;
    }

    function vaultSection(): HTMLElement | null {
        return cloudItemsEl ? cloudItemsEl.closest('.card') : null;
    }

    function setCloudStatus(text: string) {
        if (cloudStatusEl) cloudStatusEl.textContent = text;
    }

    /** Render the cloud item list. items[i] and views[i] correspond one to one (decryptItemViews is order-preserving).
     * Items with concurrent conflict copies expand in place to show each version, with a "Keep this version" resolve button per copy. */
    async function renderCloudItems(items: CloudListItem[], views: CloudItemView[], conn: CloudConn) {
        if (!cloudItemsEl) return;
        cloudItemsEl.textContent = '';
        const live = items.filter((item) => !item.deleted);
        // Documents bucket (EXT-1P-048): which items carry attachments on this
        // device. Best-effort like the per-item detail fetch — no bridge answer
        // filters every row as attachment-less.
        const attachedIds = new Set<string>();
        try {
            const listed = await chrome.runtime.sendMessage({ type: 'persona_list_attachment_items' });
            if (listed?.ok && Array.isArray(listed.payload?.item_ids)) {
                for (const id of listed.payload.item_ids as string[]) attachedIds.add(id);
            }
        } catch {
            // bridge absent: every row filters as attachment-less
        }
        const liveFacts = live.map((item) => ({
            kind: item.meta?.credential_type ?? item.kind,
            favorite: item.meta?.is_favorite === true,
            tags: item.meta?.tags ?? [],
            hasAttachments: attachedIds.has(item.item_id)
        }));
        refreshKindBar(liveFacts);
        refreshTagBar(liveFacts);

        if (!live.length) {
            const empty = document.createElement('div');
            empty.className = 'empty';
            empty.textContent = items.length ? 'All items deleted upstream.' : 'Vault is empty.';
            cloudItemsEl.appendChild(empty);
            applyVaultFilters();
            return;
        }

        // Build + append in fixed-size batches (popupLazyList): one paint per
        // batch instead of a single giant synchronous DOM pass over the whole
        // vault; a 500-item list first-paints after the first batch. A newer
        // pass cancels this one, so two passes never interleave batches.
        activeListRun?.cancel();
        const run = appendBatches(
            cloudItemsEl,
            async (i) => {
                const item = items[i];
                if (item.deleted) return null;
                const frag = document.createDocumentFragment();

            const row = document.createElement('div');
            row.className = 'item';
            row.dataset.action = 'detail';
            row.dataset.kind = item.meta?.credential_type ?? item.kind;
            row.dataset.favorite = String(item.meta?.is_favorite === true);
            row.dataset.tags = JSON.stringify(item.meta?.tags ?? []);
            row.dataset.hasAttachments = String(attachedIds.has(item.item_id));

            const glyph = document.createElement('div');
            glyph.className = 'glyph';
            glyph.textContent = KIND_GLYPHS[normalizeKind(item.meta?.credential_type ?? item.kind)] ?? 'L';

            const meta = document.createElement('div');
            meta.className = 'meta';
            const t = document.createElement('div');
            t.className = 't';
            t.textContent = item.meta?.name ?? item.item_id;
            const s = document.createElement('div');
            s.className = 's';
            if (item.decrypt_error) {
                s.textContent = `decrypt failed (${item.decrypt_error})`;
            } else if (item.meta) {
                const bits = [item.meta.credential_type, item.meta.security_level];
                if (item.meta.username) bits.push(item.meta.username);
                if (item.conflict_count > 0) bits.push(`${item.conflict_count} in conflict`);
                s.textContent = bits.join(' • ');
            } else {
                s.textContent = item.kind;
            }
            meta.appendChild(t);
            meta.appendChild(s);

            const tail = document.createElement('div');
            tail.className = 'tail';
            if (item.meta) {
                // Favorite star (set_favorite, protocol v9) — a real write now,
                // glyph moves only after the native answer. The kind bar counts
                // favorites, so refresh it after every flip.
                const star = document.createElement('button');
                star.type = 'button';
                star.className = 'fav-star';
                const paintStar = (fav: boolean) => {
                    star.textContent = fav ? '★' : '☆';
                    star.title = fav ? 'Remove from favorites' : 'Add to favorites';
                    star.setAttribute('aria-pressed', String(fav));
                };
                paintStar(item.meta.is_favorite === true);
                star.addEventListener('click', async (ev) => {
                    ev.stopPropagation();
                    if (!item.meta) return;
                    star.disabled = true;
                    const resp = await setFavorite(item.item_id, item.meta.is_favorite !== true).catch(() => null);
                    star.disabled = false;
                    if (!resp?.ok || !resp.payload) {
                        setCloudStatus('favorite update failed');
                        return;
                    }
                    item.meta.is_favorite = resp.payload.favorite;
                    paintStar(resp.payload.favorite);
                    const facts = items.filter((live) => !live.deleted).map((live) => ({
                        kind: live.meta?.credential_type ?? live.kind,
                        favorite: live.meta?.is_favorite === true,
                        tags: live.meta?.tags ?? [],
                        hasAttachments: attachedIds.has(live.item_id)
                    }));
                    refreshKindBar(facts);
                    refreshTagBar(facts);
                });
                tail.appendChild(star);
            }
            const host = hostFromMeta(item.meta?.url);
            if (host) tail.appendChild(document.createTextNode(host));

            row.addEventListener('click', () => {
                cloudItemsEl.querySelectorAll('.item.selected').forEach((el) => el.classList.remove('selected'));
                row.classList.add('selected');
                void openVaultDetail(item);
            });

            row.appendChild(glyph);
            row.appendChild(meta);
            row.appendChild(tail);
            frag.appendChild(row);

            if (item.conflict_count > 0) {
                const copies = await conflictCopyViews(views[i], conn.groupKeyHex);
                for (const copy of copies) {
                    const copyRow = document.createElement('div');
                    copyRow.className = 'conflict';

                    const label = document.createElement('span');
                    const bits = [`↳ ${copy.meta?.name ?? copy.op_id}`, `device ${copy.device_id.slice(0, 8)}`];
                    if (copy.deleted) bits.push('tombstone');
                    if (copy.decrypt_error) bits.push(`decrypt failed (${copy.decrypt_error})`);
                    label.textContent = bits.join(' • ');

                    const keepBtn = document.createElement('button');
                    keepBtn.className = 'action secondary';
                    keepBtn.textContent = 'Keep this version';
                    keepBtn.addEventListener('click', async () => {
                        keepBtn.toggleAttribute('disabled', true);
                        setCloudStatus('Resolving conflict via local bridge…');
                        try {
                            const resp = await syncResolveConflict(item.item_id, copy.op_id);
                            if (!resp?.ok) {
                                setCloudStatus(`Resolve failed – ${resp?.error ?? 'unknown error'}`);
                                return;
                            }
                            setCloudStatus('Conflict resolved • refreshing…');
                            await pullAndRender(conn);
                        } finally {
                            keepBtn.toggleAttribute('disabled', false);
                        }
                    });

                    copyRow.appendChild(label);
                    copyRow.appendChild(keepBtn);
                    frag.appendChild(copyRow);
                }
            }
            return frag;
            },
            items.length
        );
        activeListRun = run;
        await run.done;
        if (activeListRun === run) applyVaultFilters();
    }

    // ============ Local vault list (bridge protocol v11, EXT-1P-055) ============
    // The list face that works with no Connect server: metadata rows straight
    // from the bridge (list_items), rendered into the same container with the
    // same row DOM as the cloud face, so the kind/tag/search filters and the
    // detail pane work unchanged (row→item mapping lives in popupLocalList.ts
    // alongside the other pure local-face decisions). Cloud-only bits (conflict
    // copies, decrypt errors) have no local analogue. The status line stays
    // honest: this is local data, never posed as synced.

    async function renderLocalItems(items: ListItem[]) {
        if (!cloudItemsEl) return;
        cloudItemsEl.textContent = '';
        const attachedIds = new Set<string>();
        try {
            const listed = await chrome.runtime.sendMessage({ type: 'persona_list_attachment_items' });
            if (listed?.ok && Array.isArray(listed.payload?.item_ids)) {
                for (const id of listed.payload.item_ids as string[]) attachedIds.add(id);
            }
        } catch {
            // bridge absent: every row filters as attachment-less
        }
        const refreshFacts = () =>
            localRowFacts(items, (item) => attachedIds.has(item.item_id));
        refreshKindBar(refreshFacts());
        refreshTagBar(refreshFacts());

        if (!items.length) {
            const empty = document.createElement('div');
            empty.className = 'empty';
            empty.textContent = 'Vault is empty.';
            cloudItemsEl.appendChild(empty);
            applyVaultFilters();
            return;
        }

        activeListRun?.cancel();
        const run = appendBatches(
            cloudItemsEl,
            async (i) => {
                const row = items[i];
                const frag = document.createDocumentFragment();
                const el = document.createElement('div');
                el.className = 'item';
                el.dataset.action = 'detail';
                el.dataset.kind = row.credential_type;
                el.dataset.favorite = String(row.is_favorite);
                el.dataset.tags = '[]';
                el.dataset.hasAttachments = String(attachedIds.has(row.item_id));

                const glyph = document.createElement('div');
                glyph.className = 'glyph';
                glyph.textContent = KIND_GLYPHS[normalizeKind(row.credential_type)] ?? 'L';

                const meta = document.createElement('div');
                meta.className = 'meta';
                const t = document.createElement('div');
                t.className = 't';
                t.textContent = row.name;
                const s = document.createElement('div');
                s.className = 's';
                s.textContent = localRowSubtitle(row);
                meta.appendChild(t);
                meta.appendChild(s);

                const tail = document.createElement('div');
                tail.className = 'tail';
                const star = document.createElement('button');
                star.type = 'button';
                star.className = 'fav-star';
                const paintStar = (fav: boolean) => {
                    star.textContent = fav ? '★' : '☆';
                    star.title = fav ? 'Remove from favorites' : 'Add to favorites';
                    star.setAttribute('aria-pressed', String(fav));
                };
                paintStar(row.is_favorite);
                star.addEventListener('click', async (ev) => {
                    ev.stopPropagation();
                    star.disabled = true;
                    const resp = await setFavorite(row.item_id, !row.is_favorite).catch(() => null);
                    star.disabled = false;
                    if (!resp?.ok || !resp.payload) {
                        setCloudStatus('favorite update failed');
                        return;
                    }
                    row.is_favorite = resp.payload.favorite;
                    paintStar(resp.payload.favorite);
                    el.dataset.favorite = String(row.is_favorite);
                    refreshKindBar(refreshFacts());
                    refreshTagBar(refreshFacts());
                });
                tail.appendChild(star);
                const host = hostFromMeta(row.url);
                if (host) tail.appendChild(document.createTextNode(host));

                el.addEventListener('click', () => {
                    cloudItemsEl.querySelectorAll('.item.selected').forEach((sel) => sel.classList.remove('selected'));
                    el.classList.add('selected');
                    void openVaultDetail(localRowToCloudItem(row));
                });

                el.appendChild(glyph);
                el.appendChild(meta);
                el.appendChild(tail);
                frag.appendChild(el);
                return frag;
            },
            items.length
        );
        activeListRun = run;
        await run.done;
        if (activeListRun === run) applyVaultFilters();
    }

    /** Local face loader: the no-Connect-server branch of initCloudVault. The
     * search box queries the bridge (EXT-1P-058), so rows beyond the reply cap
     * stay reachable by name/username; a reply that outlived its search round is
     * dropped instead of rendering over the newer list. Errors surface in the
     * status line with lock/pair CTA wording — never a silent empty list. */
    async function loadLocalVault(query = localSearch.query) {
        if (!cloudItemsEl) return;
        const generation = localSearchStart(localSearch, query);
        const resp = await listItems(query || undefined).catch(() => null);
        if (localSearchStale(localSearch, generation)) return;
        localFaceActive = true;
        if (!resp?.ok || !resp.payload) {
            cloudItemsEl.textContent = '';
            const empty = document.createElement('div');
            empty.className = 'empty';
            empty.textContent = localFaceErrorText(resp?.error);
            cloudItemsEl.appendChild(empty);
            setCloudStatus('Local vault unavailable');
            return;
        }
        await renderLocalItems(resp.payload.items);
        setCloudStatus(localFaceStatus(resp.payload.total, resp.payload.truncated));
    }

    async function loadTrash() {
        if (!cloudItemsEl) return;
        showingTrash = true;
        cloudItemsEl.textContent = '';
        const resp = await listDeletedItems().catch(() => null);
        if (!resp?.ok || !resp.payload) {
            const empty = document.createElement('div'); empty.className = 'empty';
            empty.textContent = 'Recycle bin unavailable. Unlock the vault and try again.';
            cloudItemsEl.appendChild(empty); setCloudStatus('Recycle bin unavailable'); return;
        }
        if (!resp.payload.items.length) {
            const empty = document.createElement('div'); empty.className = 'empty'; empty.textContent = 'Recycle bin is empty.';
            cloudItemsEl.appendChild(empty);
        }
        for (const item of resp.payload.items) {
            const row = document.createElement('div'); row.className = 'item';
            const meta = document.createElement('div'); meta.className = 'meta';
            const title = document.createElement('div'); title.className = 't'; title.textContent = item.name;
            const subtitle = document.createElement('div'); subtitle.className = 's';
            subtitle.textContent = `${item.credential_type} · deleted ${new Date(item.deleted_at).toLocaleDateString()} · expires ${new Date(item.expires_at).toLocaleDateString()}`;
            meta.append(title, subtitle);
            const button = document.createElement('button'); button.className = 'action secondary'; button.textContent = 'Restore';
            button.addEventListener('click', async (event) => {
                event.stopPropagation(); button.disabled = true;
                const result = await restoreItem(item.item_id).catch(() => null);
                if (result?.ok && result.payload?.restored) {
                    showingTrash = false;
                    const toggle = document.getElementById('trashToggle');
                    if (toggle) toggle.textContent = 'Recycle bin';
                    await loadLocalVault();
                    setCloudStatus('Credential restored');
                }
                else { button.disabled = false; setCloudStatus('Restore failed or item expired'); }
            });
            row.append(meta, button); cloudItemsEl.appendChild(row);
        }
        setCloudStatus(`${resp.payload.items.length} deleted items`);
    }

    document.getElementById('trashToggle')?.addEventListener('click', () => {
        showingTrash = !showingTrash;
        const toggle = document.getElementById('trashToggle');
        if (toggle) toggle.textContent = showingTrash ? 'Back to vault' : 'Recycle bin';
        if (showingTrash) void loadTrash(); else void loadLocalVault();
    });

    function useCloudList(): void {
        localFaceActive = false;
    }

    function refreshForSearch(q: string): void {
        if (localFaceActive && localSearchDue(localSearch, q)) {
            if (localSearchTimer) clearTimeout(localSearchTimer);
            localSearchTimer = setTimeout(() => {
                localSearchTimer = null;
                if (localSearchDue(localSearch, q)) void loadLocalVault(q);
            }, LOCAL_SEARCH_DEBOUNCE_MS);
        }
    }

    return { vaultSection, applyVaultFilters, refreshKindBar, refreshForSearch, renderCloudItems, loadLocalVault, useCloudList, setCloudStatus };
}
