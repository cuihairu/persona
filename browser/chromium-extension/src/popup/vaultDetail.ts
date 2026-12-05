import { getItemDetail, setFavorite, getTotp } from "../nativeBridge.js";
import { renderDetail, type DetailTarget, type DetailAttachment, type CopyOutcome, type TotpPayload, type CopyRole } from "../popupDetail.js";
import { openAndFill, waitForTabComplete, type TabUpdateApi } from "../popupOpenFill.js";
import { normalizeKind } from "../popupFilter.js";
import { apiKeyPrefill } from "../apiKeyForm.js";
import { sshKeyPrefill } from "../sshKeyForm.js";
import { type CloudListItem } from "../cloudSync.js";
import type { setupSuggestions } from "./suggestions.js";
import type { setupEditItem } from "./editItem.js";
import { setConsoleMode } from "./shell.js";

export function setupVaultDetail(
    { detailPaneEl, getActiveTabOrigin, openEditPane, initCloudVault, setNewItemOpen, hideEditPane }: {
        detailPaneEl: HTMLElement | null;
        getActiveTabOrigin: ReturnType<typeof setupSuggestions>["getActiveTabOrigin"];
        openEditPane: ReturnType<typeof setupEditItem>["openEditPane"];
        initCloudVault: () => Promise<void>;
        setNewItemOpen: (open: boolean) => void;
        hideEditPane: () => void;
    }
) {
    // ---- item detail (right pane) ----

    function originFromMeta(url?: string | null): string | undefined {
        if (!url) return undefined;
        try {
            return new URL(url).origin;
        } catch {
            return undefined;
        }
    }

    function buildVaultTarget(item: CloudListItem): DetailTarget {
        return {
            itemId: item.item_id,
            title: item.meta?.name ?? item.item_id,
            subtitle: item.meta?.username ?? undefined,
            credentialType: item.meta?.credential_type ?? item.kind,
            url: originFromMeta(item.meta?.url),
            source: 'vault'
        };
    }

    async function openVaultDetail(item: CloudListItem) {
        const target = buildVaultTarget(item);
        const active = await getActiveTabOrigin().catch(() => null);
        const kind = (target.credentialType ?? '').toLowerCase();

        // get_item_detail (protocol v9): metadata timestamps for every kind,
        // display fields for cards. A failed fetch degrades gracefully — cards
        // fall back to the copy-only face, the footer just stays hidden.
        const detail = await getItemDetail(item.item_id).catch(() => null);
        if (detail?.ok && detail.payload) {
            const p = detail.payload;
            target.isFavorite = p.is_favorite;
            target.timestamps = {
                createdAt: p.created_at,
                updatedAt: p.updated_at,
                lastUsedAt: p.last_used_at
            };
            if (p.fields?.length) {
                target.fields = p.fields.map((f) => ({
                    id: f.id,
                    label: f.label,
                    value: f.value,
                    fieldType: f.field_type,
                    section: f.section
                }));
            }
            if (p.card) {
                const c = p.card;
                target.card = {
                    cardNumber: c.card_number,
                    cardholderName: c.cardholder_name,
                    expiryDate: c.expiry_date,
                    bankName: c.bank_name,
                    cardType: c.card_type
                };
            }
            if (p.identity) {
                target.identity = p.identity;
            }
            if (p.secure_note) {
                target.secureNote = p.secure_note;
            }
            if (p.api_key) {
                target.apiKey = p.api_key;
            }
            if (p.ssh_key) {
                target.sshKey = p.ssh_key;
            }
        }

        // Attachments (EXT-1P-048): metadata listing is best-effort — a
        // failed or absent listing leaves the pane without the section.
        const listing = await chrome.runtime
            .sendMessage({ type: 'persona_list_attachments', itemId: item.item_id })
            .catch(() => null);
        if (listing?.ok && Array.isArray(listing.payload?.attachments)) {
            target.attachments = listing.payload.attachments;
        }

        // Attachment actions ride every face (files can hang off any kind)
        const attachmentActions: {
            downloadAttachment: (file: DetailAttachment) => void;
            removeAttachment: (file: DetailAttachment) => void;
        } = {
            downloadAttachment: (file) => void downloadAttachmentToDisk(file),
            removeAttachment: (file) => void removeAttachmentById(file.id, item)
        };

        const bucket = normalizeKind(kind);
        if (bucket === 'bank_card') {
            const fill = active ? () => void fillFromDetail(item.item_id, 'card') : undefined;
            // Edit (EXT-1P-052): the six-field card record; prefill from the
            // detail face's card block (cvv absent there by doctrine — the
            // pane's cvv starts blank = keep the stored one).
            const card = target.card;
            const edit = card
                ? () =>
                      openEditPane(item, target, {
                          card: {
                              cardNumber: card.cardNumber ?? '',
                              cardholderName: card.cardholderName ?? '',
                              expiryDate: card.expiryDate ?? '',
                              cvv: '',
                              bankName: card.bankName ?? '',
                              cardType: card.cardType ?? ''
                          }
                      })
                : undefined;
            showDetail(target, {
                fill,
                fillLabel: fill ? 'Fill card on page' : undefined,
                edit,
                ...attachmentActions
            });
            return;
        }
        // identity: display face only — form filling stays out (EXT-1P-047);
        // Edit opens the record face when the payload is loaded (full prefill,
        // every field visible — no concealed values)
        if (bucket === 'identity') {
            const id = target.identity;
            const edit = id
                ? () =>
                      openEditPane(item, target, {
                          identity: {
                              firstName: id.first_name ?? '',
                              lastName: id.last_name ?? '',
                              username: id.username ?? '',
                              email: id.email ?? '',
                              phone: id.phone ?? '',
                              birthday: id.birthday ?? '',
                              address: id.address ?? '',
                              idNumber: id.id_number ?? '',
                              passportNumber: id.passport_number ?? '',
                              driverLicense: id.driver_license ?? '',
                              taxId: id.tax_id ?? '',
                              organization: id.organization ?? '',
                              jobTitle: id.job_title ?? ''
                          }
                      })
                : undefined;
            showDetail(target, { edit, ...attachmentActions });
            return;
        }
        // secure note: nothing to fill on a page; Edit opens the note-mode
        // face when the payload is loaded (no payload → no baseline to diff)
        if (bucket === 'secure_note') {
            const noteBody = target.secureNote?.note;
            const edit =
                noteBody !== undefined ? () => openEditPane(item, target, { noteBody }) : undefined;
            showDetail(target, { edit, ...attachmentActions });
            return;
        }
        // api key: secrets are copy-only — there is no page shape to fill;
        // Edit opens the record face (the detail block carries the full
        // payload, so the prefill is complete)
        if (bucket === 'api_key') {
            const key = target.apiKey;
            const edit = key
                ? () => openEditPane(item, target, { apiKey: apiKeyPrefill(key) })
                : undefined;
            showDetail(target, { edit, ...attachmentActions });
            return;
        }
        // ssh key: no web form to fill — the public key is a copy face only,
        // the private half never leaves the native process (EXT-1P-049);
        // Edit opens the public-material face (edit-only: there is no create
        // face — key material enters through native surfaces, not a paste box)
        if (bucket === 'ssh_key') {
            const sk = target.sshKey;
            const edit = sk
                ? () => openEditPane(item, target, { sshKey: sshKeyPrefill(sk) })
                : undefined;
            showDetail(target, { edit, ...attachmentActions });
            return;
        }

        const fill = active
            ? () => void fillFromDetail(item.item_id, bucket === 'totp' ? 'totp' : 'password')
            : undefined;
        // Edit (EXT-1P-051): wired for the login-ish kinds the edit pane
        // covers; other kinds show no Edit button until their forms land.
        const edit =
            bucket === 'password' || bucket === 'totp' ? () => openEditPane(item, target) : undefined;
        showDetail(target, {
            fill,
            fillLabel: fill ? 'Fill on page' : undefined,
            edit,
            ...attachmentActions
        });
    }

    /** Download one attachment: relay to the native bridge (gesture-gated,
     * size-capped there), then hand the decoded bytes to the browser's
     * download flow via a blob anchor (no extra permission). */
    async function downloadAttachmentToDisk(file: { id: string; filename: string; mime_type?: string }) {
        const response = (await chrome.runtime.sendMessage({
            type: 'persona_download_attachment',
            attachmentId: file.id
        }).catch(() => null)) as { ok?: boolean; error?: string; payload?: { data_b64?: string } } | null;
        const status = document.querySelector('[data-role="status"]') as HTMLElement | null;
        if (!response?.ok || !response.payload?.data_b64) {
            if (status) {
                status.textContent = response?.error ?? 'attachment download failed';
                status.classList.add('err');
            }
            return;
        }
        const bytes = Uint8Array.from(atob(response.payload.data_b64), (c) => c.charCodeAt(0));
        const blob = new Blob([bytes], { type: file.mime_type || 'application/octet-stream' });
        const url = URL.createObjectURL(blob);
        const anchor = document.createElement('a');
        anchor.href = url;
        anchor.download = file.filename;
        document.body.appendChild(anchor);
        anchor.click();
        anchor.remove();
        setTimeout(() => URL.revokeObjectURL(url), 5000);
        if (status) {
            status.textContent = `Downloaded ${file.filename}`;
            status.classList.remove('err');
        }
    }

    /** Delete one attachment (two-click confirmed in the pane), then re-open
     * the detail so the section reflects the native answer. */
    async function removeAttachmentById(attachmentId: string, item: CloudListItem): Promise<boolean> {
        const response = (await chrome.runtime.sendMessage({
            type: 'persona_delete_attachment',
            attachmentId
        }).catch(() => null)) as { ok?: boolean; error?: string } | null;
        if (!response?.ok) {
            const status = document.querySelector('[data-role="status"]') as HTMLElement | null;
            if (status) {
                status.textContent = response?.error ?? 'attachment delete failed';
                status.classList.add('err');
            }
            return false;
        }
        await openVaultDetail(item);
        // The list/chip facts (Documents count, row badges) are pull-time
        // values — refresh them so the deleted attachment stops counting.
        void initCloudVault();
        return true;
    }

    async function fillFromDetail(itemId: string, kind: 'password' | 'totp' | 'card') {
        const active = await getActiveTabOrigin();
        if (!active) return;
        const type =
            kind === 'card'
                ? 'persona_popup_fill_card'
                : kind === 'totp'
                    ? 'persona_popup_fill_totp'
                    : 'persona_popup_fill_password';
        await chrome.tabs.sendMessage(active.tabId, { type, itemId }).catch(() => null);
    }

    async function copyFromDetail(
        origin: string | undefined,
        itemId: string,
        field: CopyRole
    ): Promise<CopyOutcome> {
        if (!origin) return { ok: false, error: 'no known origin for this item' };
        const resp = await chrome.runtime
            .sendMessage({ type: 'persona_copy', origin, itemId, field, userGesture: true })
            .catch(() => null);
        if (!resp?.success) return { ok: false, error: resp?.error ?? 'copy failed' };
        if (!resp?.data?.copied) return { ok: false, error: 'native side refused the copy' };
        return { ok: true, clearAfterSeconds: resp?.data?.clear_after_seconds };
    }

    async function loadTotpFor(origin: string | undefined, itemId: string): Promise<TotpPayload | { error: string }> {
        if (!origin) return { error: 'no known origin for this item' };
        const resp = await getTotp(origin, itemId, true).catch(() => null);
        if (!resp?.ok) return { error: resp?.error ?? 'bridge unavailable' };
        const payload = resp.payload as { code?: string; remaining_seconds?: number; period?: number } | undefined;
        if (!payload?.code) return { error: 'no 2FA secret stored for this item' };
        return {
            code: payload.code,
            remainingSeconds: payload.remaining_seconds ?? 30,
            period: payload.period ?? 30
        };
    }

    // Open & Fill tab APIs (chrome surface bound once at module scope)
    const TAB_LOAD_TIMEOUT_MS = 15000;

    const tabUpdateApi: TabUpdateApi = {
        addUpdateListener: (cb) => chrome.tabs.onUpdated.addListener(cb),
        removeUpdateListener: (cb) => chrome.tabs.onUpdated.removeListener(cb)
    };

    function showDetail(
        target: DetailTarget,
        opts?: {
            fill?: () => void;
            fillLabel?: string;
            edit?: () => void;
            downloadAttachment?: (attachment: DetailAttachment) => void;
            removeAttachment?: (attachment: DetailAttachment) => void;
        }
    ) {
        if (!detailPaneEl) return;
        renderDetail(detailPaneEl, target, {
            copyField: (field) => copyFromDetail(target.url, target.itemId, field),
            loadTotp: () => loadTotpFor(target.url, target.itemId),
            fill: opts?.fill,
            fillLabel: opts?.fillLabel,
            edit: opts?.edit,
            downloadAttachment: opts?.downloadAttachment,
            removeAttachment: opts?.removeAttachment,
            openAndFill: target.url
                ? () => {
                      // Open & Fill rides the context-menu relay: new active
                      // tab → wait for load → persona_popup_fill_* to that
                      // tab's content script. The popup usually closes at
                      // active:true; page-side feedback is the content
                      // script's own notification.
                      void openAndFill(
                          { url: target.url, itemId: target.itemId, credentialType: target.credentialType },
                          {
                              createTab: (url) => chrome.tabs.create({ url, active: true }),
                              waitForTabComplete: (tabId) =>
                                  waitForTabComplete(tabId, TAB_LOAD_TIMEOUT_MS, tabUpdateApi),
                              sendMessage: (tabId, message) => chrome.tabs.sendMessage(tabId, message)
                          }
                      ).catch((e) => console.error('[popup] open & fill failed:', e));
                  }
                : undefined,
            toggleFavorite:
                target.isFavorite !== undefined
                    ? async () => {
                          const resp = await setFavorite(target.itemId, target.isFavorite !== true).catch(() => null);
                          if (!resp?.ok || !resp.payload) return null;
                          target.isFavorite = resp.payload.favorite;
                          return resp.payload.favorite;
                      }
                    : undefined
        });
        setConsoleMode(false);
        // picking an item leaves the form — the right-pane views are exclusive
        setNewItemOpen(false);
        hideEditPane();
    }

    return { openVaultDetail, showDetail };
}
