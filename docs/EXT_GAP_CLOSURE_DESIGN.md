# Extension Gap Closure Design

Status: design approved for implementation (2026-12-02). Covers the three gaps surfaced by the
T4 bridge re-verify (see `todo.md` EXT-1P-053 progress note and `~/.fleetd/shots/t4/` evidence):

| Part | Gap                                                                                                             | Ticket     |
| ---- | --------------------------------------------------------------------------------------------------------------- | ---------- |
| 1    | Popup vault list only exists behind a Connect server — `get_item_detail` unreachable without one                | EXT-1P-055 |
| 2    | `save_credential` origin gate rejects / misparses non-http(s) origins; save bar can appear where it cannot save | EXT-1P-056 |
| 3    | NMH `allowed_origins` pins one extension ID; CRX installs get a different ID and the bridge refuses them        | EXT-1P-054 |

All three share one theme: **the extension must work standalone — no Connect server, no special
deployment knowledge — end to end.**

---

## Part 1 — Popup local vault list (bridge `list_items`, protocol v11) — EXT-1P-055

### Root cause

The popup's vault list is built exclusively from the cloud-sync data plane
(`popup.ts` `pullAndRender` → `pullCloudOps` → `buildItemViews` → `decryptItemViews`), which needs
`sync_connect` to hand out `server_url` + token + group key — i.e. a running Connect server.
The bridge protocol (v10, 34 capabilities) has **no vault listing command**: `get_suggestions` is
origin-scoped, `find_for_save` is save-scoped, `list_attachments` is per-item. Consequence: on a
server-less machine (exactly the T4 imac environment) the list area has nothing to render, so
`get_item_detail` — which exists and works since v9 — is unreachable from the popup. The T4 log
records this honestly as "get_item_detail hangs on the cloud sync list".

### Options considered

- **A. New bridge command `list_items`** (chosen). The bridge already reads the local vault for
  `get_suggestions` / `get_item_detail` / `update_item`; a metadata-only listing is the same trust
  class. One new command, protocol v11.
- **B. Reuse `get_suggestions` with a wildcard origin** — rejected: its semantics are origin-matching
  (TLD+1 binding scores); a "list everything" call would be a semantic abuse and would keep working
  incorrectly as matching evolves.
- **C. Render from the local ciphertext cache** (`chrome.storage.local` cloud cache) — rejected:
  only exists after a successful sync ever ran; server-less-first machines never have it.

### Design

**Bridge side (`cli/src/commands/bridge/`)**

- New command `list_items`, protocol **v11** (hello `protocol_version` 10 → 11, `capabilities`
  gains `list_items`, version table gains the v11 row).
- Request payload: `query?: string` (case-insensitive substring over name + username; omitted =
  all), no `user_gesture` — session-authenticated read-only metadata, same gate class as
  `get_suggestions` (HMAC session required; locked vault returns the `locked:` error class).
- Scoping: active identity only (same rule as `get_suggestions`); `find_all` falls back to
  everything only when no identity is active, mirroring `find_credentials_for_save`.
- Reply payload (metadata only — no password/TOTP/secret material, ever):

```json
{
  "items": [
    {
      "item_id": "uuid",
      "name": "GitHub",
      "credential_type": "password",
      "username_hint": "octo@example.com",
      "url": "https://github.com",
      "is_favorite": false,
      "has_totp": false,
      "updated_at": "2026-12-02T04:00:00Z"
    }
  ],
  "total": 123,
  "truncated": false
}
```

- Size: Chrome native messaging caps host→Chrome messages at 1 MB. Metadata rows are ~200 B, so
  the uncapped reply is safe to roughly 4k items. v11 ships a defensive cap: the host stops at
  500 items and sets `truncated: true` (with `total` reporting the full count); `query` is the
  intended large-vault navigation. Pagination is explicitly deferred until a real vault hits the cap.
- Audit: `bridge_list_items` event, metadata-class (no secret exposure), consistent with
  `get_suggestions` logging.

**Extension side**

- `nativeBridge.ts`: `listItems(query?)` + `ListItem` interface (protocol comment: v11).
- `popup.ts`: list source becomes conditional — when `loadCloudConn()` yields a connection the
  current pull/render path runs unchanged; when it does not, the new local face
  (`renderLocalItems`) fills the same list area from `list_items`. Both faces feed the existing
  `showDetail` (detail pane already rides `get_item_detail`, which works against the local vault
  regardless of list source). Cloud status line stays honest: local face says
  `Local vault • N items` (never poses as synced data).
- Search box: existing popup search filters the rendered list client-side as today; with the local
  face it additionally re-queries `list_items(query)` when the client-side filter empties against a
  truncated list (edge case, best-effort).

**Protocol v11 checklist** (the pins are scattered — this has bitten before):

1. `docs/BRIDGE_PROTOCOL.md` + `.zh.md`: hello example version, capabilities array, §command
   reference, version compatibility table.
2. Rust pins: grep `protocol_version` across `cli/src/commands/bridge/` (pairing + passkey hold
   literal pins) — all move together.
3. Extension `nativeBridge.ts` hello `protocol_version: 10` → `11`.
4. Full `tests/` sweep for literal version pins (grep, do not trust memory).
5. Gates: bridge test suite, extension typecheck + jest, `cargo clippy --workspace --all-targets
--all-features -- -D warnings`, fmt (root + desktop/src-tauri separately).

### Acceptance

- Server-less environment (imac `t4-vault`, seeded, no Connect server): popup shows the local list,
  clicking an item renders the detail pane via `get_item_detail` — the exact face that hung in T4.
- With a server configured, the cloud face behaves exactly as before (no regression).
- Locked vault: list area shows the lock CTA, no error spam.
- Bridge tests cover: happy path, `query` filter, identity scoping, truncation flag, locked
  rejection, empty vault.

---

## Part 2 — save_credential origin policy & save-bar gating — EXT-1P-056

### Root cause

Two layers, both hit in T4:

1. **Host gate** (`cli/src/commands/bridge/status.rs` `origin_to_host`): `Url::parse(origin)` then
   `host_str()`. Behavior by scheme:

   | Origin                        | Result                                                                                 |
   | ----------------------------- | -------------------------------------------------------------------------------------- |
   | `https://github.com`          | ok — the real path                                                                     |
   | `http://example.com`          | ok (host parses; insecure-transport flagging is Watchtower's job, not the save gate's) |
   | `about:blank`                 | parses, `host_str()` = None → raw `invalid_origin` error                               |
   | `chrome-extension://<id>/...` | host = the extension ID — nonsense attribution                                         |
   | `chrome://settings`           | host = `settings` — **silently wrong binding**                                         |

2. **Content-script offer**: the save bar offer is not scheme-gated at proposal time, so the bar
   can render on pages (about:blank iframes — the exact T4 scenario) where a save can never
   succeed. The user sees a Save button that can only produce an error.

The real-user path (login form on an https page → save bar → `saveCredential`) is fully wired
(`saveDetect.ts` → `content/saveBar.ts` → background `takePendingSave` → bridge `save_credential`)
and unit-tested; what is missing is policy for contexts without a site origin, plus an end-to-end
proof on a real site.

### Design

- **Offer-side gate (primary fix)**: `saveDetect.ts` raises a `SaveProposal` only when the frame's
  `location.origin` is `http:` or `https:`. Non-http(s) frames get no save bar — nothing to click,
  nothing to reject. This matches 1Password behavior and deletes the confusing T4 artifact class.
- **Host-side precision**: `origin_to_host` gains an explicit scheme allow-list (http/https only);
  other schemes return a new distinct error `unsupported_origin: <scheme>` instead of the raw
  `invalid_origin` or, worse, silent misparses (`chrome://settings` case). Applied on the
  `save_credential` + `find_for_save` paths. Fill/suggest paths keep their existing gates.
- **No unattributed saves**: saving with no site binding stays refused by design — attribution is
  the security property that makes `find_for_save`/`request_fill` trustworthy. Users who want to
  store a credential with no site context use the popup's new-item form (`create_item`, protocol
  v10), which already exists.
- Audit line records the refused scheme (`bridge_save_credential` + `unsupported_origin`), so the
  T4-style confusion is diagnosable from logs.

### Acceptance

- Jest: save bar not offered on `about:blank`/`chrome-extension://` frames; offered on https frames.
- Bridge tests: `unsupported_origin` for each non-http(s) scheme; `chrome://settings` no longer
  produces a `settings` host binding anywhere.
- E2E (the honest close-out of the T4 gap): a real https login page → submit → save bar appears →
  Save → item exists in the vault (CLI cross-check) — on imac, same environment as T4.

---

## Part 3 — NMH `allowed_origins` multi-ID — EXT-1P-054

### Root cause

The extension's identity depends on how it was installed: a CRX signed with
`packaging/extension/persona-crx.pem` is pinned to ID `ihbknafdcphgaliaejkicmhpacbnkiio`, while a
developer/CI unpacked load derives a path-hash ID (imac: `nnemicmpigkgcijocffhifgeeofbaejn`).
Both install scripts (`scripts/native-messaging/install-native-host.sh` / `.ps1`) build
`allowed_origins` from exactly one user-supplied ID. A real user who drags the released CRX in gets
the pinned ID, the NMH manifest only trusts the ID they happened to pass (deployment docs were
written from the unpacked install), and Chrome refuses native messaging before any pairing UI can
run — the failure is a silent dead bridge.

### Options considered

- **A. Multi-ID `allowed_origins` + pinned CRX ID always included** (chosen). The scripts accept a
  comma-separated ID list and always add the CRX-pinned ID. Covers both install shapes with one
  manifest; zero runtime cost; no dev-flow breakage.
- **B. CRX-only installs (force the pinned ID everywhere)** — rejected: unpacked loading is the
  dev/verification workflow (T4/T5 rely on it); forcing CRX would break it and Windows-store-style
  sideloading paths.
- **C. Derive allowed_origins dynamically at bridge start** — impossible: the manifest is static
  JSON consumed by Chrome before the host ever runs.

### Design

- `install-native-host.sh`: `$1` accepts comma/space-separated IDs; the manifest's
  `allowed_origins` is the union of the user IDs and the constant
  `PERSONA_CRX_EXTENSION_ID=ihbknafdcphgaliaejkicmhpacbnkiio`, deduplicated; each entry validated
  against the 32-char `[a-p]` ID shape before install.
- `install-native-host.ps1`: same semantics on `-ExtensionId` (parameter name unchanged — existing
  invocations keep working).
- `docs/BRIDGE_PROTOCOL.md` + `.zh.md` NMH sections: examples show both entries, one line
  explaining the two ID sources (CRX-pinned vs unpacked path-hash).
- Security note: widening `allowed_origins` adds exactly two trust anchors — our own CRX-pinned ID
  (only holders of the private pem can ship that ID) and the operator-supplied IDs. No wildcard.

### Acceptance

- Script smoke: generated manifest is valid JSON containing both origins (both scripts).
- imac re-run: install with the unpacked ID → manifest lists the CRX ID too; CRX install pairs.
- Docs updated in both languages.

---

## Sequencing

1. **EXT-1P-054** lands first (small, deployment-blocking for real users, no protocol surface).
2. **EXT-1P-056** next (policy + gates, no protocol bump).
3. **EXT-1P-055** last (protocol v11 — largest blast radius; the pin sweep is the risk).

Each part is independently shippable and independently verifiable on the imac T4 environment.
