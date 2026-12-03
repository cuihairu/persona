# Same-Vault Cross-Process Session Contract

> **English** | [中文](/zh/design/session-contract)

One-line framing: this document is the **ruling document** for Phase 1 of the
[Cross-Process Session & Authorization Center](./session-center) — it answers four
questions left open until now: who holds key material, where restricted actions execute,
what exactly the shared layer shares, and whether desktop exit counts as locking.
Every ruling here is normative: `V1-SESSION-003/004/005` (core implementation) and
`V1-SESSION-010/011/012` (CLI / Bridge / SSH Agent wiring) are accepted against this text.

**Scope**: the five entries to the same vault file — desktop, CLI, Bridge (NMH host),
embedded SSH Agent, and the Connect listener. **Out of scope**: no new process, no C/S,
no cross-process transfer of key material (per the [LOCAL_SERVICE](https://github.com/cuihairu/persona/blob/main/docs/LOCAL_SERVICE.md)
no-daemon stance and session-center's explicit non-goals).

## Ruling 1: Key custody — acquired and held per process, never transferred

| Entry           | Key material source                                           | Holding form                                                                                         |
| --------------- | ------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------- |
| Desktop         | user-entered master password / biometrics                     | in-process memory (from unlock to lock)                                                              |
| CLI             | `PERSONA_MASTER_PASSWORD` env at start, or interactive prompt | in-process memory; one-shot processes acquire-and-drop, long-lived ones (agent mode) hold until lock |
| Bridge NMH host | injected env inherited from the Chrome spawn                  | each per-message child process holds its own copy in memory                                          |
| SSH Agent       | its own `authenticate` (env / prompt)                         | in-process memory                                                                                    |
| Connect         | none (reuses the host process, embedded in desktop)           | —                                                                                                    |

**Ruling**: key material exists **only in the memory of the process that acquired it**;
no process may hand key material to another. The only thing shared cross-process is session
metadata (Ruling 3). This is an architectural invariant, not a temporary compromise — a second
copy of key material means a second unlock state, and lock semantics can never converge again.
Today's CLI / Bridge env injection **conforms** to this ruling (env is one form of "acquiring
your own"); a desktop unlock **does not** unlock the CLI — that would require transferring key
material, which this ruling forbids.

**Corollary (the basis for the revised A1)**: a desktop unlock is _coordinative_, not
_capability-granting_, toward the CLI — it cannot turn the CLI from "has no key" into
"has a key"; it can only decide "may processes that still hold keys use them now".

## Ruling 2: Where restricted actions execute — everywhere locally in Phase 1

In Phase 1 every protected action (read / write / sign / reveal) **executes locally in the
process holding the key material**, gated per request by the shared session ruling plus the
`ensure_authorized` gate (the [Principal & Action](./principal-action) system). There is no
"CLI asks the desktop to decrypt for it" path — that belongs to the Phase 2 desktop-hub
delegation (socket + grant + `authz::authorize`), whose activation criteria are unchanged:
Phase 1 proven stable, and "multiple clients need key material simultaneously" confirmed as a
real need. This document does not pre-spend Phase 2.

## Ruling 3: The shared layer is one session-metadata row, re-read per request

New `vault_sessions` table (one row per vault; migration and implementation owned by
`V1-SESSION-003`):

```sql
CREATE TABLE vault_sessions (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  unlock_epoch INTEGER NOT NULL DEFAULT 0,  -- +1 on every state transition (unlock, active→locked); re-lock while locked does not bump
  locked INTEGER NOT NULL DEFAULT 1,        -- 0=active 1=locked
  armed_at TEXT,                            -- latest arming instant (RFC3339, anchor for the absolute deadline)
  absolute_timeout_secs INTEGER NOT NULL DEFAULT 3600, -- absolute cap copied from settings at arm time
  identity_id TEXT,                         -- observable copy of the active identity (semantics owned by 002/006)
  armed_by TEXT,                            -- desktop|cli|bridge|agent
  updated_at TEXT NOT NULL
);
```

**Division of labor (this resolves the "two timers" root cause)**:

- **Local**: the in-process idle short window (`is_unlocked()`'s `auto_lock_timeout`) governs
  only this process's UX; activity timestamps are **not written to the shared row** — one
  process's activity must not extend another idle process's life; that is the safer direction.
- **Shared**: `locked`, `unlock_epoch`, the absolute deadline from
  `armed_at + absolute_timeout_secs`, and `identity_id`. Locking and the absolute deadline bind
  **all processes** immediately; the absolute deadline is evaluated locally against each
  process's own clock (if the armer vanished, every remaining process expires on time by
  itself — the armer does not need to stay alive).
- **Reading**: every cross-process-consistent decision re-reads this row per request (reusing
  the no-cache-window pattern Connect tokens already prove); no file watching.
- **Writing**: unlock = `epoch+1, locked=0, armed_at=now, absolute_timeout_secs=settings,
armed_by=self`; lock = `epoch+1, locked=1` (bumps only on the active→locked transition;
  re-locking while already locked is an idempotent no-op, see `V1-SESSION-004`).
  Concurrent unlock/lock are last-writer-wins and benign — each process holds its own key;
  they do not conflict.
- **Authoritative source**: the persistent authority for the active identity remains
  `workspaces.active_identity_id`; `vault_sessions.identity_id` is a session-level snapshot
  maintained **within the same transaction** by the service-layer switch, existing only so a
  per-request single-row read suffices — both fields are written only by the service layer,
  so there is no drift path (`V1-SESSION-006` implements this).

**Validity predicate (one predicate for every entry; `V1-SESSION-005`'s "same config, same
result")**:

```
session_active = (locked == 0)
              AND (now − armed_at) < absolute_timeout_secs
              AND local short window not expired
```

The local short window only affects the evaluating process itself; the first two terms come
from the shared row.

## Ruling 4: Desktop exit ≠ lock

Desktop process death (normal quit or crash) **does not write a lock row**: it simply ceases
to exist. Per Ruling 3 every process keeps judging for itself — a process still holding its
own lawfully acquired key material keeps working while the shared row is unlocked and the
absolute deadline has not passed, and expires on time otherwise. Rationale: keys were never
shared, so the armer's disappearance is not a security event; promoting "exit" into "lock"
only manufactures fake security. The safety net is the absolute deadline: any single arming
lives at most `absolute_timeout_secs`, regardless of the armer's fate. Desktop exit also
removes the Connect listener and the passkey-approval socket: Connect requests get connection
refused (already true today) and approval requests fail closed (semantics kept by
`V1-SESSION-013/014`).

## Ruling 5: the Connect data plane does not follow the active identity

`active_identity_id` carries the desktop/CLI "current working persona" semantics (in the
Ruling 3 shared row it is merely a service-written observable snapshot); a Connect token's
authorization boundary is **its own scope, fixed at creation** (identities/item_types/verbs).
It is fully decoupled from the shared row's active identity. Switching the desktop persona
has **zero effect** on what an existing token can read — it neither widens nor narrows the
read surface, and the token never silently "follows" the new persona (A3 ruling: document
"does not follow"; silent inconsistency is not allowed). The `principal` column
(migration 019) is a stored binding only and does not participate in data-plane decisions.
Enforcement test:
`core::service::tests::connect::connect_read_scope_is_independent_of_active_identity`
— an x-only token still reads exactly x's items after the active identity switches to
another persona, and has no path to fetch y's item by id. The switch goes through the
production entry (`PersonaService::set_active_identity`; `V1-SESSION-009`), and the test
asserts both surfaces actually moved so "no effect on Connect" cannot pass vacuously.

## Behavior matrix (normative)

"Own source" means the process still holds lawful key material per Ruling 1. Cells are
evaluated per request against the validity predicate in Ruling 3.

| Entry ↓ / Event →             | After desktop unlock                                                                                                         | After desktop (or any) lock                                                                                                      | After desktop exit                                                           | After own short window expires                                                |
| ----------------------------- | ---------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------- | ----------------------------------------------------------------------------- |
| CLI (with env source)         | unchanged; if its local window expired it silently re-arms per Ruling 3 (**no re-prompt**) provided the shared row is active | next protected request **refused** `vault_locked`, **even though env is still present** (the lock ruling follows the shared row) | unchanged (shared row unlocked → keeps working; absolute deadline backstops) | shared row active → silent re-arm; locked → refuse                            |
| CLI (no source, interactive)  | **stays locked** (desktop unlock transfers no keys); next request prompts as usual                                           | next request refused `vault_locked`                                                                                              | unchanged                                                                    | prompts for the password (same as today)                                      |
| Bridge NMH host               | unchanged (per-message children re-read the row each request)                                                                | next message refused `vault_locked`; extension face shows the locked CTA honestly                                                | unchanged (Chrome and the registered host are unaffected by desktop exit)    | children are short-lived and usually expire first; logic same as CLI-with-env |
| SSH Agent                     | unchanged; after its local window expires, same silent re-arm rule as CLI                                                    | next signing request refused (A2)                                                                                                | unchanged; expires on time                                                   | same as CLI with env                                                          |
| Connect (embedded in desktop) | unchanged (token auth already re-reads per request)                                                                          | keeps returning 503 (existing)                                                                                                   | connection refused (process gone)                                            | —                                                                             |

**Desktop itself**: locking clears the key context, session handle, stops monitoring, and
detaches sync capture (`V1-SESSION-004` moves all of this into `PersonaService::lock()`;
the desktop wrapper stops compensating); unlocking advances the shared row.

## Revised A1 / A2 text

Basis for revision: the [product completion audit](https://github.com/cuihairu/persona/blob/main/docs/review/2026-12-02-product-completion-audit.md),
line 33 — "implementing the no-re-entry that A1 requires also requires deciding which process
holds the key… **or updating that acceptance clause**". This document does both: settle custody
and update the clauses.

Two honest sentences to preempt reviewer misreadings. First, for long-lived env-holding
processes the local idle window **is no longer a security boundary** (the env sits in the
process environment regardless; silent re-arm merely aligns long-lived processes with the
existing one-shot CLI semantics) — its remaining value is clearing state and making the
`vault_locked` face appear. Second, any lawful re-arm refreshes the absolute deadline — a
process with a persistent source could always re-unlock indefinitely anyway; the absolute cap
genuinely constrains sessions **without** a persistent source (interactively unlocked desktop
or CLI).

**A1 (revised)**: a desktop unlock advances the shared session (epoch + armed_at + absolute
deadline). A process holding its own lawful source silently re-arms after its local short
window expires, **without re-entering the master password**, provided the shared row is still
active; a process without a source **stays locked** — desktop unlock transfers no key material.
The original wording "the CLI's next request succeeds without re-entering the master password"
holds only in the "CLI has an env source" branch and is no longer an unconditional promise.

**A2 (revised, stronger than the original)**: after any process locks, every process's next
protected request returns `vault_locked` — **including processes that still hold an env source**
(this is the new enforcement this contract adds: today env-holding processes ignore locks that
happened elsewhere); the desktop-embedded Connect keeps returning 503 (existing regression
item); repeated locking is safe (idempotent); re-unlocking requires advancing the epoch again.

**Where it executes** (`V1-SESSION-010`, CLI side landed): the read side is one service-layer
predicate, `PersonaService::ensure_shared_session_unlocked` — it re-reads the shared row per
request, refuses `locked = 1`, and lets this process judge its own absolute deadline. The
migration 023 seed row (locked, `unlock_epoch = 0`, no `armed_at`) is the pre-session bootstrap
state, not "a lock someone set", so the gate lets it through; only an armed row that a host later
locked — or let run past its absolute deadline — is refused. The error says "armed by" rather
than "locked by", because the row records the **armer**, not whoever locked it. The write side
lives in the converged unlock entries: `authenticate_user` / `authenticate_with_master_key` arm
the shared row on success, tagged with the host the caller declared via `set_session_armer`
(`desktop` / `cli` / …), so every host arms — not only the desktop. The CLI's gate sits in
`new_service`, the head of every protected command and ahead of reading any password source, so
A2's "even though env still holds it" is structural. Acceptance tests:
`cli::commands::list::tests::list_refuses_a_locked_vault_even_with_env_and_releases_on_unlock`
and `core::service::tests::session::shared_session_gate_refuses_lock_and_deadline_and_releases_on_advance`.

**The Bridge side** (`V1-SESSION-011`): the bridge host spawns short-lived children per
message, and every vault-touching message converges on `open_unlocked_service` — whose
`new_service` already carries the gate, so a lock refuses before any password source is
read. `get_suggestions` reads repos directly (titles and usernames are still vault
output) and rides the same gate. Bridge children declare `set_session_armer("bridge")`
so `armed_by` stays truthful. `status` is a face that _reports_ the shared row's state,
not a protected request — it is built with the ungated constructor
(`new_service_base`) and treats the gate's verdict as the answer: a lock set by any
host surfaces as `locked: true` (the extension's locked CTA reads this face), and a
status poll never authenticates past that lock, because the converged entry would arm
the row and silently unlock the vault; only an active row lets the env-auth path run
(success arms the row tagged `bridge`). Acceptance test:
`cli::commands::bridge::tests::lock::bridge_faces_follow_the_shared_session_contract`
(active row: status authenticates and arms tagged `bridge` → a desktop host locks →
status answers `locked: true` honestly while the row stays locked under the desktop's
tag → `get_suggestions` / `request_fill` refuse although env still holds the password
→ a host holding the master password unlocks → all three faces reopen).

**The SSH Agent side** (`V1-SESSION-012`): the agent authenticates through the converged
entry at key load (arming the shared row, declaring `agent`) and then holds the keys in
memory — so the enforcement point is **per signing request**: `sign_response` calls
`ensure_shared_session_unlocked_on` through the connection captured at key load (the
shared row is re-read per sign, never cached), and a lock set by any host refuses the
next signature as an SSH_AGENT_FAILURE packet (A2) without consuming the in-memory key.
Once a host holding the master password unlocks again, signing resumes with the same
keys — no reload. No audit connection means the test-key path (no vault behind it) —
the same pass-through as a legacy vault without the table. The predicate is exposed in
its bare-connection form, `PersonaService::ensure_shared_session_unlocked_on(&Database)`
(the service method delegates to it). Acceptance test:
`agents/ssh-agent/src/tests/sign.rs::sign_refused_after_another_host_locks_and_released_on_unlock`.

## Mapping to tickets

| Contract clause                                                                   | Implementing ticket                                                      | Acceptance anchor                                                                                                                                         |
| --------------------------------------------------------------------------------- | ------------------------------------------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Ruling 3 (table + epoch + per-request re-read)                                    | `V1-SESSION-003`                                                         | old DB migrates, two connections observe advancement, state store holds session metadata only                                                             |
| Lock finalization (clear context / stop monitoring / detach capture / idempotent) | `V1-SESSION-004`                                                         | one lock clears everything, repeat calls safe                                                                                                             |
| Unified predicate and timeout source (incl. the "never" tier)                     | `V1-SESSION-005`                                                         | same config, same result                                                                                                                                  |
| identity_id semantics / does Connect follow                                       | `V1-SESSION-002` (decided, see Ruling 5); `V1-SESSION-009` (enforcement) | written down + enforcement test `connect_read_scope_is_independent_of_active_identity`                                                                    |
| CLI / Bridge / Agent enforce this contract                                        | `V1-SESSION-010/011/012`                                                 | next protected request returns the contracted A1/A2 result (CLI, Bridge, and SSH Agent all enforced — see the three "where it executes" paragraphs above) |
| Approval primitive merge and desktop approval                                     | `V1-SESSION-013/014`                                                     | A5/S16                                                                                                                                                    |

## Explicit non-goals and open points

- **Non-goals**: new daemon, C/S, cross-process key transfer, SQLite file watching (session
  center's non-goals inherited in full).
- **Decided (former open point, owned by `V1-SESSION-002`, see Ruling 5)**: the Connect data
  plane does **not** follow `identity_id` — a token's boundary is its own creation-time scope,
  and persona switching has zero effect on existing tokens (S15 silent inconsistency ruled out).
- **Open point (Phase 2, condition-triggered)**: desktop-hub delegated execution; activation
  criteria in Ruling 2.
