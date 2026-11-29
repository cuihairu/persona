# Two-step login site walkthrough (EXT-1P-050)

Regression acceptance surface for the multi-step login engine
(`loginSteps.ts`) and the save/update detection path
(`saveDetect.ts` / `pendingSave.ts`). This document defines the sites,
the flows, and the pass criteria for a manual (real-browser) walkthrough
round. It is not an automation spec — the engine's pure logic is already
pinned by jest (`loginSteps.test.ts`, `saveDetect.test.ts`,
`pendingSave.test.ts`); what a walkthrough adds is the real-site layer:
real DOM, real navigation between steps, real suggestion state.

## 1. Engine rules the walkthrough verifies

`planLoginStep` decides per frame, per trigger:

| Trigger | Password field present | Identity field announced                                       | Suggestion resolvable   | Action                                          |
| ------- | ---------------------- | -------------------------------------------------------------- | ----------------------- | ----------------------------------------------- |
| load    | yes                    | —                                                              | yes                     | `credentials` (one-shot username+password fill) |
| load    | no                     | `autocomplete="username"/"email"` or scanner `username` bucket | yes                     | `username` (step-1 fill)                        |
| load    | no                     | bare `type=email` (not announced)                              | yes                     | `wait` (newsletter-signup ambiguity)            |
| focus   | no                     | any scanner-recognized identity field, focused                 | yes                     | `username`                                      |
| any     | —                      | field already has a value                                      | —                       | `wait` (never overwrite)                        |
| any     | —                      | —                                                              | no (0 or ≥2 candidates) | `wait` (never guess)                            |

Safety invariants that must hold at every site:

1. A username is never typed into a field the scanner did not classify as
   an identity field.
2. A pre-filled username is never overwritten.
3. With several saved accounts for one origin, nothing auto-fills at load.
4. OTP / SMS-code inputs (numeric, maxLength 4–10 or 6×1-digit groups)
   are never filled with secret material — `isLikelyTotp` classifies them
   out and persona stores no SMS codes anyway.

## 2. Site matrix

Three sites, chosen to cover the three step-1 shapes the engine
distinguishes:

- **GitHub** — announced identity field (`autocomplete="username"`)
  → the load-time `username` branch must fire.
- **Google** — bare `type=email` without an announcing autocomplete
  → the conservative `wait` branch must hold at load; fill only after
  the user focuses the field.
- **Two-step bank-class site** (any site of the shape
  username → password → optional second-factor code entry; a real bank
  or a close stand-in such as an identity-portal login) — verifies that
  OTP-shaped inputs stay untouched and that save/update do not fire on
  the intermediate step.

## 3. Flows and pass criteria

Each site runs three flows. Record one row per site × flow in §5.

### 3.1 Fill (existing account, single saved item)

1. Prerequisite: exactly one credential saved for the origin; vault
   unlocked; bridge connected.
2. Open the login page (step 1) fresh.
3. Pass criteria:
   - GitHub: username fills at load without user click; step 2 password
     page auto-fills username+password on load (`credentials`).
   - Google: email field stays empty at load (no typing into a bare
     `type=email`); focusing it fills the username; password step fills
     username+password.
   - Bank-class: step 1 username behavior matches the announced/bare
     shape of its field; step 2 fills username+password; any OTP /
     second-factor input remains empty through the whole flow.
4. Failure signatures to note: username typed into a search/newsletter
   box; double fill racing between load and focus; step-2 page losing
   the suggestion (fresh-document path broken).

### 3.2 Save (first login)

1. Prerequisite: remove the origin's saved item first (fresh vault for
   that origin).
2. Log in manually through both steps — do not use fill, so the site's
   real submit path is exercised.
3. Pass criteria: after the post-login document settles, persona offers
   a save prompt carrying the correct username (the one actually used,
   not a placeholder from an intermediate step); accepting it stores a
   working credential; declining it stores nothing; a second login with
   the same values does not re-prompt (same-proposal dedup,
   `isSameProposal`).
4. The two-minute pending-save TTL (`PENDING_SAVE_TTL_MS`) applies:
   submitting step 1 then loitering on step 2 past two minutes must not
   produce a stale prompt later.

### 3.3 Update (password change)

1. Prerequisite: the origin's credential is saved with the old password.
2. Change the password through the site's own change-password flow
   (old → new), then sign out and sign in with the new password.
3. Pass criteria: persona proposes an update (not a second item); the
   stored username is preserved; after accepting, the next fill uses
   the new password; rejecting the update leaves the stored credential
   untouched.

## 4. Round method

- Desktop real-link walkthrough (Xvfb double-instance pipeline, CDP
  driving) or a real desktop session — either is acceptable as long as
  the daemon, bridge, and extension are the versions under review.
- The extension build under test must be loaded unpacked from the
  review commit; record the commit hash in §5.
- Bank-class stand-ins change over time: keep the chosen site (and any
  account setup needed) in the round notes, not in this document.
- One round = the full matrix (3 sites × 3 flows). A round passes when
  every pass criterion holds with no failure signature observed.

## 5. Round log

| Date | Commit | GitHub fill/save/update | Google fill/save/update | Bank-class fill/save/update | Notes                  |
| ---- | ------ | ----------------------- | ----------------------- | --------------------------- | ---------------------- |
| —    | —      | —                       | —                       | —                           | no round completed yet |
