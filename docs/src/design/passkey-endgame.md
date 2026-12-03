# Passkey Endgame (destination authentication factor)

> **English** | [中文](/zh/design/passkey-endgame)

One-line framing: persona's second-device approvals converge on **WebAuthn passkeys** —
the phone becomes a roaming authenticator whose assertions are structurally
anti-phishing. Number matching is the transition form that ships today; passkeys are
where it ends.

## Why number matching is not the destination

[Number matching](./number-matching) stops push-fatigue mis-approval by forcing the
approver to type the number shown on the requesting screen. What it **cannot** stop is
**real-time phishing**: an attacker talking to the victim (call, chat, fake login page)
relays the displayed number, the victim dutifully types it, and the attacker holds a
valid approval. Okta's and Microsoft's own number-matching documentation acknowledges
this boundary — the number proves "you can see the requesting screen", not "the
requesting screen is the real one". The root cause is that a typed number carries no
binding to the requester's **origin** (who is asking, cryptographically).

## What passkeys change

A WebAuthn assertion signs the request **challenge together with the relying party's
origin** (`rpId`), and the device only signs for an origin the credential was
registered with. A phishing page on `attacker.example` cannot obtain an assertion that
`id.example.com` accepts — there is nothing for a distracted user to relay. Combined
with user-presence + user-verification flags, the approval becomes: "this device, this
origin, deliberate action" — the property number matching approximates socially but
cannot prove cryptographically.

This is the same boundary stated normatively in the
[number-matching security table](./number-matching#what-it-stops-what-it-does-not-security-boundary).

## Shape in persona

- **Phone = roaming authenticator.** The paired phone (already the number-matching
  approver, already holding per-device Ed25519 subkeys from the sync group) registers
  a WebAuthn credential per persona account it approves for. Native UI is
  platform-owned: iOS/Android/HarmonyOS each expose their own passkey /
  WebAuthn-API surface (persona is native on all three — no Flutter/FFI bridge).
- **RP face already exists.** `core/src/crypto/passkey/` carries the relying-party
  primitives (options/challenge generation, attestation and assertion parsing and
  verification — `verify_assertion` / `verify_attestation`).
  The OIDC provider consumes it: a passkey login replaces the number-matching leg as
  the approval proof and records `amr: ["passkey"]` in the
  [id_token](./oidc-provider) — no protocol change, the decision endpoint just accepts
  the second evidence kind.
- **Both factors can coexist.** A device pair can keep number matching as the
  fallback while passkey-capable phones assert directly; the audit ledger records
  which `amr` proved each approval, so a group's posture is measurable while it
  migrates.

## Research status and plan

1. **Protocol**: core passkey verification (done, in use by the passkey storage
   feature); extension for approval-assertion scope (`persona-approve-v1` domain
   separation, mirroring `persona-nm-resp-1`).
2. **Server**: decision endpoint accepts WebAuthn assertions as NM evidence
   (same requester-device cross-check, signature verified against the registered
   credential).
3. **Desktop**: pending-queue UI gains a "phone asserted" state; no number is shown
   when the approval arrives as an assertion.
4. **Mobile native UI** (per platform): passkey creation + assertion prompts belong
   to the mobile-native batch; HarmonyOS parity is a standing requirement.

## Related

- [Number Matching Authorization](./number-matching) (the transition form this ends)
- [OIDC Provider](./oidc-provider) (where `amr` records the proof)
- [Security Design](./security)
