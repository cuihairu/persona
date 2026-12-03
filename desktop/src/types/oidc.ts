/**
 * OIDC management face (docs/design/oidc-provider.md).
 * Mirror of the desktop command payloads (src-tauri/src/commands/oidc.rs):
 * the desktop is the operator's console — it sees who is asking (client
 * name + provider-observed source IP), binds the decision to a
 * number-matching challenge, and hands the one-time code to the browser's
 * polling page. It never sees the account's credentials.
 */

import type { NmRpContext } from './nm';

export type { NmRpContext };

/** One pending third-party login request (the operator's queue row). */
export interface OidcPendingItem {
  id: string;
  client_id: string;
  /** Registered display name shown on the approval screen */
  client_name: string;
  /** Provider-observed source IP of the authorize request */
  requesting_ip: string;
  created_at: string;
  expires_at: string;
}

/** The decision response; `approve` carries the one-time code exactly once. */
export interface OidcDecisionOutcome {
  status: string;
  code?: string | null;
  code_expires_at?: string | null;
}
