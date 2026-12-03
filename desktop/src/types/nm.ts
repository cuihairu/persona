/**
 * Number-matching authorization (docs/design/number-matching.md).
 * Mirror of the desktop command payloads (src-tauri/src/commands/nm.rs):
 * the number itself is only ever displayed on the requesting screen — the
 * relay sees its hash and the E2EE-sealed envelope.
 */

/** The relying-party request behind an OIDC authorization (approver screen
 * shows the client name + source IP; the context digest binds them). */
export interface NmRpContext {
  /** Opaque client id issued by the provider's registration face */
  client_id: string;
  /** Registered display name shown on the approver screen */
  client_name: string;
  /** Provider-observed source IP of the authorize request */
  originating_ip: string;
}

/** Authorization context shown on BOTH screens (requester + approver). */
export interface NmContext {
  /** Sync device name of the requesting device */
  device_name: string;
  /** The sensitive operation being authorized (e.g. export_credentials) */
  operation: string;
  /** RFC3339 initiation time */
  initiated_at: string;
  /** Present only for OIDC authorizations (absent otherwise — pre-existing
   * context digests stay bit-identical) */
  relying_party?: NmRpContext;
}

/** A pending challenge opened from the approver inbox (nm_open). */
export interface NmOpenItem {
  txid: string;
  /** 3..=6 for cross-device challenges; 0 = same-device downgrade (plain Approve/Deny) */
  digits: number;
  /** Unix seconds deadline */
  expires_at: number;
  context: NmContext;
}

export interface NmEnrollOutcome {
  device: string;
  verify_key: string;
}

export interface NmCreateOutcome {
  txid: string;
  /** Display prominently; the paired phone must type this back */
  number: string;
  digits: number;
  expires_at: string;
  approver_device: string;
}

export interface NmDecideOutcome {
  status: string;
}

export interface NmStatusOutcome {
  txid: string;
  status: string;
  attempts_left: number;
  /** True only when the signed decision verifies locally (two-layer verification) */
  verified: boolean;
  decided_at: string | null;
}

/** "Not me" alert broadcast by another device's panic submission (fetch consumes). */
export interface NmAlert {
  txid: string;
  origin_device: string;
  context_digest: string;
  created_at: string;
}
