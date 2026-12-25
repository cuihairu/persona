/**
 * Organization experience (MT-CLIENT-002): vault switching, invitation
 * confirmation and collection permissions. Mirrors the `commands/org.rs`
 * payloads one-to-one.
 *
 * Zero-knowledge note: the org key never leaves the core registry unwrapped;
 * no plaintext beyond what the invitation fingerprint already shows crosses
 * IPC.
 */

/** One vault row of `org_vaults` (the vault switcher data). */
export interface OrgVaultView {
  /** Vault selector (`personal` or the org id). */
  id: string;
  /** Same value as `id`; the selector vocabulary (`personal` / `org:<org id>`). */
  selector: string;
  name: string;
  /** `personal` / `family` / `team` / `enterprise`. */
  kind: string;
  /** The caller's org role (empty for the personal vault). */
  my_role: string;
  /** Enrollment key state (`confirmed` / `accepted` / `invited`). */
  my_status: string;
  active: boolean;
}

/** One collection row of `org_collections` with the caller's effective permission. */
export interface OrgCollectionView {
  id: string;
  name: string;
  /** `read_only` / `hide_passwords` / `manage`. */
  permission: string;
}

/** One member row of `org_members` with the enrollment state. */
export interface OrgMemberView {
  account_id: string;
  username: string;
  display_name: string | null;
  role: string;
  status: string;
  /** The fingerprint anchor is hosted (enrollment step 2a can proceed). */
  has_public_key: boolean;
  /** The org_key envelope was sealed for this member (step 2b done). */
  has_key_envelope: boolean;
  invited_at: string | null;
  accepted_at: string | null;
  confirmed_at: string | null;
}

/** The invitee's preview card (`org_invitation_preview`). */
export interface OrgInvitationPreview {
  org_id: string;
  org_name: string;
  kind: string;
  my_role: string;
  my_status: string;
  account_id: string;
  /**
   * SHA-256 fingerprint of the locally hosted account public key, grouped in
   * 4-hex blocks — read it out-of-band to the org owner/admin, who verifies it
   * before sealing the envelope.
   */
  fingerprint: string;
}

/** Return of `org_accept_invite` (the invitee's step 2a). */
export interface OrgAcceptOutcome {
  org_id: string;
  org_name: string;
  /** `accepted` after this call. */
  my_status: string;
}

/** Return of `org_confirm_member` (the owner/admin's step 2b). */
export interface OrgConfirmMemberOutcome {
  org_id: string;
  org_name: string;
  member_account_id: string;
  member_username: string;
}
