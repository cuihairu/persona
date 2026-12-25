import { invoke } from './invoke';

import type {
  ApiResponse,
  OrgAcceptOutcome,
  OrgCollectionView,
  OrgConfirmMemberOutcome,
  OrgInvitationPreview,
  OrgMemberView,
  OrgVaultView,
} from '@/types';

/**
 * Organization experience (MT-CLIENT-002): the vault switcher data, the
 * invitee invitation ceremony and read-only collection/member views.
 *
 * Fail closed on the backend: a wrong org id, a stale token or an
 * unverifiable fingerprint refuses instead of silently falling back to the
 * personal vault.
 */
export const orgApi = {
  /** The vault switcher data: the personal vault plus the orgs the account belongs to (unlock-free). */
  async orgVaults(): Promise<ApiResponse<OrgVaultView[]>> {
    return invoke('org_vaults');
  },

  /**
   * Switch the active vault target (`personal` or an org id). An org target
   * is verified against the server before it is persisted; a failed
   * verification leaves the stored selection untouched.
   */
  async orgSwitchVault(target: string): Promise<ApiResponse<boolean>> {
    return invoke('org_switch_vault', { target });
  },

  /** Read-only collections of an org with the caller's effective permission. */
  async orgCollections(orgId: string): Promise<ApiResponse<OrgCollectionView[]>> {
    return invoke('org_collections', { orgId });
  },

  /** The org member roster with the enrollment state (read-only). */
  async orgMembers(orgId: string): Promise<ApiResponse<OrgMemberView[]>> {
    return invoke('org_members', { orgId });
  },

  /**
   * The invitee's preview card: the org identity plus the fingerprint of the
   * locally hosted account public key. Refuses (fail closed) when the anchor
   * is not hosted on this device.
   */
  async orgInvitationPreview(orgId: string): Promise<ApiResponse<OrgInvitationPreview>> {
    return invoke('org_invitation_preview', { orgId });
  },

  /** The invitee's accept (step 2a of the two-step enrollment). */
  async orgAcceptInvite(orgId: string): Promise<ApiResponse<OrgAcceptOutcome>> {
    return invoke('org_accept_invite', { orgId });
  },

  /**
   * The owner/admin's confirm (step 2b): seal the org vault key to the
   * (out-of-band verified) member public key and upload the envelope. The
   * member must have accepted first; the caller must be a confirmed
   * owner/admin; the vault must be unlocked.
   */
  async orgConfirmMember(
    orgId: string,
    memberAccountId: string,
    memberPublicKey: string,
  ): Promise<ApiResponse<OrgConfirmMemberOutcome>> {
    return invoke('org_confirm_member', {
      orgId,
      memberAccountId,
      memberPublicKey,
    });
  },
};
