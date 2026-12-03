import { invoke } from './invoke';

import type { ApiResponse, OidcDecisionOutcome, OidcPendingItem } from '@/types';

/**
 * OIDC management API (server `/api/v1/oidc/*`): the operator's console for
 * third-party login requests. Credentials are resolved backend-side; the UI
 * passes intent only.
 */
export const oidcApi = {
  /** Poll the pending-authorization queue (account_id = null lists all). */
  async oidcPending(accountId?: string | null): Promise<ApiResponse<OidcPendingItem[]>> {
    return invoke('oidc_pending', { accountId: accountId ?? null });
  },

  /**
   * Post the decision for one pending authorization. An approve must carry
   * the number-matching evidence: the challenge txid this device created
   * (nm_create with the relying-party context) and the signed receipt
   * fetched from nmStatus after the phone approved.
   */
  async oidcDecide(
    authorizationId: string,
    decision: 'approve' | 'deny',
    nmTxid?: string | null,
    nmReceipt?: Record<string, unknown> | null,
  ): Promise<ApiResponse<OidcDecisionOutcome>> {
    return invoke('oidc_decide', {
      authorizationId,
      decision,
      nmTxid: nmTxid ?? null,
      nmReceipt: nmReceipt ?? null,
    });
  },
};
