import { invoke } from './invoke';

import type {
  ApiResponse,
  NmAlert,
  NmContext,
  NmCreateOutcome,
  NmDecideOutcome,
  NmEnrollOutcome,
  NmOpenItem,
  NmRpContext,
  NmStatusOutcome,
} from '@/types';

/**
 * Number-matching authorization API (server relay `/api/v1/nm/*`).
 * All credentials (server URL / bearer / group key / device identity) are
 * resolved backend-side; the UI passes intent only.
 */
export const nmApi = {
  /** Enroll this device's NM verify key (idempotent; local derivation + PUT). */
  async nmEnroll(): Promise<ApiResponse<NmEnrollOutcome>> {
    return invoke('nm_enroll');
  },

  /**
   * Create a challenge for a sensitive operation. `approverDevice` is the
   * paired phone's sync device name; passing this device's own name selects
   * the same-device downgrade (no number). `relyingParty` is present only
   * for OIDC authorizations (shown on the approver screen, bound by the
   * context digest). Returns the number to display.
   */
  async nmCreate(
    approverDevice: string,
    operation: string,
    digits?: number,
    relyingParty?: NmRpContext | null,
  ): Promise<ApiResponse<NmCreateOutcome>> {
    return invoke('nm_create', {
      approverDevice,
      operation,
      digits: digits ?? null,
      relyingParty: relyingParty ?? null,
    });
  },

  /** Poll the approver inbox and open pending challenges (emits persona://nm-challenge). */
  async nmOpen(): Promise<ApiResponse<NmOpenItem[]>> {
    return invoke('nm_open');
  },

  /** Sign + submit a decision. decision: approve | deny | panic. */
  async nmDecide(
    txid: string,
    number: string,
    context: NmContext,
    decision: 'approve' | 'deny' | 'panic',
    sameDevice?: boolean,
  ): Promise<ApiResponse<NmDecideOutcome>> {
    return invoke('nm_decide', {
      txid,
      number,
      context,
      decision,
      sameDevice: sameDevice ?? null,
    });
  },

  /** Poll a created challenge; terminal decisions are re-verified locally. */
  async nmStatus(txid: string, approverDevice: string): Promise<ApiResponse<NmStatusOutcome>> {
    return invoke('nm_status', { txid, approverDevice });
  },

  /** Poll (and consume) panic alerts addressed to this device. */
  async nmAlerts(): Promise<ApiResponse<NmAlert[]>> {
    return invoke('nm_alerts');
  },
};
