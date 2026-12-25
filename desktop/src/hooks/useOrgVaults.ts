import { useCallback, useEffect, useRef, useState } from 'react';
import { personaAPI } from '@/utils/api';
import type {
  OrgAcceptOutcome,
  OrgCollectionView,
  OrgConfirmMemberOutcome,
  OrgInvitationPreview,
  OrgMemberView,
  OrgVaultView,
} from '@/types';

/**
 * Organization experience (MT-CLIENT-002): the vault switcher, the invitee
 * invitation ceremony and read-only collection/member views.
 *
 * Concurrency discipline (same lesson as `switchSeq` / `credentialLoadSeq` in
 * usePersonaService): every operation bumps a sequence number, and a response
 * that arrives after a newer operation has started is dropped instead of
 * clobbering the newer state. The active-vault flip is **never optimistic** —
 * the stored truth is refreshed from `org_vaults` only after the switch
 * succeeded on the backend.
 *
 * `enabled` gates all network calls (the callers pass "unlocked"); a disabled
 * hook clears its state and does nothing.
 */
export const useOrgVaults = (enabled: boolean) => {
  const [vaults, setVaults] = useState<OrgVaultView[]>([]);
  const [collections, setCollections] = useState<OrgCollectionView[]>([]);
  const [members, setMembers] = useState<OrgMemberView[]>([]);
  const [invitation, setInvitation] = useState<OrgInvitationPreview | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Sequence guards (one per independent stream: two detail views that can
  // overlap in flight each get their own).
  const vaultLoadSeq = useRef(0);
  const switchSeq = useRef(0);
  const collectionsSeq = useRef(0);
  const membersSeq = useRef(0);
  const confirmSeq = useRef(0);
  const invitationSeq = useRef(0);

  const refresh = useCallback(async (): Promise<OrgVaultView[]> => {
    if (!enabled) return [];
    const seq = ++vaultLoadSeq.current;
    setLoading(true);
    try {
      const response = await personaAPI.orgVaults();
      if (seq !== vaultLoadSeq.current) return []; // superseded
      if (response.success && response.data) {
        setVaults(response.data);
        setError(null);
        return response.data;
      }
      setError(response.error ?? 'Failed to load vaults');
      return [];
    } catch (err) {
      if (seq === vaultLoadSeq.current) {
        setError(String(err));
      }
      return [];
    } finally {
      if (seq === vaultLoadSeq.current) setLoading(false);
    }
  }, [enabled]);

  useEffect(() => {
    if (!enabled) {
      setVaults([]);
      setCollections([]);
      setMembers([]);
      setInvitation(null);
      return;
    }
    void refresh();
  }, [enabled, refresh]);

  /**
   * Switch the active vault target. Returns true only after the backend
   * persisted the selection; a superseded switch returns false and does not
   * touch state (the newer switch owns the UI).
   */
  const switchVault = useCallback(
    async (target: string): Promise<boolean> => {
      if (!enabled) return false;
      const seq = ++switchSeq.current;
      setLoading(true);
      try {
        const response = await personaAPI.orgSwitchVault(target);
        if (seq !== switchSeq.current) return false; // a newer switch won
        if (!response.success) {
          setError(response.error ?? 'Failed to switch vault');
          return false;
        }
        setError(null);
        // Refresh the stored truth instead of an optimistic flip.
        await refresh();
        return true;
      } catch (err) {
        if (seq === switchSeq.current) setError(String(err));
        return false;
      } finally {
        if (seq === switchSeq.current) setLoading(false);
      }
    },
    [enabled, refresh],
  );

  /** Read-only collections of an org (effective permission per collection). */
  const loadCollections = useCallback(
    async (orgId: string): Promise<OrgCollectionView[]> => {
      if (!enabled) return [];
      const seq = ++collectionsSeq.current;
      try {
        const response = await personaAPI.orgCollections(orgId);
        if (seq !== collectionsSeq.current) return [];
        if (response.success && response.data) {
          setCollections(response.data);
          setError(null);
          return response.data;
        }
        setError(response.error ?? 'Failed to load collections');
        return [];
      } catch (err) {
        if (seq === collectionsSeq.current) setError(String(err));
        return [];
      }
    },
    [enabled],
  );

  /** The org member roster with the enrollment state (read-only). */
  const loadMembers = useCallback(
    async (orgId: string): Promise<OrgMemberView[]> => {
      if (!enabled) return [];
      const seq = ++membersSeq.current;
      try {
        const response = await personaAPI.orgMembers(orgId);
        if (seq !== membersSeq.current) return [];
        if (response.success && response.data) {
          setMembers(response.data);
          setError(null);
          return response.data;
        }
        setError(response.error ?? 'Failed to load members');
        return [];
      } catch (err) {
        if (seq === membersSeq.current) setError(String(err));
        return [];
      }
    },
    [enabled],
  );

  /**
   * Prepare the invitee ceremony: the org identity plus the account
   * public-key fingerprint. Returns null (and sets the error) when the
   * anchor is not hosted — the UI must not offer an anchorless accept.
   */
  const prepareInvitation = useCallback(
    async (orgId: string): Promise<OrgInvitationPreview | null> => {
      if (!enabled) return null;
      const seq = ++invitationSeq.current;
      try {
        const response = await personaAPI.orgInvitationPreview(orgId);
        if (seq !== invitationSeq.current) return null;
        if (response.success && response.data) {
          setInvitation(response.data);
          setError(null);
          return response.data;
        }
        setInvitation(null);
        setError(response.error ?? 'Failed to prepare the invitation');
        return null;
      } catch (err) {
        if (seq === invitationSeq.current) {
          setInvitation(null);
          setError(String(err));
        }
        return null;
      }
    },
    [enabled],
  );

  /** The invitee's accept (step 2a). */
  const acceptInvitation = useCallback(
    async (orgId: string): Promise<OrgAcceptOutcome | null> => {
      if (!enabled) return null;
      const seq = ++invitationSeq.current;
      try {
        const response = await personaAPI.orgAcceptInvite(orgId);
        if (seq !== invitationSeq.current) return null;
        if (response.success && response.data) {
          setError(null);
          await refresh();
          return response.data;
        }
        setError(response.error ?? 'Failed to accept the invitation');
        return null;
      } catch (err) {
        if (seq === invitationSeq.current) setError(String(err));
        return null;
      }
    },
    [enabled, refresh],
  );

  /** Dismiss the invitation card without accepting (explicit cancel). */
  const clearInvitation = useCallback(() => {
    invitationSeq.current += 1;
    setInvitation(null);
  }, []);

  /** The owner/admin's confirm (step 2b). */
  const confirmMember = useCallback(
    async (
      orgId: string,
      memberAccountId: string,
      memberPublicKey: string,
    ): Promise<OrgConfirmMemberOutcome | null> => {
      if (!enabled) return null;
      const seq = ++confirmSeq.current;
      try {
        const response = await personaAPI.orgConfirmMember(
          orgId,
          memberAccountId,
          memberPublicKey,
        );
        if (seq !== confirmSeq.current) return null;
        if (response.success && response.data) {
          setError(null);
          return response.data;
        }
        setError(response.error ?? 'Failed to confirm the member');
        return null;
      } catch (err) {
        if (seq === confirmSeq.current) setError(String(err));
        return null;
      }
    },
    [enabled],
  );

  const activeVault = vaults.find((v) => v.active) ?? null;

  return {
    vaults,
    activeVault,
    collections,
    members,
    invitation,
    loading,
    error,
    refresh,
    switchVault,
    loadCollections,
    loadMembers,
    prepareInvitation,
    acceptInvitation,
    confirmMember,
    clearInvitation,
  };
};
