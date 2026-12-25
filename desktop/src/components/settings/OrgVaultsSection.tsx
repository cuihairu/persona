import React, { useEffect, useMemo, useState } from 'react';
import toast from 'react-hot-toast';
import { useTranslation } from 'react-i18next';
import { useOrgVaults } from '@/hooks/useOrgVaults';
import { useAppStore } from '@/stores/appStore';
import type { OrgVaultView } from '@/types';

const kindLabelKey = (kind: string): string => {
  switch (kind) {
    case 'family':
      return 'org.kindFamily';
    case 'team':
      return 'org.kindTeam';
    case 'enterprise':
      return 'org.kindEnterprise';
    default:
      return 'org.kindPersonal';
  }
};

const keyStateLabelKey = (myStatus: string): string => {
  switch (myStatus) {
    case 'confirmed':
      return 'org.keyStateConfirmed';
    case 'accepted':
      return 'org.keyStateAccepted';
    default:
      return 'org.keyStateInvited';
  }
};

const permissionLabelKey = (permission: string): string => {
  switch (permission) {
    case 'manage':
      return 'org.permissionManage';
    case 'hide_passwords':
      return 'org.permissionHidePasswords';
    default:
      return 'org.permissionReadOnly';
  }
};

/**
 * Organization experience (MT-CLIENT-002): the vault switcher (personal /
 * family / team), the invitee invitation ceremony (fingerprint + explicit
 * confirm), and read-only collection/member views. The active-vault flip is
 * never optimistic — the truth is re-read from the backend after a switch
 * (see useOrgVaults' sequence guards). Collections are display-only here;
 * there is deliberately no write path.
 */
const OrgVaultsSection: React.FC = () => {
  const { t } = useTranslation();
  const isUnlocked = useAppStore((s) => s.isUnlocked);
  const {
    vaults,
    activeVault,
    collections,
    members,
    invitation,
    loading,
    error,
    switchVault,
    loadCollections,
    loadMembers,
    prepareInvitation,
    acceptInvitation,
    confirmMember,
    clearInvitation,
  } = useOrgVaults(isUnlocked);

  const [confirmBusy, setConfirmBusy] = useState(false);
  const [memberAccountId, setMemberAccountId] = useState('');
  const [memberPublicKey, setMemberPublicKey] = useState('');

  const orgVaults = useMemo(() => vaults.filter((v) => v.kind !== 'personal'), [vaults]);
  const invitedOrgs = useMemo(
    () => orgVaults.filter((v) => v.my_status === 'invited'),
    [orgVaults],
  );

  // The detail views track the active org vault (personal has no collections).
  const activeOrgId = activeVault && activeVault.kind !== 'personal' ? activeVault.id : null;
  useEffect(() => {
    if (activeOrgId) {
      void loadCollections(activeOrgId);
      void loadMembers(activeOrgId);
    }
    // loadCollections/loadMembers are stable (enabled-gated); org switch re-reads them
  }, [activeOrgId, loadCollections, loadMembers]);

  const onSwitch = async (vault: OrgVaultView) => {
    const ok = await switchVault(vault.kind === 'personal' ? 'personal' : vault.id);
    if (ok) {
      toast.success(t('org.switchTo', { name: vault.name }));
    } else {
      toast.error(t('org.switchFailed'));
    }
  };

  const onAcceptInvitation = async (orgId: string) => {
    setConfirmBusy(true);
    try {
      const outcome = await acceptInvitation(orgId);
      if (outcome) {
        toast.success(t('org.invitationAccepted'));
      } else {
        toast.error(t('org.invitationFailed'));
      }
    } finally {
      setConfirmBusy(false);
    }
  };

  const canConfirmMembers =
    activeVault &&
    activeVault.kind !== 'personal' &&
    (activeVault.my_role === 'owner' || activeVault.my_role === 'admin');

  const onConfirmMember = async () => {
    if (!activeOrgId) return;
    setConfirmBusy(true);
    try {
      const outcome = await confirmMember(activeOrgId, memberAccountId, memberPublicKey);
      if (outcome) {
        toast.success(t('org.confirmMemberDone'));
        setMemberAccountId('');
        setMemberPublicKey('');
        void loadMembers(activeOrgId);
      } else {
        toast.error(t('org.confirmMemberFailed'));
      }
    } finally {
      setConfirmBusy(false);
    }
  };

  return (
    <div>
      <h3 className="text-sm font-medium text-gray-900 dark:text-gray-100 mb-1">
        {t('org.title')}
      </h3>
      <p className="text-xs text-gray-500 dark:text-gray-400 mb-3">{t('org.description')}</p>

      {error && (
        <p role="alert" className="mb-3 text-sm text-red-600 dark:text-red-400">
          {error}
        </p>
      )}

      {/* Vault switcher */}
      <div className="space-y-2" data-testid="org-vault-switcher">
        {loading && vaults.length === 0 ? (
          <p className="text-sm text-gray-500 dark:text-gray-400">{t('org.loadingVaults')}</p>
        ) : vaults.length <= 1 ? (
          <p className="text-sm text-gray-500 dark:text-gray-400">{t('org.noOrgs')}</p>
        ) : (
          vaults.map((vault) => (
            <div
              key={vault.id}
              className="flex items-center justify-between gap-3 rounded-lg border border-gray-200 dark:border-gray-700 px-3 py-2"
              data-testid={`org-vault-${vault.id}`}
            >
              <div className="min-w-0 flex-1">
                <div className="flex items-center gap-2">
                  <span className="truncate text-sm font-medium text-gray-900 dark:text-gray-100">
                    {vault.name}
                  </span>
                  {vault.active && (
                    <span className="rounded-full bg-primary-100 px-2 py-0.5 text-xs text-primary-700 dark:bg-primary-500/10 dark:text-primary-300">
                      {t('org.vaultLabel')}
                    </span>
                  )}
                </div>
                <p className="text-xs text-gray-500 dark:text-gray-400">
                  {t(kindLabelKey(vault.kind))}
                  {vault.my_role ? ` · ${t('org.role')} ${vault.my_role}` : ''} ·{' '}
                  {t(keyStateLabelKey(vault.my_status))}
                </p>
              </div>
              {!vault.active && vault.my_status === 'confirmed' && (
                <button
                  className="btn-secondary text-xs"
                  onClick={() => void onSwitch(vault)}
                  disabled={loading}
                >
                  {t('org.switchTo', { name: vault.name })}
                </button>
              )}
            </div>
          ))
        )}
      </div>

      {/* Invitation ceremony (invitee side) */}
      {invitedOrgs.length > 0 && (
        <div className="mt-4" data-testid="org-invitations">
          {invitedOrgs.map((org) => (
            <div
              key={org.id}
              className="mb-3 rounded-lg border border-amber-200 bg-amber-50 p-3 dark:border-amber-500/20 dark:bg-amber-500/5"
            >
              <div className="flex items-center justify-between gap-3">
                <span className="text-sm font-medium text-gray-900 dark:text-gray-100">
                  {t('org.invitationTitle')} — {org.name}
                </span>
                {invitation?.org_id !== org.id && (
                  <button
                    className="btn-secondary text-xs"
                    onClick={() => void prepareInvitation(org.id)}
                  >
                    {t('org.invitationTitle')}
                  </button>
                )}
              </div>
              {invitation?.org_id === org.id && (
                <div className="mt-3 space-y-2" data-testid="org-invitation-card">
                  <p className="text-xs text-gray-600 dark:text-gray-300">
                    {t('org.invitationDescription')}
                  </p>
                  <p className="text-xs text-gray-500 dark:text-gray-400">
                    {t('org.invitationAccount')}: {invitation.account_id}
                  </p>
                  <p className="text-xs text-gray-500 dark:text-gray-400">
                    {t('org.invitationFingerprint')}:
                  </p>
                  <code className="block break-all rounded bg-white p-2 font-mono text-xs text-gray-900 dark:bg-gray-800 dark:text-gray-100">
                    {invitation.fingerprint}
                  </code>
                  <div className="flex gap-2">
                    <button
                      className="btn-primary text-xs"
                      disabled={confirmBusy}
                      onClick={() => void onAcceptInvitation(org.id)}
                    >
                      {t('org.invitationAccept')}
                    </button>
                    <button
                      className="btn-secondary text-xs"
                      disabled={confirmBusy}
                      onClick={() => clearInvitation()}
                    >
                      {t('org.invitationCancel')}
                    </button>
                  </div>
                </div>
              )}
            </div>
          ))}
        </div>
      )}

      {/* Collections (read-only) */}
      {activeOrgId && (
        <div className="mt-4" data-testid="org-collections">
          <h4 className="text-sm font-medium text-gray-900 dark:text-gray-100 mb-1">
            {t('org.collectionsTitle')}
          </h4>
          <p className="text-xs text-gray-500 dark:text-gray-400 mb-2">
            {t('org.collectionsReadOnly')}
          </p>
          {collections.length === 0 ? (
            <p className="text-sm text-gray-500 dark:text-gray-400">
              {t('org.collectionsEmpty')}
            </p>
          ) : (
            <ul className="space-y-1">
              {collections.map((col) => (
                <li
                  key={col.id}
                  className="flex items-center justify-between rounded border border-gray-200 px-3 py-1.5 text-sm dark:border-gray-700"
                >
                  <span className="truncate text-gray-900 dark:text-gray-100">{col.name}</span>
                  <span className="text-xs text-gray-500 dark:text-gray-400">
                    {t(permissionLabelKey(col.permission))}
                  </span>
                </li>
              ))}
            </ul>
          )}
        </div>
      )}

      {/* Members (read-only) */}
      {activeOrgId && (
        <div className="mt-4" data-testid="org-members">
          <h4 className="text-sm font-medium text-gray-900 dark:text-gray-100 mb-2">
            {t('org.membersTitle')}
          </h4>
          {members.length === 0 ? (
            <p className="text-sm text-gray-500 dark:text-gray-400">{t('org.membersEmpty')}</p>
          ) : (
            <ul className="space-y-1">
              {members.map((member) => (
                <li
                  key={member.account_id}
                  className="flex items-center justify-between rounded border border-gray-200 px-3 py-1.5 text-sm dark:border-gray-700"
                >
                  <span className="truncate text-gray-900 dark:text-gray-100">
                    {member.username} · {member.role}
                  </span>
                  <span className="text-xs text-gray-500 dark:text-gray-400">
                    {member.has_public_key
                      ? t('org.memberPublicKey')
                      : t('org.memberNotPublicKey')}
                    {' · '}
                    {member.has_key_envelope
                      ? t('org.memberEnvelope')
                      : t('org.memberNotEnvelope')}
                  </span>
                </li>
              ))}
            </ul>
          )}
        </div>
      )}

      {/* Owner/admin: confirm a member */}
      {canConfirmMembers && (
        <div className="mt-4" data-testid="org-confirm-member">
          <h4 className="text-sm font-medium text-gray-900 dark:text-gray-100 mb-1">
            {t('org.confirmMemberTitle')}
          </h4>
          <p className="text-xs text-gray-500 dark:text-gray-400 mb-2">
            {t('org.confirmMemberDescription')}
          </p>
          <div className="space-y-2">
            <input
              className="input w-full"
              placeholder={t('org.confirmMemberAccount')}
              value={memberAccountId}
              onChange={(e) => setMemberAccountId(e.target.value)}
            />
            <input
              className="input w-full font-mono"
              placeholder={t('org.confirmMemberPublicKey')}
              value={memberPublicKey}
              onChange={(e) => setMemberPublicKey(e.target.value)}
            />
            <button
              className="btn-primary text-xs"
              disabled={
                confirmBusy || memberAccountId.trim() === '' || memberPublicKey.trim() === ''
              }
              onClick={() => void onConfirmMember()}
            >
              {t('org.confirmMemberSubmit')}
            </button>
          </div>
        </div>
      )}

    </div>
  );
};

export default OrgVaultsSection;
