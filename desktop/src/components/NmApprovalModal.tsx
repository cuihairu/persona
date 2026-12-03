import React, { useEffect, useMemo, useState } from 'react';
import { DevicePhoneMobileIcon, ShieldExclamationIcon } from '@heroicons/react/24/outline';
import { useTranslation } from 'react-i18next';
import type { NmOpenItem } from '@/types';

export interface NmApprovalModalProps {
  item: NmOpenItem | null;
  /** Total number of challenges waiting (when >1, note that more are queued) */
  pendingCount?: number;
  onRespond: (txid: string, number: string, decision: 'approve' | 'deny' | 'panic') => void;
}

function formatTime(rfc3339: string): string {
  const t = new Date(rfc3339);
  return Number.isNaN(t.getTime()) ? rfc3339 : t.toLocaleString();
}

/**
 * Number-matching approval dialog (docs/design/number-matching.md).
 *
 * Cross-device challenges (digits > 0) FORCE typing the number displayed on
 * the requesting device — there is no tap-to-approve path (Microsoft Entra /
 * CISA number matching). Same-device downgrades (digits === 0) fall back to
 * plain Approve/Deny. "Not me" (panic) broadcasts an alert to every other
 * device. Esc / backdrop = deny (the safe default, same rule as the SSH
 * approval modal).
 */
const NmApprovalModal: React.FC<NmApprovalModalProps> = ({
  item,
  pendingCount = 0,
  onRespond,
}) => {
  const { t } = useTranslation();
  const [typed, setTyped] = useState('');
  const [remaining, setRemaining] = useState(0);

  useEffect(() => {
    setTyped('');
  }, [item?.txid]);

  // Countdown to the challenge deadline (TTL 120s server-side).
  useEffect(() => {
    if (!item) return;
    const tick = () => setRemaining(Math.max(0, item.expires_at - Math.floor(Date.now() / 1000)));
    tick();
    const timer = window.setInterval(tick, 1000);
    return () => window.clearInterval(timer);
  }, [item]);

  useEffect(() => {
    if (!item) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onRespond(item.txid, '', 'deny');
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [item, onRespond]);

  const sameDevice = useMemo(() => (item?.digits ?? 0) === 0, [item?.digits]);
  const numberComplete = !sameDevice && item != null && typed.length === item.digits;

  if (!item) return null;

  const deny = () => onRespond(item.txid, sameDevice ? '' : typed, 'deny');
  const panic = () => onRespond(item.txid, sameDevice ? '' : typed, 'panic');
  const approve = () => {
    if (sameDevice) {
      onRespond(item.txid, '', 'approve');
    } else if (numberComplete) {
      onRespond(item.txid, typed, 'approve');
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/40"
      data-testid="nm-approval-modal"
      role="alertdialog"
      aria-label={t('nmApproval.ariaLabel')}
      onMouseDown={(e) => {
        // Backdrop click = deny (the safe default, same rule as Esc)
        if (e.target === e.currentTarget) deny();
      }}
    >
      <div className="bg-white dark:bg-gray-900 rounded-lg shadow-xl w-full max-w-md mx-4">
        <div className="flex items-center justify-between px-5 py-4 border-b border-gray-200 dark:border-gray-700">
          <h2 className="text-base font-semibold text-gray-900 dark:text-gray-100">
            {t('nmApproval.title')}
          </h2>
          <DevicePhoneMobileIcon className="w-5 h-5 text-gray-500 dark:text-gray-400" />
        </div>

        <div className="px-5 py-4 space-y-3">
          <p className="text-sm text-gray-600 dark:text-gray-300">
            {sameDevice ? t('nmApproval.sameDeviceDescription') : t('nmApproval.description')}
          </p>

          <dl className="text-sm space-y-2">
            <div className="flex gap-2">
              <dt className="text-gray-500 dark:text-gray-400 w-28 shrink-0">
                {t('nmApproval.device')}
              </dt>
              <dd className="text-gray-900 dark:text-gray-100 break-all" data-testid="nm-context-device">
                {item.context.device_name}
              </dd>
            </div>
            <div className="flex gap-2">
              <dt className="text-gray-500 dark:text-gray-400 w-28 shrink-0">
                {t('nmApproval.operation')}
              </dt>
              <dd className="text-gray-900 dark:text-gray-100 break-all" data-testid="nm-context-operation">
                {item.context.operation}
              </dd>
            </div>
            {item.context.relying_party && (
              <div className="flex gap-2">
                <dt className="text-gray-500 dark:text-gray-400 w-28 shrink-0">
                  {t('nmApproval.relyingParty')}
                </dt>
                <dd
                  className="text-gray-900 dark:text-gray-100 break-all"
                  data-testid="nm-context-rp"
                >
                  {item.context.relying_party.client_name}
                  <span className="block text-xs text-gray-500 dark:text-gray-400">
                    {item.context.relying_party.client_id} ·{' '}
                    {t('nmApproval.fromIp', { ip: item.context.relying_party.originating_ip })}
                  </span>
                </dd>
              </div>
            )}
            <div className="flex gap-2">
              <dt className="text-gray-500 dark:text-gray-400 w-28 shrink-0">
                {t('nmApproval.time')}
              </dt>
              <dd className="text-gray-900 dark:text-gray-100" data-testid="nm-context-time">
                {formatTime(item.context.initiated_at)}
              </dd>
            </div>
          </dl>

          {!sameDevice && (
            <div className="space-y-2">
              <p className="text-sm font-medium text-gray-900 dark:text-gray-100">
                {t('nmApproval.enterNumber', { digits: item.digits })}
              </p>
              <input
                data-testid="nm-number-input"
                autoFocus
                inputMode="numeric"
                autoComplete="off"
                maxLength={item.digits}
                value={typed}
                onChange={(e) => setTyped(e.target.value.replace(/\D/g, ''))}
                onKeyDown={(e) => {
                  if (e.key === 'Enter') approve();
                }}
                className="w-full rounded-md border border-gray-300 dark:border-gray-600 bg-white dark:bg-gray-800 px-3 py-2 text-center text-2xl tracking-[0.5em] font-semibold text-gray-900 dark:text-gray-100 focus:outline-none focus:ring-2 focus:ring-blue-500"
                aria-label={t('nmApproval.ariaLabel')}
              />
              <p className="text-xs text-gray-500 dark:text-gray-400">
                {t('nmApproval.expiresIn', { seconds: remaining })}
              </p>
            </div>
          )}

          {pendingCount > 1 && (
            <p className="text-xs text-gray-500 dark:text-gray-400">
              {t('nmApproval.moreQueued', { count: pendingCount - 1 })}
            </p>
          )}
        </div>

        <div className="px-5 py-4 border-t border-gray-200 dark:border-gray-700 flex flex-col gap-2">
          <button
            data-testid="nm-approve-button"
            type="button"
            disabled={!sameDevice && !numberComplete}
            onClick={approve}
            className="w-full rounded-md bg-blue-600 px-4 py-2 text-sm font-semibold text-white hover:bg-blue-700 disabled:opacity-40 disabled:cursor-not-allowed"
          >
            {t('nmApproval.approve')}
          </button>
          <div className="flex gap-2">
            <button
              data-testid="nm-deny-button"
              type="button"
              onClick={deny}
              className="flex-1 rounded-md border border-gray-300 dark:border-gray-600 px-4 py-2 text-sm font-medium text-gray-700 dark:text-gray-200 hover:bg-gray-50 dark:hover:bg-gray-800"
            >
              {t('nmApproval.deny')}
            </button>
            <button
              data-testid="nm-panic-button"
              type="button"
              onClick={panic}
              className="flex-1 rounded-md border border-red-300 dark:border-red-700 px-4 py-2 text-sm font-medium text-red-600 dark:text-red-400 hover:bg-red-50 dark:hover:bg-red-900/30 flex items-center justify-center gap-1"
            >
              <ShieldExclamationIcon className="w-4 h-4" />
              {t('nmApproval.panic')}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};

export default NmApprovalModal;
