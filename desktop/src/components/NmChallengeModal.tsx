import React, { useEffect, useState } from 'react';
import { XMarkIcon } from '@heroicons/react/24/outline';
import { useTranslation } from 'react-i18next';
import type { NmCreateOutcome } from '@/types';

export interface NmChallengeModalProps {
  challenge: NmCreateOutcome | null;
  onCancel: () => void;
}

function formatTime(rfc3339: string): string {
  const t = new Date(rfc3339);
  return Number.isNaN(t.getTime()) ? rfc3339 : t.toLocaleString();
}

/**
 * Requester-side number matching display (docs/design/number-matching.md):
 * shows the challenge number BIG (the whole point — the approver types what
 * they see here, Microsoft Entra / CISA guidance), plus the operation
 * context and a countdown. There is nothing to click except cancel: the
 * decision happens on the paired device.
 */
const NmChallengeModal: React.FC<NmChallengeModalProps> = ({ challenge, onCancel }) => {
  const { t } = useTranslation();
  const [remaining, setRemaining] = useState(0);

  useEffect(() => {
    if (!challenge) return;
    const deadline = new Date(challenge.expires_at).getTime();
    const tick = () => setRemaining(Math.max(0, Math.round((deadline - Date.now()) / 1000)));
    tick();
    const timer = window.setInterval(tick, 1000);
    return () => window.clearInterval(timer);
  }, [challenge]);

  if (!challenge) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/40"
      data-testid="nm-challenge-modal"
      role="alertdialog"
      aria-label={t('nmChallenge.ariaLabel')}
    >
      <div className="bg-white dark:bg-gray-900 rounded-lg shadow-xl w-full max-w-sm mx-4">
        <div className="flex items-center justify-between px-5 py-4 border-b border-gray-200 dark:border-gray-700">
          <h2 className="text-base font-semibold text-gray-900 dark:text-gray-100">
            {t('nmChallenge.title')}
          </h2>
          <button
            type="button"
            data-testid="nm-challenge-cancel"
            onClick={onCancel}
            className="text-gray-400 hover:text-gray-600 dark:hover:text-gray-300"
            aria-label={t('nmChallenge.cancel')}
          >
            <XMarkIcon className="w-5 h-5" />
          </button>
        </div>

        <div className="px-5 py-4 space-y-4">
          <p className="text-sm text-gray-600 dark:text-gray-300">{t('nmChallenge.description')}</p>

          {/* The number, deliberately oversized: it must be readable from arm's length */}
          <div
            data-testid="nm-challenge-number"
            className="text-center text-6xl font-bold tracking-[0.3em] text-gray-900 dark:text-gray-50 select-all py-3"
          >
            {challenge.number}
          </div>

          <dl className="text-sm space-y-1">
            <div className="flex gap-2">
              <dt className="text-gray-500 dark:text-gray-400 w-24 shrink-0">{t('nmApproval.device')}</dt>
              <dd className="text-gray-900 dark:text-gray-100 break-all" data-testid="nm-challenge-approver">
                {challenge.approver_device}
              </dd>
            </div>
            <div className="flex gap-2">
              <dt className="text-gray-500 dark:text-gray-400 w-24 shrink-0">{t('nmApproval.time')}</dt>
              <dd className="text-gray-900 dark:text-gray-100">{formatTime(new Date().toISOString())}</dd>
            </div>
          </dl>

          <p className="text-xs text-gray-500 dark:text-gray-400 text-center">
            {t('nmChallenge.expiresIn', { seconds: remaining })}
          </p>
        </div>
      </div>
    </div>
  );
};

export default NmChallengeModal;
