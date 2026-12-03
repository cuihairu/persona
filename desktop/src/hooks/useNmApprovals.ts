import { useCallback, useEffect, useRef, useState } from 'react';
import { listen } from '@tauri-apps/api/event';
import toast from 'react-hot-toast';
import i18n from '@/i18n';
import { personaAPI } from '@/utils/api';
import type { NmOpenItem } from '@/types';

/** Backend number-matching challenge event (matches Rust's NM_CHALLENGE_EVENT). */
export const NM_CHALLENGE_EVENT = 'persona://nm-challenge';

/** Approver inbox poll cadence; the push-style event only shortens the wait. */
const POLL_INTERVAL_MS = 10_000;

/**
 * Subscribes to number-matching challenges addressed to this device as the
 * APPROVER (docs/design/number-matching.md): a short poll plus the backend
 * `persona://nm-challenge` event for immediate pickup. Decisions are signed
 * backend-side (`nm_decide`); the modal enforces typing the number for
 * cross-device challenges (tap-to-approve is forbidden by design, CISA).
 */
export const useNmApprovals = (enabled: boolean) => {
  const [queue, setQueue] = useState<NmOpenItem[]>([]);
  const busy = useRef(false);

  const poll = useCallback(async () => {
    if (busy.current) return;
    busy.current = true;
    try {
      const resp = await personaAPI.nmOpen();
      if (resp.success && resp.data) {
        setQueue((prev) => {
          const seen = new Set(prev.map((i) => i.txid));
          const fresh = resp.data!.filter((i) => !seen.has(i.txid));
          // Drop items that expired or left the inbox (decided/expired server-side).
          const now = Math.floor(Date.now() / 1000);
          const live = prev.filter(
            (i) => i.expires_at > now && resp.data!.some((n) => n.txid === i.txid),
          );
          return [...live, ...fresh];
        });
      }
    } catch {
      // Poll failures (server down, not joined) are silent; the next tick retries.
    } finally {
      busy.current = false;
    }
  }, []);

  useEffect(() => {
    if (!enabled) {
      setQueue([]);
      return;
    }

    void poll();
    const timer = window.setInterval(() => void poll(), POLL_INTERVAL_MS);

    let unlisten: (() => void) | undefined;
    let disposed = false;
    listen<number>(NM_CHALLENGE_EVENT, () => {
      void poll();
      if (document.hidden) {
        import('@tauri-apps/plugin-notification')
          .then(({ isPermissionGranted, requestPermission, sendNotification }) =>
            Promise.all([isPermissionGranted(), requestPermission()]).then(
              ([granted, requested]) => {
                if (granted || requested) {
                  sendNotification({
                    title: i18n.t('nmApproval.notifTitle'),
                    body: i18n.t('nmApproval.notifBody'),
                  });
                }
              },
            ),
          )
          .catch(() => {
            // Notifications being unavailable does not affect the approval flow
          });
      }
    }).then((fn) => {
      if (disposed) fn();
      else unlisten = fn;
    });

    return () => {
      disposed = true;
      unlisten?.();
      window.clearInterval(timer);
    };
  }, [enabled, poll]);

  /**
   * Submits a decision for the head-of-queue item. Removal follows server
   * confirmation: on failure the item stays queued for retry and the error
   * goes to a toast (a silently lost denial would strand the requester
   * until the TTL expires).
   */
  const respond = useCallback(
    async (
      txid: string,
      number: string,
      decision: 'approve' | 'deny' | 'panic',
    ): Promise<boolean> => {
      const item = queue.find((i) => i.txid === txid);
      if (!item) return false;
      try {
        const resp = await personaAPI.nmDecide(
          txid,
          number,
          item.context,
          decision,
          item.digits === 0,
        );
        if (!resp.success) {
          toast.error(resp.error || i18n.t('nmApproval.respondFailed'));
          return false;
        }
        setQueue((prev) => prev.filter((i) => i.txid !== txid));
        return true;
      } catch (err) {
        toast.error(err instanceof Error ? err.message : i18n.t('nmApproval.respondFailed'));
        return false;
      }
    },
    [queue],
  );

  return {
    /** The challenge currently awaiting a decision (head of queue), or null */
    pending: queue[0] ?? null,
    /** Number of challenges waiting */
    pendingCount: queue.length,
    respond,
  };
};
