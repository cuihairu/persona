import { useCallback, useEffect, useRef, useState } from 'react';
import { personaAPI } from '@/utils/api';
import type { NmCreateOutcome } from '@/types';

export type NmGateOutcome =
  | { approved: true }
  | { approved: false; reason: 'denied' | 'panicked' | 'expired' | 'failed' | 'cancelled' | 'error'; message?: string };

type Phase =
  | { kind: 'idle' }
  | { kind: 'active'; challenge: NmCreateOutcome; approverDevice: string }
  | { kind: 'done' };

const STATUS_POLL_MS = 2000;
const TTL_MS = 120_000; // matches core NM_TTL_SECS

/**
 * Requester-side number-matching gate (docs/design/number-matching.md):
 * `authorize(operation, approverDevice)` creates a challenge, the UI shows
 * the returned number (big, prominent) while this hook polls the relay for
 * the signed decision. The decision is accepted only when the local
 * signature verification passed (`verified` — the relay's verdict field is
 * never trusted alone). Denial/panic/expiry/poll-failure resolve
 * unapproved; the caller must not proceed.
 */
export const useNmAuthorization = () => {
  const [phase, setPhase] = useState<Phase>({ kind: 'idle' });
  const resolverRef = useRef<((outcome: NmGateOutcome) => void) | null>(null);
  const settle = useCallback((outcome: NmGateOutcome) => {
    resolverRef.current?.(outcome);
    resolverRef.current = null;
    setPhase({ kind: 'done' });
  }, []);

  const active = phase.kind === 'active' ? phase : null;

  useEffect(() => {
    if (!active) return;
    const started = Date.now();
    const timer = window.setInterval(async () => {
      if (Date.now() - started > TTL_MS + 5000) {
        settle({ approved: false, reason: 'expired' });
        return;
      }
      try {
        const resp = await personaAPI.nmStatus(active.challenge.txid, active.approverDevice);
        if (!resp.success || !resp.data) {
          return; // transient; keep polling until the TTL deadline
        }
        const { status, verified } = resp.data;
        if (status === 'approved' && verified) {
          settle({ approved: true });
        } else if (status === 'approved' && !verified) {
          settle({ approved: false, reason: 'error', message: 'decision signature verification failed' });
        } else if (status === 'denied') {
          settle({ approved: false, reason: 'denied' });
        } else if (status === 'panicked') {
          settle({ approved: false, reason: 'panicked' });
        } else if (status === 'failed' || status === 'expired') {
          settle({ approved: false, reason: status as 'failed' | 'expired' });
        }
      } catch {
        // network hiccup: keep polling until the deadline
      }
    }, STATUS_POLL_MS);
    return () => window.clearInterval(timer);
  }, [active, settle]);

  const authorize = useCallback(
    async (operation: string, approverDevice: string): Promise<NmGateOutcome> => {
      const resp = await personaAPI.nmCreate(approverDevice, operation);
      if (!resp.success || !resp.data) {
        return { approved: false, reason: 'error', message: resp.error ?? 'challenge creation failed' };
      }
      const outcome = await new Promise<NmGateOutcome>((resolve) => {
        resolverRef.current = resolve;
        setPhase({ kind: 'active', challenge: resp.data!, approverDevice });
      });
      return outcome;
    },
    [],
  );

  const cancel = useCallback(() => {
    if (active) settle({ approved: false, reason: 'cancelled' });
  }, [active, settle]);

  return {
    /** The active challenge to display (null when no gate is running) */
    challenge: active?.challenge ?? null,
    authorize,
    cancel,
  };
};
