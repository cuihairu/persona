import { renderHook, act } from '@testing-library/react';
import { useNmAuthorization, type NmGateOutcome } from './useNmAuthorization';
import { personaAPI } from '@/utils/api';
import type { NmCreateOutcome, NmStatusOutcome } from '@/types';

jest.mock('@/utils/api', () => ({
  personaAPI: {
    nmCreate: jest.fn(),
    nmStatus: jest.fn(),
  },
}));

const nmCreate = personaAPI.nmCreate as jest.Mock;
const nmStatus = personaAPI.nmStatus as jest.Mock;

const challenge: NmCreateOutcome = {
  txid: 'tx-auth-1',
  number: '482913',
  digits: 6,
  expires_at: '2026-12-28T00:02:00Z',
  approver_device: 'phone-1',
};

const status = (overrides: Partial<NmStatusOutcome>): NmStatusOutcome => ({
  txid: 'tx-auth-1',
  status: 'pending',
  attempts_left: 3,
  verified: true,
  decided_at: null,
  ...overrides,
});

const flush = async () => {
  await act(async () => {
    await Promise.resolve();
    await Promise.resolve();
  });
};

const tick = async (ms = 2000) => {
  await act(async () => {
    jest.advanceTimersByTime(ms);
    await Promise.resolve();
    await Promise.resolve();
  });
};

const start = async () => {
  const { result, unmount } = renderHook(() => useNmAuthorization());
  let promise!: Promise<NmGateOutcome>;
  await act(async () => {
    promise = result.current.authorize('export_credentials', 'phone-1');
    await Promise.resolve();
    await Promise.resolve();
  });
  return { result, promise, unmount };
};

describe('hooks/useNmAuthorization', () => {
  beforeEach(() => {
    jest.useFakeTimers();
    nmCreate.mockReset().mockResolvedValue({ success: true, data: challenge });
    nmStatus.mockReset();
  });

  afterEach(() => {
    jest.useRealTimers();
  });

  it('fails closed when challenge creation fails or returns no data', async () => {
    nmCreate.mockResolvedValueOnce({ success: false, error: 'peer offline' });
    const { result } = renderHook(() => useNmAuthorization());
    let outcome!: NmGateOutcome;
    await act(async () => {
      outcome = await result.current.authorize('export_credentials', 'phone-1');
    });
    expect(outcome).toEqual({ approved: false, reason: 'error', message: 'peer offline' });

    nmCreate.mockResolvedValueOnce({ success: true, data: null });
    await act(async () => {
      outcome = await result.current.authorize('export_credentials', 'phone-1');
    });
    expect(outcome).toEqual({ approved: false, reason: 'error', message: 'challenge creation failed' });
    expect(result.current.challenge).toBeNull();
  });

  it('exposes the challenge and approves only a verified decision', async () => {
    nmStatus.mockResolvedValue({ success: true, data: status({ status: 'approved', verified: true }) });
    const { result, promise, unmount } = await start();
    expect(result.current.challenge?.number).toBe('482913');

    await tick();
    await expect(promise).resolves.toEqual({ approved: true });
    await flush();
    expect(result.current.challenge).toBeNull();
    unmount();
  });

  it('rejects an approved decision whose signature did not verify', async () => {
    nmStatus.mockResolvedValue({ success: true, data: status({ status: 'approved', verified: false }) });
    const { promise, unmount } = await start();
    await tick();
    await expect(promise).resolves.toEqual({
      approved: false,
      reason: 'error',
      message: 'decision signature verification failed',
    });
    unmount();
  });

  it.each([
    ['denied', 'denied'],
    ['panicked', 'panicked'],
    ['failed', 'failed'],
    ['expired', 'expired'],
  ] as const)('resolves unapproved on %s status', async (serverStatus, reason) => {
    nmStatus.mockResolvedValue({ success: true, data: status({ status: serverStatus }) });
    const { promise, unmount } = await start();
    await tick();
    await expect(promise).resolves.toEqual({ approved: false, reason });
    unmount();
  });

  it('keeps polling through transient failures until a verdict arrives', async () => {
    nmStatus
      .mockResolvedValueOnce({ success: false, error: 'offline' })
      .mockResolvedValueOnce({ success: true, data: null })
      .mockRejectedValueOnce(new Error('network'))
      .mockResolvedValue({ success: true, data: status({ status: 'denied' }) });
    const { promise, unmount } = await start();

    await tick();
    await tick();
    await tick();
    await tick();
    await expect(promise).resolves.toEqual({ approved: false, reason: 'denied' });
    expect(nmStatus).toHaveBeenCalledTimes(4);
    unmount();
  });

  it('expires after the TTL deadline', async () => {
    nmStatus.mockResolvedValue({ success: true, data: status({}) });
    const startedAt = Date.now();
    const { promise, unmount } = await start();
    const clock = jest.spyOn(Date, 'now').mockReturnValue(startedAt + 126_000);
    try {
      await tick();
      await expect(promise).resolves.toEqual({ approved: false, reason: 'expired' });
      expect(nmStatus).not.toHaveBeenCalled();
    } finally {
      clock.mockRestore();
    }
    unmount();
  });

  it('cancels an active gate and ignores cancel when idle', async () => {
    const { result, promise, unmount } = await start();
    await act(async () => {
      result.current.cancel();
      await Promise.resolve();
    });
    await expect(promise).resolves.toEqual({ approved: false, reason: 'cancelled' });
    expect(result.current.challenge).toBeNull();

    await act(async () => {
      result.current.cancel();
    });
    expect(nmStatus).not.toHaveBeenCalled();
    unmount();
  });
});
