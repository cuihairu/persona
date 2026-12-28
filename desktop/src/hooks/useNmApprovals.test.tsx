import { renderHook, act } from '@testing-library/react';
import toast from 'react-hot-toast';
import { useNmApprovals, NM_CHALLENGE_EVENT } from './useNmApprovals';
import { personaAPI } from '@/utils/api';
import type { NmOpenItem } from '@/types';

type ListenHandler = (event: { payload: number }) => void;

const listenMock = jest.fn<
  Promise<(cb: ListenHandler) => void>,
  [string, ListenHandler]
>();
let capturedHandler: ListenHandler | null = null;
let unlistenMock = jest.fn();

const notificationMock = {
  isPermissionGranted: jest.fn().mockResolvedValue(true),
  requestPermission: jest.fn().mockResolvedValue(true),
  sendNotification: jest.fn(),
};

jest.mock('react-hot-toast', () => ({
  __esModule: true,
  default: { success: jest.fn(), error: jest.fn() },
}));

jest.mock('@tauri-apps/api/event', () => ({
  listen: (event: string, handler: ListenHandler) => listenMock(event, handler),
}));

jest.mock('@tauri-apps/plugin-notification', () => notificationMock);

jest.mock('@/utils/api', () => ({
  personaAPI: {
    nmOpen: jest.fn(),
    nmDecide: jest.fn(),
  },
}));

const now = () => Math.floor(Date.now() / 1000);

const makeItem = (overrides: Partial<NmOpenItem> = {}): NmOpenItem => ({
  txid: 'tx-1',
  digits: 4,
  expires_at: now() + 120,
  context: {
    device_name: 'laptop',
    operation: 'export_credentials',
    initiated_at: '2026-12-28T00:00:00Z',
  },
  ...overrides,
});

const nmOpen = personaAPI.nmOpen as jest.Mock;
const nmDecide = personaAPI.nmDecide as jest.Mock;
const toastError = toast.error as jest.Mock;

const flush = async () => {
  await act(async () => {
    await Promise.resolve();
    await Promise.resolve();
  });
};

describe('hooks/useNmApprovals', () => {
  beforeEach(() => {
    jest.useFakeTimers();
    capturedHandler = null;
    unlistenMock = jest.fn();
    notificationMock.isPermissionGranted.mockReset().mockResolvedValue(true);
    notificationMock.requestPermission.mockReset().mockResolvedValue(true);
    notificationMock.sendNotification.mockReset();
    listenMock.mockReset().mockImplementation(async (_event, handler) => {
      capturedHandler = handler;
      return unlistenMock;
    });
    nmOpen.mockReset().mockResolvedValue({ success: true, data: [] });
    nmDecide.mockReset().mockResolvedValue({ success: true, data: { status: 'approved' } });
    toastError.mockReset();
    Object.defineProperty(document, 'hidden', { configurable: true, value: false });
  });

  afterEach(() => {
    jest.useRealTimers();
  });

  it('does not subscribe or poll when disabled, and clears the queue', async () => {
    const { rerender } = renderHook((enabled: boolean) => useNmApprovals(enabled), {
      initialProps: false,
    });
    expect(listenMock).not.toHaveBeenCalled();
    expect(nmOpen).not.toHaveBeenCalled();

    rerender(true);
    await flush();
    expect(nmOpen).toHaveBeenCalled();
    expect(listenMock).toHaveBeenCalledWith(NM_CHALLENGE_EVENT, expect.any(Function));

    rerender(false);
    await flush();
    expect(unlistenMock).toHaveBeenCalled();
    expect(listenMock).toHaveBeenCalledTimes(1);
  });

  it('deduplicates inbox items and drops expired or answered ones', async () => {
    const live = makeItem({ txid: 'tx-live' });
    const fresh = makeItem({ txid: 'tx-new' });
    nmOpen
      .mockResolvedValueOnce({
        success: true,
        data: [live, makeItem({ txid: 'tx-old', expires_at: now() - 10 })],
      })
      .mockResolvedValueOnce({ success: true, data: [live, fresh] })
      .mockResolvedValueOnce({ success: true, data: [fresh] });

    const { result } = renderHook(() => useNmApprovals(true));
    await flush();
    expect(result.current.pending?.txid).toBe('tx-live');
    expect(result.current.pendingCount).toBe(2);

    await act(async () => {
      jest.advanceTimersByTime(10_000);
      await Promise.resolve();
      await Promise.resolve();
    });
    expect(result.current.pendingCount).toBe(2);
    expect(result.current.pending?.txid).toBe('tx-live');

    await act(async () => {
      jest.advanceTimersByTime(10_000);
      await Promise.resolve();
      await Promise.resolve();
    });
    expect(result.current.pendingCount).toBe(1);
    expect(result.current.pending?.txid).toBe('tx-new');
  });

  it('swallows poll failures and skips overlapping polls', async () => {
    let resolveFirst!: (value: unknown) => void;
    const first = new Promise((resolve) => {
      resolveFirst = resolve;
    });
    nmOpen
      .mockReturnValueOnce(first)
      .mockResolvedValueOnce({ success: false, error: 'down' })
      .mockResolvedValue({ success: true, data: [] });

    const { result } = renderHook(() => useNmApprovals(true));
    expect(nmOpen).toHaveBeenCalledTimes(1);

    await act(async () => {
      jest.advanceTimersByTime(10_000);
      await Promise.resolve();
    });
    expect(nmOpen).toHaveBeenCalledTimes(1);

    await act(async () => {
      resolveFirst({ success: true, data: [makeItem()] });
      await Promise.resolve();
      await Promise.resolve();
    });
    expect(result.current.pending?.txid).toBe('tx-1');

    await act(async () => {
      jest.advanceTimersByTime(10_000);
      await Promise.resolve();
      await Promise.resolve();
    });
    expect(nmOpen).toHaveBeenCalledTimes(2);
    expect(result.current.pending?.txid).toBe('tx-1');

    await act(async () => {
      jest.advanceTimersByTime(10_000);
      await Promise.resolve();
      await Promise.resolve();
    });
    expect(nmOpen).toHaveBeenCalledTimes(3);
    expect(result.current.pending).toBeNull();
  });

  it('polls on challenge event and notifies only when hidden and permitted', async () => {
    const { unmount } = renderHook(() => useNmApprovals(true));
    await flush();
    const handler = capturedHandler as ListenHandler;
    nmOpen.mockClear();

    Object.defineProperty(document, 'hidden', { configurable: true, value: true });
    notificationMock.isPermissionGranted.mockResolvedValue(false);
    notificationMock.requestPermission.mockResolvedValue(true);
    await act(async () => {
      handler({ payload: 482913 });
      await Promise.resolve();
      await Promise.resolve();
    });
    expect(nmOpen).toHaveBeenCalledTimes(1);
    expect(notificationMock.sendNotification).toHaveBeenCalledTimes(1);

    notificationMock.isPermissionGranted.mockResolvedValue(false);
    notificationMock.requestPermission.mockResolvedValue(false);
    await act(async () => {
      handler({ payload: 482913 });
      await Promise.resolve();
      await Promise.resolve();
    });
    expect(notificationMock.sendNotification).toHaveBeenCalledTimes(1);

    notificationMock.requestPermission.mockRejectedValue(new Error('denied'));
    await act(async () => {
      handler({ payload: 482913 });
      await Promise.resolve();
      await Promise.resolve();
      await Promise.resolve();
    });
    expect(nmOpen).toHaveBeenCalledTimes(3);
    unmount();
  });

  it('disposes a late listen registration on unmount', async () => {
    let resolveListen!: (fn: () => void) => void;
    listenMock.mockImplementationOnce(
      () =>
        new Promise((resolve) => {
          resolveListen = resolve;
        }),
    );
    const { unmount } = renderHook(() => useNmApprovals(true));
    unmount();
    await act(async () => {
      resolveListen(unlistenMock);
      await Promise.resolve();
    });
    expect(unlistenMock).toHaveBeenCalledTimes(1);
  });

  it('respond returns false for unknown items and reports failures via toast', async () => {
    const { result } = renderHook(() => useNmApprovals(true));
    await flush();

    await act(async () => {
      expect(await result.current.respond('missing', '1234', 'approve')).toBe(false);
    });
    expect(nmDecide).not.toHaveBeenCalled();

    nmOpen.mockResolvedValueOnce({ success: true, data: [makeItem({ digits: 0 })] });
    await act(async () => {
      jest.advanceTimersByTime(10_000);
      await Promise.resolve();
      await Promise.resolve();
    });
    expect(result.current.pending?.txid).toBe('tx-1');

    nmDecide.mockResolvedValueOnce({ success: false });
    await act(async () => {
      expect(await result.current.respond('tx-1', '1234', 'deny')).toBe(false);
    });
    expect(toastError).toHaveBeenCalledTimes(1);
    expect(result.current.pending?.txid).toBe('tx-1');

    nmDecide.mockResolvedValueOnce({ success: false, error: 'stale' });
    await act(async () => {
      expect(await result.current.respond('tx-1', '1234', 'deny')).toBe(false);
    });
    expect(toastError).toHaveBeenLastCalledWith('stale');

    nmDecide.mockRejectedValueOnce(new Error('network down'));
    await act(async () => {
      expect(await result.current.respond('tx-1', '1234', 'approve')).toBe(false);
    });
    expect(toastError).toHaveBeenLastCalledWith('network down');
    expect(result.current.pending?.txid).toBe('tx-1');

    nmDecide.mockClear();
    await act(async () => {
      expect(await result.current.respond('tx-1', '', 'approve')).toBe(true);
    });
    expect(nmDecide).toHaveBeenCalledWith(
      'tx-1',
      '',
      expect.objectContaining({ operation: 'export_credentials' }),
      'approve',
      true,
    );
    expect(result.current.pending).toBeNull();
  });
});
