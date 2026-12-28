import { fireEvent, render, screen } from '@testing-library/react';
import NmApprovalModal from './NmApprovalModal';
import type { NmOpenItem } from '@/types';

const item = (overrides: Partial<NmOpenItem> = {}): NmOpenItem => ({
  txid: 'tx-1',
  digits: 4,
  expires_at: Math.floor(Date.now() / 1000) + 90,
  context: {
    device_name: 'laptop',
    operation: 'export_credentials',
    initiated_at: '2026-12-28T00:00:00Z',
  },
  ...overrides,
});

describe('components/NmApprovalModal', () => {
  beforeEach(() => {
    jest.useFakeTimers();
  });

  afterEach(() => {
    jest.useRealTimers();
  });

  it('renders nothing without an item', () => {
    const { container } = render(<NmApprovalModal item={null} onRespond={jest.fn()} />);
    expect(container).toBeEmptyDOMElement();
  });

  it('requires the full number before approving a cross-device challenge', () => {
    const onRespond = jest.fn();
    render(<NmApprovalModal item={item({ pendingCount: 3 })} pendingCount={3} onRespond={onRespond} />);

    expect(screen.getByTestId('nm-context-device')).toHaveTextContent('laptop');
    expect(screen.getByTestId('nm-context-operation')).toHaveTextContent('export_credentials');
    expect(screen.getByTestId('nm-approve-button')).toBeDisabled();

    const input = screen.getByTestId('nm-number-input');
    fireEvent.change(input, { target: { value: '4a8b2' } });
    expect(input).toHaveValue('482');
    fireEvent.click(screen.getByTestId('nm-approve-button'));
    expect(onRespond).not.toHaveBeenCalled();

    fireEvent.change(input, { target: { value: '4829' } });
    expect(screen.getByTestId('nm-approve-button')).not.toBeDisabled();
    fireEvent.click(screen.getByTestId('nm-approve-button'));
    expect(onRespond).toHaveBeenCalledWith('tx-1', '4829', 'approve');

    onRespond.mockClear();
    fireEvent.keyDown(input, { key: 'Enter' });
    expect(onRespond).toHaveBeenCalledWith('tx-1', '4829', 'approve');
  });

  it('shows OIDC relying party and handles invalid timestamps and countdown', () => {
    const onRespond = jest.fn();
    render(
      <NmApprovalModal
        item={item({
          context: {
            device_name: 'laptop',
            operation: 'oidc_authorize',
            initiated_at: 'not-a-date',
            relying_party: {
              client_id: 'client-7',
              client_name: 'Example RP',
              originating_ip: '203.0.113.5',
            },
          },
        })}
        onRespond={onRespond}
      />,
    );

    expect(screen.getByTestId('nm-context-rp')).toHaveTextContent('Example RP');
    expect(screen.getByTestId('nm-context-time')).toHaveTextContent('not-a-date');

    fireEvent.change(screen.getByTestId('nm-number-input'), { target: { value: '1234' } });
    fireEvent.click(screen.getByTestId('nm-deny-button'));
    expect(onRespond).toHaveBeenCalledWith('tx-1', '1234', 'deny');

    onRespond.mockClear();
    fireEvent.click(screen.getByTestId('nm-panic-button'));
    expect(onRespond).toHaveBeenCalledWith('tx-1', '1234', 'panic');

    onRespond.mockClear();
    fireEvent.keyDown(window, { key: 'Escape' });
    expect(onRespond).toHaveBeenCalledWith('tx-1', '', 'deny');
  });

  it('treats backdrop click as deny, and inner clicks as non-deny', () => {
    const onRespond = jest.fn();
    render(<NmApprovalModal item={item()} onRespond={onRespond} />);
    const backdrop = screen.getByTestId('nm-approval-modal');

    fireEvent.mouseDown(backdrop.querySelector('.rounded-lg') as Element);
    expect(onRespond).not.toHaveBeenCalled();

    fireEvent.mouseDown(backdrop);
    expect(onRespond).toHaveBeenCalledWith('tx-1', '', 'deny');
  });

  it('allows direct approve/deny/panic on same-device downgrades', () => {
    const onRespond = jest.fn();
    render(<NmApprovalModal item={item({ digits: 0 })} onRespond={onRespond} />);

    expect(screen.queryByTestId('nm-number-input')).not.toBeInTheDocument();
    expect(screen.getByTestId('nm-approve-button')).not.toBeDisabled();

    fireEvent.click(screen.getByTestId('nm-approve-button'));
    expect(onRespond).toHaveBeenLastCalledWith('tx-1', '', 'approve');
    fireEvent.click(screen.getByTestId('nm-deny-button'));
    expect(onRespond).toHaveBeenLastCalledWith('tx-1', '', 'deny');
    fireEvent.click(screen.getByTestId('nm-panic-button'));
    expect(onRespond).toHaveBeenLastCalledWith('tx-1', '', 'panic');
  });
});
