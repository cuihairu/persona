

const mockInvoke = jest.fn();

jest.mock('@tauri-apps/api/core', () => ({
  invoke: (...args: any[]) => mockInvoke(...args),
}));

export function setupMocks() {
    beforeEach(() => {
    mockInvoke.mockReset();
  });
}

export { mockInvoke };
