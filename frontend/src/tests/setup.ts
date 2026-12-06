import '@testing-library/jest-dom/vitest';

// Mock WebSocket for jsdom environment
class MockWebSocket {
  onopen: (() => void) | null = null;
  onmessage: ((ev: { data: string }) => void) | null = null;
  onclose: (() => void) | null = null;
  onerror: (() => void) | null = null;
  constructor(_url: string) {
    setTimeout(() => {
      this.onclose?.();
    }, 0);
  }
  close() {}
}

Object.defineProperty(globalThis, 'WebSocket', {
  writable: true,
  value: MockWebSocket,
});

// Mock ResizeObserver for Recharts ResponsiveContainer
globalThis.ResizeObserver = class {
  observe() {}
  unobserve() {}
  disconnect() {}
};
