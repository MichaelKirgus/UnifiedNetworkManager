/**
 * Unit tests for the diagnostics panel formatters (Task 3).
 * Pure functions — node environment, no docblock needed.
 */
import { describe, expect, it } from 'vitest';
import { STATUS_LABELS, formatByteCount, formatDurationMs, formatLatencyMs } from './format';

describe('formatDurationMs', () => {
  it('renders undefined as an em dash', () => {
    expect(formatDurationMs(undefined)).toBe('—');
  });

  it('renders sub-second values as whole milliseconds', () => {
    expect(formatDurationMs(0)).toBe('0 ms');
    expect(formatDurationMs(500)).toBe('500 ms');
    expect(formatDurationMs(999)).toBe('999 ms');
  });

  it('renders >= 1000 ms as one-decimal seconds', () => {
    expect(formatDurationMs(1000)).toBe('1.0 s');
    expect(formatDurationMs(1234)).toBe('1.2 s');
    expect(formatDurationMs(60000)).toBe('60.0 s');
  });
});

describe('formatLatencyMs', () => {
  it('renders null as an em dash', () => {
    expect(formatLatencyMs(null)).toBe('—');
  });

  it('renders one decimal plus " ms"', () => {
    expect(formatLatencyMs(0)).toBe('0.0 ms');
    expect(formatLatencyMs(5.5)).toBe('5.5 ms');
    expect(formatLatencyMs(12.34)).toBe('12.3 ms');
  });
});

describe('formatByteCount', () => {
  it('renders values below 1 KB as whole bytes', () => {
    expect(formatByteCount(0)).toBe('0 B');
    expect(formatByteCount(512)).toBe('512 B');
    expect(formatByteCount(1023)).toBe('1023 B');
  });

  it('renders KB and above with one decimal (1024-based)', () => {
    expect(formatByteCount(1024)).toBe('1.0 KB');
    expect(formatByteCount(1536)).toBe('1.5 KB');
    expect(formatByteCount(15360)).toBe('15.0 KB');
    expect(formatByteCount(1048576)).toBe('1.0 MB');
    expect(formatByteCount(10737418240)).toBe('10.0 GB');
  });
});

describe('STATUS_LABELS', () => {
  it('maps the four run statuses to display labels', () => {
    expect(STATUS_LABELS).toEqual({ ok: 'OK', error: 'Error', timeout: 'Timeout', rejected: 'Rejected' });
  });
});
