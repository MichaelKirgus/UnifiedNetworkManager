/**
 * Task 1 (app-metrics-support) — shared {ip}/{port} substitution.
 * Extracted from health.ts's private copy so the health and metric engines
 * share one implementation; behavior-identical to what it replaces.
 */
import { substitutePlaceholders } from './placeholders';

describe('substitutePlaceholders (shared placeholders)', () => {
  it('replaces every occurrence of {ip} and {port}', () => {
    expect(substitutePlaceholders('http://{ip}:{port}/m?h={ip}', ['10.0.0.5'], ['9090'])).toBe(
      'http://10.0.0.5:9090/m?h=10.0.0.5',
    );
  });

  it('returns null when a referenced placeholder has no target value', () => {
    expect(substitutePlaceholders('http://{ip}/m', [], ['80'])).toBeNull();
    expect(substitutePlaceholders('http://{ip}:{port}/m', ['10.0.0.5'], [])).toBeNull();
    expect(substitutePlaceholders('http://{port}/m', [], [])).toBeNull();
  });

  it('leaves a template without placeholders unchanged even with empty arrays', () => {
    expect(substitutePlaceholders('http://static-host/m', [], [])).toBe('http://static-host/m');
  });

  it('substitutes only the placeholders actually referenced', () => {
    // {port} not referenced → an empty ports array is fine
    expect(substitutePlaceholders('http://{ip}/m', ['1.2.3.4'], [])).toBe('http://1.2.3.4/m');
  });
});