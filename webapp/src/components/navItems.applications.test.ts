import { describe, it, expect } from 'vitest';
import { NAV_ITEMS } from './navItems';

describe('Applications nav item', () => {
  it('is present and gated on apps:read', () => {
    const item = NAV_ITEMS.find((n) => n.to === '/applications');
    expect(item).toBeDefined();
    expect(item!.label).toBe('Applications');
    expect(item!.requiresPermission).toBe('apps:read');
  });
});