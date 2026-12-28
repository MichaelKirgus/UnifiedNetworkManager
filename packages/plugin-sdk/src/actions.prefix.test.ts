import { createRegistry, validatePermissionDeclarations, isDestructiveActionId } from './actions';

describe('isDestructiveActionId', () => {
  it('matches the destructive verbs, case-insensitively', () => {
    for (const id of ['vms.kill', 'storage.unmount', 'firewall.rule.delete', 'ntp.server.remove', 'vms.nic-detach', 'config.reset']) {
      expect(isDestructiveActionId(id)).toBe(true);
    }
    for (const id of ['containers.start', 'pools.list', 'storage.snapshot', 'alerts.dismiss', 'bootenv.keep']) {
      expect(isDestructiveActionId(id)).toBe(false);
    }
  });
});

describe('validatePermissionDeclarations', () => {
  it('throws listing violating ids when a declaration is outside the prefix', () => {
    expect(() => validatePermissionDeclarations('truenas', [
      { id: 'a', requiredPermission: 'truenas:write' },
      { id: 'b', requiredPermission: 'other:write' },
    ])).toThrow(/b/);
  });
  it('throws when a dangerous action shares a domain-level permission (the nginxpm anti-pattern)', () => {
    expect(() => validatePermissionDeclarations('npm', [
      { id: 'proxyhost.delete', riskLevel: 'dangerous', requiredPermission: 'npm:write' },
    ])).toThrow(/proxyhost\.delete/);
  });
  it('throws when a dangerous action declares nothing', () => {
    expect(() => validatePermissionDeclarations('npm', [
      { id: 'proxyhost.delete', riskLevel: 'dangerous' },
    ])).toThrow(/proxyhost\.delete/);
  });
  it('throws when a destructive-id action shares the domain id (the vms.kill class)', () => {
    expect(() => validatePermissionDeclarations('truenas', [
      { id: 'vms.kill', riskLevel: 'write', requiredPermission: 'truenas:write' },
    ])).toThrow(/vms\.kill/);
  });
  it('throws when a destructive-id action has no riskLevel at all (fail closed — ruling 1)', () => {
    expect(() => validatePermissionDeclarations('truenas', [
      { id: 'vms.kill' },
    ])).toThrow(/vms\.kill/);
  });
  it('passes when dangerous + destructive actions declare per-action ids and plain writes share :write', () => {
    expect(() => validatePermissionDeclarations('truenas', [
      { id: 'system.reboot', riskLevel: 'dangerous', requiredPermission: 'truenas:system.reboot' },
      { id: 'vms.kill', riskLevel: 'write', requiredPermission: 'truenas:vms.kill' },
      { id: 'containers.start', riskLevel: 'write', requiredPermission: 'truenas:write' },
      { id: 'pools.list', riskLevel: 'read' },
    ])).not.toThrow();
  });
  it('createRegistry without opts is unchanged (backward compat)', () => {
    const reg = createRegistry([{ id: 'a', label: 'A', requiredPermission: 'free:form' } as never]);
    expect(reg.getAction('a')).toBeDefined();
  });
  it('createRegistry with a mismatched prefix throws at construction (fail-fast)', () => {
    expect(() => createRegistry([{ id: 'a', label: 'A', riskLevel: 'dangerous', requiredPermission: 'wrong:x' } as never], { permissionPrefix: 'right' })).toThrow();
  });
});
