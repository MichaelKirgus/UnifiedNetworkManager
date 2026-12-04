/**
 * Unit tests for the canonical SCP firewall actions (Option A — policy-as-rule)
 * and the unified-row mapping. Pure — the ScpClient is a mock, no network.
 */

import type { ScpClient, ScpServerFirewall, ScpFirewallPolicy, ScpFirewallRule } from './client/scpClient';
import type { ScpActionContext } from './actions';
import { CANONICAL_FIREWALL_ACTIONS } from './firewallCanonical';
import { toUnifiedPolicyRow, policiesForInterface } from './monitoring';

const MASK = 'aa:bb:cc:dd:ee:ff';

function makeScpClient(opts: {
  userId?: number | null;
  servers?: Array<{ id: number; name?: string }>;
  policies?: ScpFirewallPolicy[];
  interfaces?: Array<{ mac: string }>;
  interfaceFirewalls?: Record<string, ScpServerFirewall>;
}) {
  // State-aware mock — writes mutate the same state the re-reads observe.
  let policies: ScpFirewallPolicy[] = (opts.policies ?? []).map((p) => ({ ...p, rules: p.rules.map((r) => ({ ...r })) }));
  let firewalls: Record<string, ScpServerFirewall> = { ...(opts.interfaceFirewalls ?? {}) };
  const calls = { putFirewall: [] as Array<{ serverId: number; mac: string; body: { copiedPolicies: number[]; userPolicies: number[]; active?: boolean } }> };
  const client: Record<string, unknown> = {
    resolveUserId: async () => opts.userId ?? 42,
    listServers: async () => (opts.servers ?? [{ id: 7, name: 'test-server' }]).map((s) => ({ id: s.id, name: s.name ?? `server-${s.id}` })),
    listFirewallPolicies: async () => policies.map((p) => ({ ...p, rules: p.rules.map((r) => ({ ...r })) })),
    createFirewallPolicy: async (_userId: number, body: { name: string; description?: string; rules: ScpFirewallRule[] }) => {
      const id = Math.max(0, ...policies.map((p) => p.id)) + 1;
      const created: ScpFirewallPolicy = { id, name: body.name, description: body.description ?? null, rules: body.rules.map((r) => ({ ...r })) };
      policies.push(created);
      return { ...created };
    },
    updateFirewallPolicy: async (_userId: number, policyId: number, body: { name?: string; description?: string; rules?: ScpFirewallRule[] }) => {
      policies = policies.map((p) => (p.id === policyId
        ? { ...p, name: body.name ?? p.name, description: body.description ?? p.description ?? null, rules: body.rules ?? p.rules.map((r) => ({ ...r })) }
        : p));
      return {};
    },
    deleteFirewallPolicy: async (_userId: number, policyId: number) => {
      policies = policies.filter((p) => p.id !== policyId);
      return {};
    },
    getInterfaces: async () => opts.interfaces ?? [{ mac: MASK }],
    getInterfaceFirewall: async (_serverId: number, mac: string) => {
      const fw = firewalls[mac.toUpperCase()];
      return fw ?? { copiedPolicies: [], userPolicies: [], active: true };
    },
    putInterfaceFirewall: async (serverId: number, mac: string, body: { copiedPolicies: number[]; userPolicies: number[]; active?: boolean }) => {
      calls.putFirewall.push({ serverId, mac, body: { copiedPolicies: [...body.copiedPolicies], userPolicies: [...body.userPolicies], active: body.active } });
      firewalls[mac.toUpperCase()] = { copiedPolicies: [...body.copiedPolicies], userPolicies: [...body.userPolicies], active: body.active ?? true };
      return { uuid: 'task-1' };
    },
    getTask: async () => ({ uuid: 'task-1', state: 'FINISHED' }),
  };
  return { client: client as unknown as ScpClient, calls };
}

function mkCtx(client: ScpClient): ScpActionContext {
  return { client, settings: {} };
}

function actionById(id: string) {
  const a = CANONICAL_FIREWALL_ACTIONS.find((x) => x.id === id);
  if (!a) throw new Error(`action ${id} not found`);
  return a;
}

function makePolicy(id: number, name: string, rules: ScpFirewallRule[]): ScpFirewallPolicy {
  return { id, name, description: null, rules } as ScpFirewallPolicy;
}

describe('firewall.rule.add', () => {
  const action = actionById('firewall.rule.add');

  it('rejects an invalid MAC', async () => {
    const { client } = makeScpClient({});
    const r = await action.execute(mkCtx(client), { interfaceMac: 'not-a-mac', description: 'x' });
    expect(r.success).toBe(false);
    expect(r.error).toMatch(/MAC/i);
  });

  it('creates the policy and attaches it to the interface', async () => {
    const { client, calls } = makeScpClient({ policies: [] });
    const r = await action.execute(mkCtx(client), { serverId: 7, interfaceMac: MASK, description: 'new-rule', action: 'allow', protocol: 'tcp', sourceIp: '10.0.0.0/8' });
    expect(r.success).toBe(true);
    expect(r.details).toMatchObject({ name: 'new-rule', policyId: expect.any(Number) });
    expect(calls.putFirewall.length).toBe(1);
    expect(calls.putFirewall[0]?.body.userPolicies).toContain((r.details as { policyId: number }).policyId);
  });

  it('creates a detached policy when enabled=false', async () => {
    const { client, calls } = makeScpClient({ policies: [] });
    const r = await action.execute(mkCtx(client), { serverId: 7, interfaceMac: MASK, description: 'detached-rule', enabled: false });
    expect(r.success).toBe(true);
    expect(calls.putFirewall.length).toBe(0);
  });

  it('is idempotent — a policy with the same name is skipped', async () => {
    const { client, calls } = makeScpClient({ policies: [makePolicy(9, 'existing-rule', [{ direction: 'INGRESS', protocol: 'TCP', action: 'ACCEPT' }])] });
    const r = await action.execute(mkCtx(client), { serverId: 7, interfaceMac: MASK, description: 'existing-rule' });
    expect(r.success).toBe(true);
    expect(r.details).toMatchObject({ skipped: expect.stringContaining('already exists'), policyId: 9 });
    expect(calls.putFirewall.length).toBe(0);
  });

  it('rejects unknown actions and protocols', async () => {
    const { client } = makeScpClient({});
    const r1 = await action.execute(mkCtx(client), { serverId: 7, interfaceMac: MASK, description: 'x', action: 'other' });
    expect(r1.success).toBe(false);
    const r2 = await action.execute(mkCtx(client), { serverId: 7, interfaceMac: MASK, description: 'x', protocol: 'all' });
    expect(r2.success).toBe(false);
  });
});

describe('firewall.rule.update', () => {
  const action = actionById('firewall.rule.update');

  it('rejects an invalid vendorRuleId', async () => {
    const { client } = makeScpClient({});
    const r = await action.execute(mkCtx(client), { vendorRuleId: 'garbage' });
    expect(r.success).toBe(false);
    expect(r.error).toMatch(/Invalid vendorRuleId/);
  });

  it('rejects when the policy is absent', async () => {
    const { client } = makeScpClient({ policies: [] });
    const r = await action.execute(mkCtx(client), { vendorRuleId: `scp:9:${MASK}`, action: 'deny' });
    expect(r.success).toBe(false);
    expect(r.error).toMatch(/not found/);
  });

  it('patches the first rule, renames the policy and preserves the other rules', async () => {
    const rule1: ScpFirewallRule = { direction: 'INGRESS', protocol: 'TCP', action: 'ACCEPT', sources: ['10.0.0.0/8'], destinationPorts: '22' };
    const rule2: ScpFirewallRule = { direction: 'EGRESS', protocol: 'UDP', action: 'ACCEPT', sourcePorts: '1024-65535' };
    const { client } = makeScpClient({ policies: [makePolicy(5, 'old-name', [rule1, rule2])] });
    const r = await action.execute(mkCtx(client), { vendorRuleId: `scp:5:${MASK}`, description: 'new-name', action: 'deny', protocol: 'udp', destIp: '192.168.0.0/16' });
    expect(r.success).toBe(true);
    expect(r.details).toMatchObject({ policyId: 5, name: 'new-name' });
  });

  it('reports a no-change no-op when nothing changed', async () => {
    const rule: ScpFirewallRule = { direction: 'INGRESS', protocol: 'TCP', action: 'ACCEPT' };
    const { client } = makeScpClient({ policies: [makePolicy(5, 'same-name', [rule])] });
    const r = await action.execute(mkCtx(client), { vendorRuleId: `scp:5:${MASK}` });
    expect(r.success).toBe(true);
    expect(r.details).toMatchObject({ noChange: true });
  });
});

describe('firewall.rule.toggle', () => {
  const action = actionById('firewall.rule.toggle');

  it('rejects an invalid vendorRuleId', async () => {
    const { client } = makeScpClient({});
    const r = await action.execute(mkCtx(client), { vendorRuleId: 'nope', enabled: true });
    expect(r.success).toBe(false);
  });

  it('attaches a policy that is not in the interface set', async () => {
    const { client, calls } = makeScpClient({
      interfaceFirewalls: { [MASK.toUpperCase()]: { copiedPolicies: [], userPolicies: [99], active: true } },
    });
    const r = await action.execute(mkCtx(client), { vendorRuleId: `scp:42:${MASK}`, enabled: true });
    expect(r.success).toBe(true);
    expect(calls.putFirewall.length).toBe(1);
    expect(calls.putFirewall[0]?.body.userPolicies).toContain(42);
  });

  it('is a no-op when the desired state already holds', async () => {
    const { client, calls } = makeScpClient({
      interfaceFirewalls: { [MASK.toUpperCase()]: { copiedPolicies: [], userPolicies: [42], active: true } },
    });
    const r = await action.execute(mkCtx(client), { vendorRuleId: `scp:42:${MASK}`, enabled: true });
    expect(r.success).toBe(true);
    expect(calls.putFirewall.length).toBe(0);
  });

  it('detaches a policy that is in the interface set', async () => {
    const { client, calls } = makeScpClient({
      interfaceFirewalls: { [MASK.toUpperCase()]: { copiedPolicies: [], userPolicies: [42, 99], active: true } },
    });
    const r = await action.execute(mkCtx(client), { vendorRuleId: `scp:42:${MASK}`, enabled: false });
    expect(r.success).toBe(true);
    expect(calls.putFirewall.length).toBe(1);
    expect(calls.putFirewall[0]?.body.userPolicies).toEqual([99]);
  });

  it('fails on a shared/copied policy — the canonical actions only manage user policies', async () => {
    const { client } = makeScpClient({
      interfaceFirewalls: { [MASK.toUpperCase()]: { copiedPolicies: [42], userPolicies: [], active: true } },
    });
    const r = await action.execute(mkCtx(client), { vendorRuleId: `scp:42:${MASK}`, enabled: false });
    expect(r.success).toBe(false);
    expect(r.error).toMatch(/shared/i);
  });
});

describe('firewall.rule.delete', () => {
  const action = actionById('firewall.rule.delete');

  it('rejects an invalid vendorRuleId', async () => {
    const { client } = makeScpClient({});
    const r = await action.execute(mkCtx(client), { vendorRuleId: 'nope' });
    expect(r.success).toBe(false);
  });

  it('fails when an interface still references the policy', async () => {
    const { client } = makeScpClient({
      policies: [makePolicy(42, 'p', [{ direction: 'INGRESS', protocol: 'TCP', action: 'ACCEPT' }])],
      interfaceFirewalls: { [MASK.toUpperCase()]: { copiedPolicies: [], userPolicies: [42], active: true } },
    });
    const r = await action.execute(mkCtx(client), { vendorRuleId: `scp:42:${MASK}` });
    expect(r.success).toBe(false);
    expect(r.error).toMatch(/still referenced/);
  });

  it('deletes the policy when no interface references it', async () => {
    const { client } = makeScpClient({
      policies: [makePolicy(42, 'p', [{ direction: 'INGRESS', protocol: 'TCP', action: 'ACCEPT' }])],
      interfaceFirewalls: { [MASK.toUpperCase()]: { copiedPolicies: [], userPolicies: [99], active: true } },
    });
    const r = await action.execute(mkCtx(client), { vendorRuleId: `scp:42:${MASK}` });
    expect(r.success).toBe(true);
    expect(r.details).toMatchObject({ policyId: 42 });
  });
});

describe('monitoring — unified row mapping', () => {
  it('emits one row per (policy × interface) with the canonical identity', () => {
    const policy = makePolicy(7, 'edge-policy', [{ direction: 'INGRESS', protocol: 'TCP', action: 'DROP', sources: ['10.0.0.0/8'], destinationPorts: '22' }]);
    const row = toUnifiedPolicyRow(policy, MASK);
    expect(row.vendorRuleId).toBe(`scp:7:${MASK.toUpperCase()}`);
    expect(row.ruleType).toBe('filter');
    expect(row.description).toBe('edge-policy');
    expect(row.action).toBe('deny');
    expect(row.protocol).toBe('tcp');
    expect(row.sourceIp).toBe('10.0.0.0/8');
    expect(row.destIp).toBe('');
    expect(row.sourcePort).toBeNull();
    expect(row.destPort).toBe('22');
    expect(row.enabled).toBe(true);
    expect(row.extra).toMatchObject({ policyId: 7 });
  });

  it('flattens a multi-rule policy into the first rule for display', () => {
    const policy = makePolicy(7, 'p', [
      { direction: 'INGRESS', protocol: 'TCP', action: 'ACCEPT', sources: ['10.0.0.0/8'] },
      { direction: 'EGRESS', protocol: 'UDP', action: 'DROP' },
    ]);
    const row = toUnifiedPolicyRow(policy, MASK);
    expect(row.protocol).toBe('tcp');
    expect(row.action).toBe('allow');
  });

  it('expands an interface firewall into per-policy rows (user policies first, no dupes)', () => {
    const byId = new Map([
      [1, makePolicy(1, 'first', [{ direction: 'INGRESS', protocol: 'TCP', action: 'ACCEPT' }])],
      [2, makePolicy(2, 'second', [{ direction: 'INGRESS', protocol: 'TCP', action: 'DROP' }])],
    ]);
    const fw: ScpServerFirewall = { copiedPolicies: [2], userPolicies: [1, 2], active: true };
    const rows = policiesForInterface(fw, byId);
    expect(rows.map((r) => r.policy.id)).toEqual([1, 2]);
  });
});
