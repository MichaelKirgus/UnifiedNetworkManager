/**
 * NPM actions registry tests (Plan 4c Task 3) — RED first.
 *
 * Pins: the six action ids + risk levels (ruling C6), the /discover catalog
 * shape, input-schema validation (forward_scheme enum, port range, required
 * fields — review-focus failure mode 4), and execute semantics against a fake
 * NpmClient (idempotent already-exists/not-found per the mailcow precedent,
 * verified re-reads, hostId string coercion).
 */
import { isDestructiveActionId, validateInput } from '@unm/plugin-sdk';
import {
  NpmNotFoundError,
  type NpmClient,
  type NpmProxyHost,
  type NpmProxyHostCreate,
  type NpmProxyHostUpdate,
} from './client/npmClient';
import { NPM_REGISTRY, type NpmActionContext } from './actions';

const host = (over: Partial<NpmProxyHost> & { id: number; domains: string[] }): NpmProxyHost =>
  ({
    domain_names: over.domains,
    forward_scheme: 'http',
    forward_host: '10.0.0.5',
    forward_port: 80,
    enabled: true,
    ...over,
  }) as NpmProxyHost;

/** In-memory fake NpmClient; records call names for assertions. */
function makeFakeClient(initial: NpmProxyHost[] = []): NpmClient & {
  hosts: Map<number, NpmProxyHost>;
  calls: string[];
} {
  const hosts = new Map<number, NpmProxyHost>();
  initial.forEach((h) => hosts.set(h.id, h));
  const calls: string[] = [];
  const notFound = (id: number | string): NpmNotFoundError =>
    new NpmNotFoundError(`NPM resource not found (404): /api/nginx/proxy-hosts/${id}`);
  const client: NpmClient & { hosts: Map<number, NpmProxyHost>; calls: string[] } = {
    hosts,
    calls,
    authenticate: async () => 'jwt-fake',
    listProxyHosts: async () => {
      calls.push('list');
      return [...hosts.values()];
    },
    listCertificates: async () => [],
    getProxyHost: async (id) => {
      calls.push(`get:${id}`);
      const h = hosts.get(Number(id));
      if (!h) throw notFound(id);
      return h;
    },
    createProxyHost: async (input) => {
      calls.push('create');
      const id = 100 + hosts.size;
      const h = host({ id, domains: input.domain_names, forward_scheme: input.forward_scheme, forward_host: input.forward_host, forward_port: input.forward_port });
      hosts.set(id, h);
      return h;
    },
    updateProxyHost: async (id, input) => {
      calls.push(`update:${id}`);
      const h = hosts.get(Number(id));
      if (!h) throw notFound(id);
      const updated = { ...h, ...(input as object) } as NpmProxyHost;
      hosts.set(h.id, updated);
      return updated;
    },
    deleteProxyHost: async (id) => {
      calls.push(`delete:${id}`);
      if (!hosts.delete(Number(id))) throw notFound(id);
    },
    enableProxyHost: async (id) => {
      calls.push(`enable:${id}`);
      const h = hosts.get(Number(id));
      if (!h) throw notFound(id);
      h.enabled = true;
      return true;
    },
    disableProxyHost: async (id) => {
      calls.push(`disable:${id}`);
      const h = hosts.get(Number(id));
      if (!h) throw notFound(id);
      h.enabled = false;
      return true;
    },
  };
  return client;
}

const ctx = (client: NpmClient): NpmActionContext => ({ client });

describe('NPM registry shape (Plan 4c Task 3)', () => {
  test('registers exactly the six npm.proxyhost.* actions with the pinned risk levels (C6)', () => {
    const actions = NPM_REGISTRY.listActions();
    const byId = new Map(actions.map((a) => [a.id, a]));
    // Task 3 (reverse-proxy-hosts): the registry also carries the four canonical
    // reverseproxy.host.* actions; the C6 pin stays scoped to the vendor aliases
    // (their ids/risk levels are asserted verbatim below, unmodified).
    expect(actions.filter((a) => a.id.startsWith('npm.proxyhost.'))).toHaveLength(6);
    expect(actions.filter((a) => a.id.startsWith('reverseproxy.host.'))).toHaveLength(4);
    expect(byId.get('npm.proxyhost.list')?.riskLevel).toBe('read');
    expect(byId.get('npm.proxyhost.enable')?.riskLevel).toBe('write');
    expect(byId.get('npm.proxyhost.disable')?.riskLevel).toBe('write');
    expect(byId.get('npm.proxyhost.create')?.riskLevel).toBe('write');
    expect(byId.get('npm.proxyhost.update')?.riskLevel).toBe('write');
    expect(byId.get('npm.proxyhost.delete')?.riskLevel).toBe('dangerous');
    expect(NPM_REGISTRY.getAction('npm.proxyhost.nope')).toBeUndefined();
  });

  test('single module + catalog entries carry id/riskLevel/inputSchema', () => {
    expect(NPM_REGISTRY.listModules()).toEqual(['Proxy Hosts']);
    const catalog = NPM_REGISTRY.listCatalog();
    // Task 3: the vendor-alias count stays pinned verbatim (C6); the four
    // canonical reverseproxy.host.* entries are pinned separately.
    expect(catalog.filter((c) => c.id.startsWith('npm.proxyhost.'))).toHaveLength(6);
    expect(catalog.filter((c) => c.id.startsWith('reverseproxy.host.'))).toHaveLength(4);
    const create = catalog.find((c) => c.id === 'npm.proxyhost.create');
    expect(create?.riskLevel).toBe('write');
    expect(create?.inputSchema?.forwardScheme?.enum).toEqual(['http', 'https']);
    expect(create?.deviceCount).toBe(1);
  });
});

describe('NPM input schemas (Plan 4c Task 3 — review-focus failure mode 4)', () => {
  const createSchema = NPM_REGISTRY.getAction('npm.proxyhost.create')!.inputSchema;
  const validCreate = {
    domainNames: ['app.example.com'],
    forwardScheme: 'http',
    forwardHost: '10.0.0.5',
    forwardPort: 8080,
  };

  test('a valid create input passes', () => {
    expect(validateInput(createSchema, validCreate)).toEqual([]);
  });

  test('missing required fields are reported', () => {
    const issues = validateInput(createSchema, { forwardScheme: 'http' });
    const paths = issues.map((i) => i.path);
    expect(paths).toContain('domainNames');
    expect(paths).toContain('forwardHost');
    expect(paths).toContain('forwardPort');
  });

  test('forward_scheme outside the enum is rejected', () => {
    const issues = validateInput(createSchema, { ...validCreate, forwardScheme: 'ftp' });
    expect(issues.some((i) => i.path === 'forwardScheme' && /one of/.test(i.message))).toBe(true);
  });

  test('forward_port outside 1-65535 is rejected', () => {
    expect(validateInput(createSchema, { ...validCreate, forwardPort: 0 }).some((i) => i.path === 'forwardPort')).toBe(true);
    expect(validateInput(createSchema, { ...validCreate, forwardPort: 70000 }).some((i) => i.path === 'forwardPort')).toBe(true);
    expect(validateInput(createSchema, { ...validCreate, forwardPort: 65535 })).toEqual([]);
  });

  test('host actions require hostId', () => {
    for (const id of ['npm.proxyhost.enable', 'npm.proxyhost.disable', 'npm.proxyhost.delete']) {
      const schema = NPM_REGISTRY.getAction(id)!.inputSchema;
      const issues = validateInput(schema, {});
      expect(issues.some((i) => i.path === 'hostId' && /required/.test(i.message))).toBe(true);
    }
  });
});

describe('NPM action execute semantics (Plan 4c Task 3)', () => {
  test('list returns the hosts + count', async () => {
    const client = makeFakeClient([host({ id: 1, domains: ['a.example.com'] }), host({ id: 2, domains: ['b.example.com'] })]);
    const result = await NPM_REGISTRY.getAction('npm.proxyhost.list')!.execute(ctx(client), {});
    expect(result.success).toBe(true);
    expect(result.verified).toBe(true);
    expect(result.details?.count).toBe(2);
  });

  test('create applies + verifies via re-read', async () => {
    const client = makeFakeClient();
    const result = await NPM_REGISTRY.getAction('npm.proxyhost.create')!.execute(ctx(client), {
      domainNames: ['app.example.com'],
      forwardScheme: 'http',
      forwardHost: '10.0.0.5',
      forwardPort: 8080,
    });
    expect(result.success).toBe(true);
    expect(result.applied).toBe(true);
    expect(result.verified).toBe(true);
    expect(client.hosts.size).toBe(1);
  });

  test('create on an existing domain set is an idempotent no-op (applied:false, verified:true)', async () => {
    const client = makeFakeClient([host({ id: 42, domains: ['app.example.com'] })]);
    const result = await NPM_REGISTRY.getAction('npm.proxyhost.create')!.execute(ctx(client), {
      domainNames: ['app.example.com'],
      forwardScheme: 'http',
      forwardHost: '10.0.0.5',
      forwardPort: 8080,
    });
    expect(result.success).toBe(true);
    expect(result.applied).toBe(false);
    expect(result.verified).toBe(true);
    expect(client.calls).not.toContain('create');
  });

  test('create rejects a bad forward_scheme defensively (never hits the wire)', async () => {
    const client = makeFakeClient();
    const result = await NPM_REGISTRY.getAction('npm.proxyhost.create')!.execute(ctx(client), {
      domainNames: ['app.example.com'],
      forwardScheme: 'ftp',
      forwardHost: '10.0.0.5',
      forwardPort: 8080,
    });
    expect(result.success).toBe(false);
    expect(client.calls).not.toContain('create');
  });

  test('enable on a disabled host applies + verifies; on an enabled host it is a no-op', async () => {
    const client = makeFakeClient([host({ id: 7, domains: ['a.example.com'], enabled: false })]);
    const enabled = await NPM_REGISTRY.getAction('npm.proxyhost.enable')!.execute(ctx(client), { hostId: 7 });
    expect(enabled.success).toBe(true);
    expect(enabled.applied).toBe(true);
    expect(enabled.verified).toBe(true);

    const again = await NPM_REGISTRY.getAction('npm.proxyhost.enable')!.execute(ctx(client), { hostId: 7 });
    expect(again.success).toBe(true);
    expect(again.applied).toBe(false);
    expect(again.verified).toBe(true);
  });

  test('disable works the same way', async () => {
    const client = makeFakeClient([host({ id: 7, domains: ['a.example.com'], enabled: true })]);
    const result = await NPM_REGISTRY.getAction('npm.proxyhost.disable')!.execute(ctx(client), { hostId: 7 });
    expect(result.success).toBe(true);
    expect(result.applied).toBe(true);
    expect(result.verified).toBe(true);
    expect(client.hosts.get(7)?.enabled).toBe(false);
  });

  test('enable/disable/delete on a missing host are idempotent successes (mailcow semantics)', async () => {
    const client = makeFakeClient();
    for (const id of ['npm.proxyhost.enable', 'npm.proxyhost.disable', 'npm.proxyhost.delete']) {
      const result = await NPM_REGISTRY.getAction(id)!.execute(ctx(client), { hostId: 999 });
      expect(result.success).toBe(true);
      expect(result.applied).toBe(false);
    }
    // delete reports the desired end-state (absent) as verified
    const del = await NPM_REGISTRY.getAction('npm.proxyhost.delete')!.execute(ctx(client), { hostId: 999 });
    expect(del.verified).toBe(true);
  });

  test('update changes the given fields + verifies; missing host is an idempotent no-op', async () => {
    const client = makeFakeClient([host({ id: 5, domains: ['a.example.com'], forward_port: 80 })]);
    const updated = await NPM_REGISTRY.getAction('npm.proxyhost.update')!.execute(ctx(client), {
      hostId: 5,
      forwardPort: 9090,
      forwardScheme: 'https',
    });
    expect(updated.success).toBe(true);
    expect(updated.applied).toBe(true);
    expect(updated.verified).toBe(true);
    expect(client.hosts.get(5)?.forward_port).toBe(9090);
    expect(client.hosts.get(5)?.forward_scheme).toBe('https');

    const missing = await NPM_REGISTRY.getAction('npm.proxyhost.update')!.execute(ctx(client), { hostId: 999, forwardPort: 1234 });
    expect(missing.success).toBe(true);
    expect(missing.applied).toBe(false);
  });

  test('delete removes the host', async () => {
    const client = makeFakeClient([host({ id: 5, domains: ['a.example.com'] })]);
    const result = await NPM_REGISTRY.getAction('npm.proxyhost.delete')!.execute(ctx(client), { hostId: 5 });
    expect(result.success).toBe(true);
    expect(result.applied).toBe(true);
    expect(client.hosts.has(5)).toBe(false);
  });

  test('hostId given as a string is coerced to a number before the wire', async () => {
    const client = makeFakeClient([host({ id: 5, domains: ['a.example.com'], enabled: false })]);
    const result = await NPM_REGISTRY.getAction('npm.proxyhost.enable')!.execute(ctx(client), { hostId: '5' });
    expect(result.success).toBe(true);
    expect(client.calls).toContain('enable:5');
    expect(client.calls).not.toContain('enable:NaN');
  });

  test('client errors surface as success:false with the message', async () => {
    const client = makeFakeClient([host({ id: 1, domains: ['a.example.com'] })]);
    // Break auth: make listProxyHosts throw an auth-style error via a wrapper.
    const broken: NpmClient = { ...client, listProxyHosts: async () => { throw new Error('NPM rejected the login credentials (401)'); } };
    const result = await NPM_REGISTRY.getAction('npm.proxyhost.list')!.execute(ctx(broken), {});
    expect(result.success).toBe(false);
    expect(result.error).toMatch(/401/);
  });
});
// --- Catalog permission declarations (fine-grained RBAC, Task 7 shape tests) -------
// Plugins declare which permission their mutating actions require IN THE CATALOG;
// the API enforces whatever the catalog says — no vendor strings in API core.
// Task 7 migration (D1/D11): the dangerous delete action no longer hides behind
// the shared `npm:write` domain id — it declares exactly `npm:<actionId>`.
// Existing `npm:write` holders LOSE the delete capability until re-granted
// (fail-closed by design; see docs/README.md).

describe('catalog requiredPermission declarations', () => {
  const PREFIX = 'npm';

  test('the dangerous delete action declares exactly npm:<actionId> (D11 migration)', () => {
    const del = NPM_REGISTRY.getAction('npm.proxyhost.delete')!;
    expect(del.riskLevel).toBe('dangerous');
    expect(del.requiredPermission).toBe(`${PREFIX}:npm.proxyhost.delete`);
  });

  test('every dangerous action declares exactly npm:<actionId>, uniquely', () => {
    const dangerous = NPM_REGISTRY.listActions().filter((a) => a.riskLevel === 'dangerous');
    expect(dangerous.length).toBeGreaterThan(0);
    const perms = dangerous.map((a) => a.requiredPermission);
    for (const a of dangerous) {
      expect(a.requiredPermission).toBe(`${PREFIX}:${a.id}`);
    }
    expect(new Set(perms).size).toBe(perms.length);
  });

  test('every destructive-id non-read action declares exactly npm:<actionId>', () => {
    const destructive = NPM_REGISTRY.listActions().filter((a) => a.riskLevel !== 'read' && isDestructiveActionId(a.id));
    expect(destructive.length).toBeGreaterThan(0);
    for (const a of destructive) {
      expect(a.requiredPermission).toBe(`${PREFIX}:${a.id}`);
    }
  });

  test('no dangerous/destructive action shares the npm:write domain id (D1)', () => {
    for (const a of NPM_REGISTRY.listActions()) {
      if (a.riskLevel === 'read') continue;
      if (a.riskLevel === 'dangerous' || isDestructiveActionId(a.id)) {
        expect(a.requiredPermission).not.toBe(`${PREFIX}:write`);
      }
    }
  });

  test('every other write action declares npm:write', () => {
    const others = NPM_REGISTRY.listActions().filter(
      (a) => a.riskLevel !== 'read' && a.riskLevel !== 'dangerous' && !isDestructiveActionId(a.id),
    );
    expect(others.length).toBeGreaterThan(0);
    for (const a of others) {
      expect(a.requiredPermission).toBe(`${PREFIX}:write`);
    }
  });

  test('the read action declares no additional permission', () => {
    expect(NPM_REGISTRY.getAction('npm.proxyhost.list')!.requiredPermission).toBeUndefined();
  });

  test('the /discover catalog carries requiredPermission through', () => {
    const catalog = NPM_REGISTRY.listCatalog();
    const create = catalog.find((c) => c.id === 'npm.proxyhost.create');
    const del = catalog.find((c) => c.id === 'npm.proxyhost.delete');
    const list = catalog.find((c) => c.id === 'npm.proxyhost.list');
    expect(create?.requiredPermission).toBe('npm:write');
    expect(del?.requiredPermission).toBe('npm:npm.proxyhost.delete');
    expect(list?.requiredPermission).toBeUndefined();
  });
});

// --- Canonical reverseproxy.host.* actions (reverse-proxy-hosts Task 3) --------------
// The four canonical ids delegate to the SAME shared executors as the vendor
// aliases (single implementation, two ids). Pins per the task brief: (a) registry
// shape, (b) domains→domain_names wire mapping + extras passthrough, (c) toggle
// delegation (call counts), (d) dangerous delete + fine-grained permission,
// (e) Review Focus 5 enabled:false-at-create composition — the fake's create
// ignores `enabled` (host() defaults enabled:true), the pessimistic NPM case —
// (f) vendorHostId '42'→42 coercion. (a2)/(e2)/(g) additionally pin the catalog
// schema merge, the composition guard, and the canonical update mapping.

describe('canonical reverseproxy.host.* actions (Task 3)', () => {
  test('(a) the four canonical ids exist with the pinned risk levels, permissions and deviceCount', () => {
    const byId = new Map(NPM_REGISTRY.listActions().map((act) => [act.id, act]));
    const add = byId.get('reverseproxy.host.add');
    const upd = byId.get('reverseproxy.host.update');
    const tog = byId.get('reverseproxy.host.toggle');
    const del = byId.get('reverseproxy.host.delete');
    expect(add?.riskLevel).toBe('write');
    expect(upd?.riskLevel).toBe('write');
    expect(tog?.riskLevel).toBe('write');
    expect(del?.riskLevel).toBe('dangerous');
    expect(add?.requiredPermission).toBe('npm:write');
    expect(upd?.requiredPermission).toBe('npm:write');
    expect(tog?.requiredPermission).toBe('npm:write');
    expect(del?.requiredPermission).toBe('npm:reverseproxy.host.delete');
    for (const act of [add, upd, tog, del]) {
      expect(act?.deviceCount).toBe(1);
      expect(act?.module).toBe('Proxy Hosts');
    }
  });

  test('(a2) catalog schemas: SDK core + the 11 extras on add/update; core-only on toggle/delete', () => {
    const byId = new Map(NPM_REGISTRY.listCatalog().map((c) => [c.id, c]));
    const add = byId.get('reverseproxy.host.add')?.inputSchema;
    expect(add?.domains?.required).toBe(true);
    expect(add?.forwardScheme?.enum).toEqual(['http', 'https']);
    expect(add?.forwardPort?.min).toBe(1);
    expect(add?.enabled?.default).toBe(true);
    expect(add?.vendorHostId).toBeUndefined(); // add carries no identity field
    expect(add?.certificateId?.type).toBe('number');
    expect(add?.advancedConfig?.type).toBe('string');
    const upd = byId.get('reverseproxy.host.update')?.inputSchema;
    expect(upd?.vendorHostId?.required).toBe(true);
    expect(upd?.vendorHostId?.maxLength).toBe(64);
    expect(upd?.domains?.required).toBe(false);
    expect(upd?.sslForced?.type).toBe('boolean');
    const tog = byId.get('reverseproxy.host.toggle')?.inputSchema;
    expect(tog?.vendorHostId?.required).toBe(true);
    expect(tog?.enabled?.required).toBe(true);
    expect(tog?.certificateId).toBeUndefined(); // toggle is core-only (SCP precedent)
    const del = byId.get('reverseproxy.host.delete')?.inputSchema;
    expect(del?.vendorHostId?.required).toBe(true);
    expect(del?.enabled).toBeUndefined();
    expect(del?.domains).toBeUndefined();
  });

  test('(b) canonical add maps domains→domain_names on the wire and passes extras through', async () => {
    const client = makeFakeClient();
    let wire: NpmProxyHostCreate | undefined;
    const spy: NpmClient = {
      ...client,
      createProxyHost: async (input) => {
        wire = input;
        return client.createProxyHost(input);
      },
    };
    const result = await NPM_REGISTRY.getAction('reverseproxy.host.add')!.execute(ctx(spy), {
      domains: ['app.example.com'],
      forwardScheme: 'https',
      forwardHost: '10.0.0.9',
      forwardPort: 8443,
      certificateId: 7,
      advancedConfig: 'proxy_read_timeout 30s;',
    });
    expect(result.success).toBe(true);
    expect(result.applied).toBe(true);
    expect(result.verified).toBe(true);
    expect(wire?.domain_names).toEqual(['app.example.com']);
    expect(wire?.forward_scheme).toBe('https');
    expect(wire?.forward_port).toBe(8443);
    expect(wire?.certificate_id).toBe(7);
    expect(wire?.advanced_config).toBe('proxy_read_timeout 30s;');
  });

  test('(c) canonical toggle delegates to the enable/disable executors (call counts)', async () => {
    const client = makeFakeClient([host({ id: 42, domains: ['a.example.com'], enabled: false })]);
    const on = await NPM_REGISTRY.getAction('reverseproxy.host.toggle')!.execute(ctx(client), {
      vendorHostId: '42',
      enabled: true,
    });
    expect(on.success).toBe(true);
    expect(on.applied).toBe(true);
    expect(on.verified).toBe(true);
    expect(client.hosts.get(42)?.enabled).toBe(true);
    const off = await NPM_REGISTRY.getAction('reverseproxy.host.toggle')!.execute(ctx(client), {
      vendorHostId: '42',
      enabled: false,
    });
    expect(off.success).toBe(true);
    expect(off.applied).toBe(true);
    expect(client.hosts.get(42)?.enabled).toBe(false);
    // Delegation is visible on the wire: exactly one enable + one disable call.
    expect(client.calls.filter((c) => c === 'enable:42')).toHaveLength(1);
    expect(client.calls.filter((c) => c === 'disable:42')).toHaveLength(1);
    // Idempotent: toggling to the current state issues no enable/disable call.
    const callsBefore = client.calls.length;
    const again = await NPM_REGISTRY.getAction('reverseproxy.host.toggle')!.execute(ctx(client), {
      vendorHostId: '42',
      enabled: false,
    });
    expect(again.applied).toBe(false);
    expect(again.verified).toBe(true);
    expect(client.calls.slice(callsBefore)).toEqual(['get:42']);
  });

  test('(d) canonical delete is dangerous with the fine-grained permission; removes the host, idempotent when absent', async () => {
    const del = NPM_REGISTRY.getAction('reverseproxy.host.delete')!;
    expect(del.riskLevel).toBe('dangerous');
    expect(del.requiredPermission).toBe('npm:reverseproxy.host.delete');
    expect(isDestructiveActionId('reverseproxy.host.delete')).toBe(true);
    const client = makeFakeClient([host({ id: 5, domains: ['a.example.com'] })]);
    const result = await del.execute(ctx(client), { vendorHostId: '5' });
    expect(result.success).toBe(true);
    expect(result.applied).toBe(true);
    expect(client.hosts.has(5)).toBe(false);
    const again = await del.execute(ctx(client), { vendorHostId: '5' });
    expect(again.success).toBe(true);
    expect(again.applied).toBe(false);
    expect(again.verified).toBe(true);
  });

  test('(e) Review Focus 5: enabled:false at create composes create→disable; the re-run is a safe no-op', async () => {
    // makeFakeClient's createProxyHost ignores `enabled` (host() defaults
    // enabled:true) — the pessimistic NPM case the composition must cover.
    const client = makeFakeClient();
    const input = {
      domains: ['app.example.com'],
      forwardScheme: 'http',
      forwardHost: '10.0.0.5',
      forwardPort: 8080,
      enabled: false,
    };
    const first = await NPM_REGISTRY.getAction('reverseproxy.host.add')!.execute(ctx(client), input);
    expect(first.success).toBe(true);
    expect(first.applied).toBe(true);
    expect(client.hosts.get(100)?.enabled).toBe(false); // ends DISABLED
    expect(client.calls).toContain('disable:100');
    const second = await NPM_REGISTRY.getAction('reverseproxy.host.add')!.execute(ctx(client), input);
    expect(second.success).toBe(true);
    expect(second.applied).toBe(false); // safe no-op
    expect(second.verified).toBe(true);
    expect(client.calls.filter((c) => c === 'create')).toHaveLength(1); // no second create
  });

  test('(e2) canonical add with enabled true (or omitted) never composes a disable', async () => {
    const client = makeFakeClient();
    const result = await NPM_REGISTRY.getAction('reverseproxy.host.add')!.execute(ctx(client), {
      domains: ['app.example.com'],
      forwardScheme: 'http',
      forwardHost: '10.0.0.5',
      forwardPort: 8080,
      enabled: true,
    });
    expect(result.success).toBe(true);
    expect(client.hosts.get(100)?.enabled).toBe(true);
    expect(client.calls.some((c) => c.startsWith('disable:'))).toBe(false);
  });

  test('(f) vendorHostId "42" is coerced to the number 42 before the wire', async () => {
    const client = makeFakeClient([host({ id: 42, domains: ['a.example.com'], enabled: false })]);
    const tog = await NPM_REGISTRY.getAction('reverseproxy.host.toggle')!.execute(ctx(client), {
      vendorHostId: '42',
      enabled: true,
    });
    expect(tog.success).toBe(true);
    expect(client.calls).toContain('enable:42');
    expect(client.calls).not.toContain('enable:NaN');
    expect(tog.details?.hostId).toBe(42); // number, not the string '42'
    const del = await NPM_REGISTRY.getAction('reverseproxy.host.delete')!.execute(ctx(client), {
      vendorHostId: '42',
    });
    expect(del.success).toBe(true);
    expect(client.calls).toContain('delete:42');
    expect(client.calls).not.toContain('delete:NaN');
  });

  test('(g) canonical update maps domains→domainNames, coerces vendorHostId, and composes enabled via the toggle path', async () => {
    const client = makeFakeClient([host({ id: 9, domains: ['a.example.com'], forward_port: 80, enabled: true })]);
    let wire: NpmProxyHostUpdate | undefined;
    const spy: NpmClient = {
      ...client,
      updateProxyHost: async (id, input) => {
        wire = input;
        return client.updateProxyHost(id, input);
      },
    };
    const result = await NPM_REGISTRY.getAction('reverseproxy.host.update')!.execute(ctx(spy), {
      vendorHostId: '9',
      domains: ['b.example.com'],
      forwardPort: 9090,
      enabled: false,
    });
    expect(result.success).toBe(true);
    expect(wire?.domain_names).toEqual(['b.example.com']);
    expect(wire?.forward_port).toBe(9090);
    expect('enabled' in (wire ?? {})).toBe(false); // enabled is composed, never PUT
    expect(client.hosts.get(9)?.enabled).toBe(false); // the disable path ran
    expect(client.calls).toContain('disable:9');
    // Omitted enabled → state untouched (absent-fields-not-written rule).
    const kept = await NPM_REGISTRY.getAction('reverseproxy.host.update')!.execute(ctx(client), {
      vendorHostId: '9',
      forwardPort: 8080,
    });
    expect(kept.success).toBe(true);
    expect(client.hosts.get(9)?.enabled).toBe(false);
    expect(client.hosts.get(9)?.forward_port).toBe(8080);
  });
});
