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
import { NpmNotFoundError, type NpmClient, type NpmProxyHost } from './client/npmClient';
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
    expect(actions).toHaveLength(6);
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
    expect(catalog).toHaveLength(6);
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
