/**
 * Unit tests for the OPNsense firewall rule-family + apply actions
 * (firewall.rule.add / update / toggle / delete, firewall.apply), the alias
 * family (firewall.alias.add / update / delete / reconfigure) and the four
 * GENERATED NAT families (firewall.dNat / sourceNat / oneToOne / npt × add /
 * update / toggle / delete) — they pin the verification-by-re-read contract
 * layered on top of the staged writes.
 *
 * Why this matters: OPNsense's API answers HTTP 200 with {result:'failed'}
 * on validation errors, and a staged write can silently not take — so
 * `success` alone never proves the change landed (the silent-failure class
 * documented in wireguard.test.ts, behind the GWST02 outage investigation).
 * These actions therefore re-read the rule list after every write and report
 * `verified` honestly. Invariants under test:
 *
 *   1. A write that silently did not take MUST fail verification
 *      (success:false + /Verification failed/), never report verified:true.
 *   2. A failed verification search is NEVER "state absent" — absence
 *      requires an affirmative ok read (readDown mode).
 *   3. firewall.apply is SOFT-verified: a changed rule set reports
 *      verified:false + a note, but success stays true (a concurrent edit
 *      must not fail a plan that applied). The set comparison is
 *      order-independent — a pure reorder still verifies (sameUuidSet).
 *   4. Staged mutates keep applied:false; the add POST body keeps the
 *      pre-change wire contract ({rule:{…}} with OPNsense field names).
 *
 * State-aware axios stand-in (extends the recordingClient pattern from
 * wireguard.test.ts): an in-memory rule store that the writes MUTATE, so the
 * verify-by-re-read path observes real state changes (a record-only mock
 * would fail the verification leg and mask real behavior). Modes: default
 * (writes mutate), silentFail (writes answer ok but do NOT mutate — the
 * silent-failure class), readDown (searches fail), plus per-test hooks for
 * the apply-leg scenarios. Pure logic — no network.
 */
import type { AxiosInstance } from 'axios';
import { firewallActions } from './firewall';
import type { ActionContext } from './types';

// The verification poll window (VERIFY_OPTS: timeoutMs 10s) is exercised in
// REAL time — the failure-path tests below run the full bounded window, so
// they outlast jest's default 5s per-test timeout.
jest.setTimeout(30_000);

interface CallLogEntry {
  method: 'get' | 'post';
  path: string;
  body?: unknown;
}

interface StandInOptions {
  /** Seed rows for the in-memory rule store. */
  seed?: Record<string, unknown>[];
  /** Seed rows for the in-memory alias store. */
  aliasSeed?: Record<string, unknown>[];
  /** Seed rows for the in-memory NAT stores, keyed by the client base
   *  ('d_nat' | 'source_nat' | 'one_to_one' | 'npt'). */
  natSeed?: Partial<Record<NatBase, Record<string, unknown>[]>>;
  /** Writes answer 200 {result:'saved'} but do NOT mutate the store. */
  silentFail?: boolean;
  /** Every search (rules / aliases / NAT) fails (500) — the read path is down. */
  readDown?: boolean;
  /** add_rule fails (500) — the write API itself rejects. */
  addFails?: boolean;
  /** add_rule answers 200 {result:'saved'} WITHOUT a uuid. */
  addWithoutUuid?: boolean;
  /** set_rule deletes the target row instead of updating it. */
  deleteOnSet?: boolean;
  /** filter/apply answers 500 — the apply API itself fails. */
  applyFails?: boolean;
  /** Searches fail only AFTER filter/apply succeeded — the post-capture
   *  read is unavailable while the pre-capture worked. */
  postReadDown?: boolean;
  /** Hook run when filter/apply succeeds — mutate the store mid-apply
   *  (concurrent edit / reorder simulation). */
  onApply?: (rows: Record<string, unknown>[]) => void;
  /** Hook run when alias/reconfigure succeeds — mutate the alias store
   *  mid-reconfigure (concurrent edit simulation). */
  onReconfigure?: (rows: Record<string, unknown>[]) => void;
}

const SEARCH = '/api/firewall/filter/search_rule';
const ADD = '/api/firewall/filter/add_rule';
const APPLY = '/api/firewall/filter/apply';
const SET_PREFIX = '/api/firewall/filter/set_rule/';
const TOGGLE_PREFIX = '/api/firewall/filter/toggle_rule/';
const DEL_PREFIX = '/api/firewall/filter/del_rule/';
const ALIAS_SEARCH = '/api/firewall/alias/search_item';
const ALIAS_ADD = '/api/firewall/alias/add_item';
const ALIAS_SET_PREFIX = '/api/firewall/alias/set_item/';
const ALIAS_DEL_PREFIX = '/api/firewall/alias/del_item/';
const ALIAS_RECONFIGURE = '/api/firewall/alias/reconfigure';

// NAT families — four per-kind bases sharing one CRUD shape (client/firewall.ts
// natController). The stand-in routes these paths to per-kind stores; the
// toggle handler mirrors the device's per-kind flag field (R7 note below).
const NAT_BASES = ['d_nat', 'source_nat', 'one_to_one', 'npt'] as const;
type NatBase = (typeof NAT_BASES)[number];

/** Resolves a NAT path to its base + remainder, or null for non-NAT paths. */
function natRoute(path: string): { base: NatBase; rest: string } | null {
  for (const base of NAT_BASES) {
    const prefix = `/api/firewall/${base}/`;
    if (path.startsWith(prefix)) return { base, rest: path.slice(prefix.length) };
  }
  return null;
}

/** Stateful axios stand-in dispatching on the client/firewall.ts URL paths.
 *  Three store families (rules + aliases + per-kind NAT); the NAT and alias
 *  paths honor the same silentFail/readDown/addWithoutUuid/postReadDown modes
 *  as the rule paths. */
function statefulClient(opts: StandInOptions = {}) {
  const rows: Record<string, unknown>[] = (opts.seed ?? []).map((r) => ({ ...r }));
  const aliases: Record<string, unknown>[] = (opts.aliasSeed ?? []).map((r) => ({ ...r }));
  const natStores: Record<NatBase, Record<string, unknown>[]> = {
    d_nat: (opts.natSeed?.d_nat ?? []).map((r) => ({ ...r })),
    source_nat: (opts.natSeed?.source_nat ?? []).map((r) => ({ ...r })),
    one_to_one: (opts.natSeed?.one_to_one ?? []).map((r) => ({ ...r })),
    npt: (opts.natSeed?.npt ?? []).map((r) => ({ ...r })),
  };
  const calls: CallLogEntry[] = [];
  let added = 0;
  let aliasAdded = 0;
  let natAdded = 0;
  let applied = false;

  const searchResponse = (): { status: number; data: unknown } => {
    if (opts.readDown || (opts.postReadDown && applied)) return { status: 500, data: {} };
    return { status: 200, data: { rows: rows.map((r) => ({ ...r })), total: rows.length } };
  };

  const aliasSearchResponse = (): { status: number; data: unknown } => {
    if (opts.readDown || (opts.postReadDown && applied)) return { status: 500, data: {} };
    return { status: 200, data: { rows: aliases.map((r) => ({ ...r })), total: aliases.length } };
  };

  const natSearchResponse = (base: NatBase): { status: number; data: unknown } => {
    if (opts.readDown || (opts.postReadDown && applied)) return { status: 500, data: {} };
    const list = natStores[base];
    return { status: 200, data: { rows: list.map((r) => ({ ...r })), total: list.length } };
  };

  const client = {
    get: async (path: string): Promise<{ status: number; data: unknown }> => {
      calls.push({ method: 'get', path });
      if (path === SEARCH) return searchResponse();
      if (path === ALIAS_SEARCH) return aliasSearchResponse();
      const natGet = natRoute(path);
      if (natGet && natGet.rest === 'search_rule') return natSearchResponse(natGet.base);
      throw new Error(`statefulClient: unexpected GET ${path}`);
    },
    post: async (path: string, body?: unknown, _config?: unknown): Promise<{ status: number; data: unknown }> => {
      calls.push({ method: 'post', path, body });
      if (path === ADD) {
        if (opts.addFails) return { status: 500, data: { result: 'failed' } };
        const rule = ((body as { rule?: Record<string, unknown> } | undefined)?.rule) ?? {};
        if (opts.silentFail) {
          // Acknowledged with a uuid, but the row never lands.
          return { status: 200, data: { result: 'saved', uuid: 'phantom-uuid' } };
        }
        if (opts.addWithoutUuid) return { status: 200, data: { result: 'saved' } };
        added += 1;
        const uuid = `new-rule-${added}`;
        rows.push({ uuid, ...rule });
        return { status: 200, data: { result: 'saved', uuid } };
      }
      if (path.startsWith(SET_PREFIX)) {
        const uuid = decodeURIComponent(path.slice(SET_PREFIX.length));
        const written = ((body as { rule?: Record<string, unknown> } | undefined)?.rule) ?? {};
        if (!opts.silentFail) {
          if (opts.deleteOnSet) {
            const i = rows.findIndex((r) => String(r['uuid']) === uuid);
            if (i >= 0) rows.splice(i, 1);
          } else {
            const row = rows.find((r) => String(r['uuid']) === uuid);
            if (row) Object.assign(row, written);
          }
        }
        return { status: 200, data: { result: 'saved' } };
      }
      if (path.startsWith(TOGGLE_PREFIX)) {
        const [uuidRaw, enabledRaw] = path.slice(TOGGLE_PREFIX.length).split('/');
        const uuid = decodeURIComponent(uuidRaw);
        const enabled = enabledRaw === '1';
        if (!opts.silentFail) {
          const row = rows.find((r) => String(r['uuid']) === uuid);
          // OPNsense stores the flag as a '0'/'1' STRING — mirrored here so
          // the action's String()-normalized comparison is pinned.
          if (row) row['disabled'] = enabled ? '0' : '1';
        }
        return { status: 200, data: { result: 'saved' } };
      }
      if (path.startsWith(DEL_PREFIX)) {
        const uuid = decodeURIComponent(path.slice(DEL_PREFIX.length));
        if (!opts.silentFail) {
          const i = rows.findIndex((r) => String(r['uuid']) === uuid);
          if (i >= 0) rows.splice(i, 1);
        }
        return { status: 200, data: { result: 'saved' } };
      }
      if (path === APPLY) {
        if (opts.applyFails) return { status: 500, data: { result: 'failed' } };
        opts.onApply?.(rows);
        applied = true;
        return { status: 200, data: { result: 'saved' } };
      }
      // --- Alias paths (client/firewall.ts alias section) -------------------
      if (path === ALIAS_ADD) {
        if (opts.addFails) return { status: 500, data: { result: 'failed' } };
        const item = ((body as { item?: Record<string, unknown> } | undefined)?.item) ?? {};
        if (opts.silentFail) {
          // Acknowledged with a uuid, but the alias never lands.
          return { status: 200, data: { result: 'saved', uuid: 'phantom-alias-uuid' } };
        }
        if (opts.addWithoutUuid) return { status: 200, data: { result: 'saved' } };
        aliasAdded += 1;
        const uuid = `new-alias-${aliasAdded}`;
        aliases.push({ uuid, ...item });
        return { status: 200, data: { result: 'saved', uuid } };
      }
      if (path.startsWith(ALIAS_SET_PREFIX)) {
        const uuid = decodeURIComponent(path.slice(ALIAS_SET_PREFIX.length));
        const item = ((body as { item?: Record<string, unknown> } | undefined)?.item) ?? {};
        if (!opts.silentFail) {
          const row = aliases.find((r) => String(r['uuid']) === uuid);
          if (row) Object.assign(row, item);
        }
        return { status: 200, data: { result: 'saved' } };
      }
      if (path.startsWith(ALIAS_DEL_PREFIX)) {
        const uuid = decodeURIComponent(path.slice(ALIAS_DEL_PREFIX.length));
        if (!opts.silentFail) {
          const i = aliases.findIndex((r) => String(r['uuid']) === uuid);
          if (i >= 0) aliases.splice(i, 1);
        }
        return { status: 200, data: { result: 'saved' } };
      }
      if (path === ALIAS_RECONFIGURE) {
        opts.onReconfigure?.(aliases);
        applied = true;
        return { status: 200, data: { result: 'saved' } };
      }
      // --- NAT paths (client/firewall.ts natController — per-kind bases) ---
      const nat = natRoute(path);
      if (nat) {
        const store = natStores[nat.base];
        if (nat.rest === 'add_rule') {
          if (opts.addFails) return { status: 500, data: { result: 'failed' } };
          const rule = ((body as { rule?: Record<string, unknown> } | undefined)?.rule) ?? {};
          if (opts.silentFail) {
            // Acknowledged with a uuid, but the row never lands.
            return { status: 200, data: { result: 'saved', uuid: 'phantom-nat-uuid' } };
          }
          if (opts.addWithoutUuid) return { status: 200, data: { result: 'saved' } };
          natAdded += 1;
          const uuid = `new-nat-${natAdded}`;
          store.push({ uuid, ...rule });
          return { status: 200, data: { result: 'saved', uuid } };
        }
        if (nat.rest.startsWith('set_rule/')) {
          const uuid = decodeURIComponent(nat.rest.slice('set_rule/'.length));
          const written = ((body as { rule?: Record<string, unknown> } | undefined)?.rule) ?? {};
          if (!opts.silentFail) {
            if (opts.deleteOnSet) {
              const i = store.findIndex((r) => String(r['uuid']) === uuid);
              if (i >= 0) store.splice(i, 1);
            } else {
              const row = store.find((r) => String(r['uuid']) === uuid);
              if (row) Object.assign(row, written);
            }
          }
          return { status: 200, data: { result: 'saved' } };
        }
        if (nat.rest.startsWith('toggle_rule/')) {
          const [uuidRaw, segRaw] = nat.rest.slice('toggle_rule/'.length).split('/');
          const uuid = decodeURIComponent(uuidRaw);
          if (!opts.silentFail) {
            const row = store.find((r) => String(r['uuid']) === uuid);
            // R7 (opnsense/core master): the device writes the URL segment
            // STRAIGHT onto the kind's flag field — dNat rows carry `disabled`
            // (DNatController::toggleRuleAction), the other three carry
            // `enabled` (toggleBase). Mirrored here so the action's per-kind
            // comparison is pinned against realistic device behavior.
            const flag = nat.base === 'd_nat' ? 'disabled' : 'enabled';
            if (row) row[flag] = segRaw === '1' ? '1' : '0';
          }
          return { status: 200, data: { result: 'saved' } };
        }
        if (nat.rest.startsWith('del_rule/')) {
          const uuid = decodeURIComponent(nat.rest.slice('del_rule/'.length));
          if (!opts.silentFail) {
            const i = store.findIndex((r) => String(r['uuid']) === uuid);
            if (i >= 0) store.splice(i, 1);
          }
          return { status: 200, data: { result: 'saved' } };
        }
      }
      throw new Error(`statefulClient: unexpected POST ${path}`);
    },
  } as unknown as AxiosInstance;

  return { client, calls, rows, aliases, natStores };
}

function ctx(client: AxiosInstance): ActionContext {
  return {
    client,
    host: 'https://fw.example',
    deviceId: 'dev-1',
    // The actions under test never read credentials (the stand-in client
    // ignores auth) — empty fixture, same shape as configBackup.test.ts.
    credentials: {} as ActionContext['credentials'],
    edition: 'ce',
    dnsBackend: 'unbound',
    dhcpBackend: 'kea',
  };
}

function act(id: string) {
  const a = firewallActions.find((x) => x.id === id);
  if (!a) throw new Error(`action not found: ${id}`);
  return a;
}

/** A seed row in the shape the search endpoint returns (string flags). */
function ruleRow(uuid: string, over: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    uuid,
    seq: 1,
    enabled: '1',
    disabled: '0',
    action: 'pass',
    protocol: 'tcp',
    interface: 'wan',
    ipprotocol: 'inet',
    description: `seed ${uuid}`,
    ...over,
  };
}

/** A seed row in the shape the alias search endpoint returns. */
function aliasRow(uuid: string, over: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    uuid,
    seq: 1,
    enabled: '1',
    type: 'host',
    name: `alias ${uuid}`,
    content: '10.0.0.1',
    ...over,
  };
}

const searches = (calls: CallLogEntry[]): CallLogEntry[] => calls.filter((c) => c.path === SEARCH);
const aliasSearches = (calls: CallLogEntry[]): CallLogEntry[] => calls.filter((c) => c.path === ALIAS_SEARCH);
const natSearches = (calls: CallLogEntry[], base: NatBase): CallLogEntry[] =>
  calls.filter((c) => c.path === `/api/firewall/${base}/search_rule`);

/** A seed row in the shape the NAT search endpoints return (string flags). */
function natRow(uuid: string, over: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    uuid,
    seq: 1,
    interface: 'wan',
    protocol: 'TCP',
    description: `seed ${uuid}`,
    ...over,
  };
}

/** Action kind → client path base (client/firewall.ts NAT section). */
type NatKind = 'dNat' | 'sourceNat' | 'oneToOne' | 'npt';
const NAT_BASE: Record<NatKind, NatBase> = {
  dNat: 'd_nat',
  sourceNat: 'source_nat',
  oneToOne: 'one_to_one',
  npt: 'npt',
};

// -----------------------------------------------------------------------------

describe('firewall.rule.add', () => {
  it('creates the rule and reports verified:true when the re-read confirms it', async () => {
    const { client, calls, rows } = statefulClient({ seed: [ruleRow('rule-0')] });
    const r = await act('firewall.rule.add').execute(ctx(client), {
      description: 'pin-add',
      enabled: true,
      action: 'allow',
      protocol: 'tcp',
      sourceIp: '10.0.0.0/8',
      destIp: '192.168.1.50',
      scope: 'wan',
      ipVersion: 'v4',
    });
    expect(r.success).toBe(true);
    expect(r.verified).toBe(true);
    expect(r.applied).toBe(false); // staged mutate — apply is a separate step
    expect(r.details?.['uuid']).toBe('new-rule-1');
    // Wire contract (pre-change): POST /add_rule with the body nested under
    // { rule }, OPNsense field names, canonical values mapped
    // (allow→pass, enabled→disabled:'0', scope→interface, v4→inet).
    const addCall = calls.find((c) => c.path === ADD);
    expect(addCall).toBeDefined();
    expect(addCall!.body).toEqual({
      rule: {
        description: 'pin-add',
        disabled: '0',
        action: 'pass',
        protocol: 'tcp',
        source_net: '10.0.0.0/8',
        destination_net: '192.168.1.50',
        interface: 'wan',
        ipprotocol: 'inet',
      },
    });
    // The re-read confirmed the row that actually landed in the store.
    const landed = rows.find((x) => String(x['uuid']) === 'new-rule-1');
    expect(landed?.['description']).toBe('pin-add');
    expect(searches(calls).length).toBeGreaterThan(0);
  });

  it('fails with "Verification failed" when the write silently did not take (silent-failure guard)', async () => {
    const { client, rows } = statefulClient({ silentFail: true });
    const r = await act('firewall.rule.add').execute(ctx(client), { description: 'ghost rule' });
    expect(r.success).toBe(false);
    expect(r.error).toMatch(/Verification failed/);
    expect(r.verified).not.toBe(true);
    // The store never received the row — the guard caught the silent non-write.
    expect(rows).toHaveLength(0);
  });

  it('fails when the add response carries no uuid', async () => {
    const { client, calls } = statefulClient({ addWithoutUuid: true });
    const r = await act('firewall.rule.add').execute(ctx(client), { description: 'uuidless' });
    expect(r.success).toBe(false);
    expect(r.error).toMatch(/no uuid/);
    // Short-circuit: no verification search was attempted.
    expect(searches(calls)).toHaveLength(0);
  });

  it('propagates the write failure without attempting verification', async () => {
    const { client, calls } = statefulClient({ addFails: true });
    const r = await act('firewall.rule.add').execute(ctx(client), { description: 'doomed' });
    expect(r.success).toBe(false);
    expect(r.verified).not.toBe(true);
    // The call log proves the failed add was the LAST device interaction:
    // no search_rule call at all (verification never started).
    expect(searches(calls)).toHaveLength(0);
    expect(calls[calls.length - 1]?.path).toBe(ADD);
  });
});

describe('firewall.rule.update', () => {
  const seedRow = (): Record<string, unknown> =>
    ruleRow('rule-1', { description: 'old desc', action: 'block', protocol: 'udp' });

  it('reports verified:true when the written fields match on re-read', async () => {
    const { client, calls, rows } = statefulClient({ seed: [seedRow()] });
    const r = await act('firewall.rule.update').execute(ctx(client), {
      vendorRuleId: 'rule-1',
      description: 'new desc',
      action: 'allow',
    });
    expect(r.success).toBe(true);
    expect(r.verified).toBe(true);
    expect(r.applied).toBe(false);
    expect(r.details?.['uuid']).toBe('rule-1');
    // Partial patch: only the provided fields go on the wire.
    const setCall = calls.find((c) => c.path === '/api/firewall/filter/set_rule/rule-1');
    expect(setCall).toBeDefined();
    expect(setCall!.body).toEqual({ rule: { description: 'new desc', action: 'pass' } });
    // The store reflects the write; unprovided fields keep their values.
    const row = rows.find((x) => String(x['uuid']) === 'rule-1');
    expect(row?.['description']).toBe('new desc');
    expect(row?.['action']).toBe('pass');
    expect(row?.['protocol']).toBe('udp');
  });

  it('fails when the re-read row misses a written field', async () => {
    const { client, rows } = statefulClient({ seed: [seedRow()], silentFail: true });
    const r = await act('firewall.rule.update').execute(ctx(client), {
      vendorRuleId: 'rule-1',
      description: 'new desc',
    });
    expect(r.success).toBe(false);
    expect(r.error).toMatch(/Verification failed/);
    // The store kept the old value — the re-read caught the miss.
    expect(rows.find((x) => String(x['uuid']) === 'rule-1')?.['description']).toBe('old desc');
  });

  it('fails when the rule is gone after update', async () => {
    const { client, rows } = statefulClient({ seed: [seedRow()], deleteOnSet: true });
    const r = await act('firewall.rule.update').execute(ctx(client), {
      vendorRuleId: 'rule-1',
      description: 'new desc',
    });
    expect(r.success).toBe(false);
    expect(r.error).toMatch(/Verification failed/);
    expect(rows.find((x) => String(x['uuid']) === 'rule-1')).toBeUndefined();
  });
});

describe('firewall.rule.toggle', () => {
  it('reports verified:true when the disabled flag matches the requested state', async () => {
    const { client, calls, rows } = statefulClient({ seed: [ruleRow('rule-2', { disabled: '0' })] });
    const r = await act('firewall.rule.toggle').execute(ctx(client), { vendorRuleId: 'rule-2', enabled: false });
    expect(r.success).toBe(true);
    expect(r.verified).toBe(true);
    expect(r.applied).toBe(false);
    // String normalization pinned: OPNsense's flag is the STRING '1', not a boolean.
    expect(rows.find((x) => String(x['uuid']) === 'rule-2')?.['disabled']).toBe('1');
    // The toggle route carries the enabled flag as a path segment (…/toggle_rule/<uuid>/<0|1>).
    expect(calls.find((c) => c.path === '/api/firewall/filter/toggle_rule/rule-2/0')).toBeDefined();
  });

  it('fails when the re-read disagrees on the enabled state', async () => {
    const { client } = statefulClient({ seed: [ruleRow('rule-2', { disabled: '0' })], silentFail: true });
    const r = await act('firewall.rule.toggle').execute(ctx(client), { vendorRuleId: 'rule-2', enabled: false });
    expect(r.success).toBe(false);
    expect(r.error).toMatch(/Verification failed/);
  });
});

describe('firewall.rule.delete', () => {
  it('reports verified:true when the re-read confirms absence', async () => {
    const { client, calls, rows } = statefulClient({ seed: [ruleRow('rule-3'), ruleRow('rule-4')] });
    const r = await act('firewall.rule.delete').execute(ctx(client), { vendorRuleId: 'rule-3' });
    expect(r.success).toBe(true);
    expect(r.verified).toBe(true);
    expect(r.applied).toBe(false);
    expect(rows.find((x) => String(x['uuid']) === 'rule-3')).toBeUndefined();
    expect(calls.find((c) => c.path === '/api/firewall/filter/del_rule/rule-3')).toBeDefined();
    // The sibling rule survived — the delete targeted only the named uuid.
    expect(rows.find((x) => String(x['uuid']) === 'rule-4')).toBeDefined();
  });

  it('fails when the rule is still present after delete', async () => {
    const { client, rows } = statefulClient({ seed: [ruleRow('rule-3')], silentFail: true });
    const r = await act('firewall.rule.delete').execute(ctx(client), { vendorRuleId: 'rule-3' });
    expect(r.success).toBe(false);
    expect(r.error).toMatch(/still present|Verification failed/);
    expect(rows.find((x) => String(x['uuid']) === 'rule-3')).toBeDefined();
  });

  it('does not report absence when the verification search itself fails', async () => {
    const { client, rows } = statefulClient({ seed: [ruleRow('rule-3')], readDown: true });
    const r = await act('firewall.rule.delete').execute(ctx(client), { vendorRuleId: 'rule-3' });
    // The del itself succeeded (the row is gone from the store) — but a
    // failed read is NEVER an affirmative "absent": success stays false.
    expect(rows.find((x) => String(x['uuid']) === 'rule-3')).toBeUndefined();
    expect(r.success).toBe(false);
    expect(r.verified).not.toBe(true);
  });
});

describe('firewall.apply', () => {
  const seedRows = (): Record<string, unknown>[] => [ruleRow('rule-a'), ruleRow('rule-b'), ruleRow('rule-c')];

  it('reports verified:true when the post-apply rule set matches the pre-apply capture', async () => {
    const { client, calls } = statefulClient({ seed: seedRows() });
    const r = await act('firewall.apply').execute(ctx(client), {});
    expect(r.success).toBe(true);
    expect(r.applied).toBe(true);
    expect(r.verified).toBe(true);
    expect(r.details?.['before']).toEqual({ uuids: ['rule-a', 'rule-b', 'rule-c'] });
    expect(r.details?.['after']).toEqual({ uuids: ['rule-a', 'rule-b', 'rule-c'] });
    // Capture order pinned: pre-search BEFORE apply, post-search AFTER.
    expect(calls.map((c) => `${c.method} ${c.path}`)).toEqual([
      `get ${SEARCH}`,
      `post ${APPLY}`,
      `get ${SEARCH}`,
    ]);
  });

  it('reports verified:true when the rule set is unchanged but reordered (order-independent set equality)', async () => {
    // Pin for sameUuidSet: a concurrent REORDER must not fail a plan that
    // applied — apply confirms the rule SET, not the row ordering.
    const { client } = statefulClient({ seed: seedRows(), onApply: (rows) => rows.reverse() });
    const r = await act('firewall.apply').execute(ctx(client), {});
    expect(r.success).toBe(true);
    expect(r.verified).toBe(true);
    expect(r.details?.['before']).toEqual({ uuids: ['rule-a', 'rule-b', 'rule-c'] });
    expect(r.details?.['after']).toEqual({ uuids: ['rule-c', 'rule-b', 'rule-a'] });
  });

  it('reports verified:false when the rule set changed during apply (concurrent edit)', async () => {
    const { client } = statefulClient({
      seed: seedRows(),
      onApply: (rows) => {
        const i = rows.findIndex((x) => String(x['uuid']) === 'rule-b');
        if (i >= 0) rows.splice(i, 1);
      },
    });
    const r = await act('firewall.apply').execute(ctx(client), {});
    // SOFT verification: the apply itself succeeded — report, don't fail.
    expect(r.success).toBe(true);
    expect(r.applied).toBe(true);
    expect(r.verified).toBe(false);
    expect(String(r.details?.['verification'])).toMatch(/concurrent edit|changed/);
    expect(r.details?.['before']).toEqual({ uuids: ['rule-a', 'rule-b', 'rule-c'] });
    expect(r.details?.['after']).toEqual({ uuids: ['rule-a', 'rule-c'] });
  });

  it('reports verified:false when the post-apply read is unavailable', async () => {
    const { client } = statefulClient({ seed: seedRows(), postReadDown: true });
    const r = await act('firewall.apply').execute(ctx(client), {});
    expect(r.success).toBe(true);
    expect(r.verified).toBe(false);
    // Pre-capture worked; the post-capture read failed → after.uuids null.
    expect(r.details?.['before']).toEqual({ uuids: ['rule-a', 'rule-b', 'rule-c'] });
    expect(r.details?.['after']).toEqual({ uuids: null });
    expect(String(r.details?.['verification'])).toMatch(/unavailable|changed|concurrent edit/);
  });

  it('fails when the apply API itself fails', async () => {
    const { client } = statefulClient({ seed: seedRows(), applyFails: true });
    const r = await act('firewall.apply').execute(ctx(client), {});
    expect(r.success).toBe(false);
    expect(r.applied).toBe(false);
    expect(r.verified).not.toBe(true);
  });
});

// -----------------------------------------------------------------------------
// Alias family (firewall.alias.*) — same verification contract as the rule
// family, against the alias config source (/api/firewall/alias/search_item).
// -----------------------------------------------------------------------------

describe('firewall.alias.add', () => {
  it('creates the alias and reports verified:true when the re-read confirms it', async () => {
    const { client, calls, aliases } = statefulClient({ aliasSeed: [aliasRow('alias-0')] });
    const r = await act('firewall.alias.add').execute(ctx(client), {
      item: { name: 'pin-alias', type: 'host', content: '10.1.0.50' },
    });
    expect(r.success).toBe(true);
    expect(r.verified).toBe(true);
    expect(r.applied).toBe(false); // staged mutate — reconfigure is a separate step
    expect(r.details?.['uuid']).toBe('new-alias-1');
    // Wire contract (pre-change): POST /add_item with the body nested under
    // { item } — the alias object goes out exactly as provided.
    const addCall = calls.find((c) => c.path === ALIAS_ADD);
    expect(addCall).toBeDefined();
    expect(addCall!.body).toEqual({ item: { name: 'pin-alias', type: 'host', content: '10.1.0.50' } });
    // The re-read confirmed the row that actually landed in the store.
    const landed = aliases.find((x) => String(x['uuid']) === 'new-alias-1');
    expect(landed?.['name']).toBe('pin-alias');
    expect(aliasSearches(calls).length).toBeGreaterThan(0);
  });

  it('fails with "Verification failed" when the write silently did not take', async () => {
    const { client, aliases } = statefulClient({ silentFail: true });
    const r = await act('firewall.alias.add').execute(ctx(client), { item: { name: 'ghost alias' } });
    expect(r.success).toBe(false);
    expect(r.error).toMatch(/Verification failed/);
    expect(r.verified).not.toBe(true);
    // The store never received the alias — the guard caught the silent non-write.
    expect(aliases).toHaveLength(0);
  });

  it('fails when the add response carries no uuid', async () => {
    const { client, calls } = statefulClient({ addWithoutUuid: true });
    const r = await act('firewall.alias.add').execute(ctx(client), { item: { name: 'uuidless' } });
    expect(r.success).toBe(false);
    expect(r.error).toMatch(/no uuid/);
    // Short-circuit: no verification search was attempted.
    expect(aliasSearches(calls)).toHaveLength(0);
  });
});

describe('firewall.alias.update', () => {
  const seedAlias = (): Record<string, unknown> =>
    aliasRow('alias-1', { name: 'old name', content: '10.0.0.1' });

  it('reports verified:true when the written fields match on re-read', async () => {
    const { client, calls, aliases } = statefulClient({ aliasSeed: [seedAlias()] });
    const r = await act('firewall.alias.update').execute(ctx(client), {
      uuid: 'alias-1',
      item: { name: 'new name', content: '10.0.0.99' },
    });
    expect(r.success).toBe(true);
    expect(r.verified).toBe(true);
    expect(r.applied).toBe(false);
    expect(r.details?.['uuid']).toBe('alias-1');
    // Partial patch: only the provided fields go on the wire, nested under { item }.
    const setCall = calls.find((c) => c.path === '/api/firewall/alias/set_item/alias-1');
    expect(setCall).toBeDefined();
    expect(setCall!.body).toEqual({ item: { name: 'new name', content: '10.0.0.99' } });
    // The store reflects the write; unprovided fields keep their values.
    const row = aliases.find((x) => String(x['uuid']) === 'alias-1');
    expect(row?.['name']).toBe('new name');
    expect(row?.['content']).toBe('10.0.0.99');
    expect(row?.['type']).toBe('host');
  });

  it('fails when the re-read row misses a written field', async () => {
    const { client, aliases } = statefulClient({ aliasSeed: [seedAlias()], silentFail: true });
    const r = await act('firewall.alias.update').execute(ctx(client), {
      uuid: 'alias-1',
      item: { name: 'new name' },
    });
    expect(r.success).toBe(false);
    expect(r.error).toMatch(/Verification failed/);
    // The store kept the old value — the re-read caught the miss.
    expect(aliases.find((x) => String(x['uuid']) === 'alias-1')?.['name']).toBe('old name');
  });
});

describe('firewall.alias.delete', () => {
  it('reports verified:true when the re-read confirms absence', async () => {
    const { client, calls, aliases } = statefulClient({ aliasSeed: [aliasRow('alias-3'), aliasRow('alias-4')] });
    const r = await act('firewall.alias.delete').execute(ctx(client), { uuid: 'alias-3' });
    expect(r.success).toBe(true);
    expect(r.verified).toBe(true);
    expect(r.applied).toBe(false);
    expect(aliases.find((x) => String(x['uuid']) === 'alias-3')).toBeUndefined();
    expect(calls.find((c) => c.path === '/api/firewall/alias/del_item/alias-3')).toBeDefined();
    // The sibling alias survived — the delete targeted only the named uuid.
    expect(aliases.find((x) => String(x['uuid']) === 'alias-4')).toBeDefined();
  });

  it('fails when the alias is still present after delete', async () => {
    const { client, aliases } = statefulClient({ aliasSeed: [aliasRow('alias-3')], silentFail: true });
    const r = await act('firewall.alias.delete').execute(ctx(client), { uuid: 'alias-3' });
    expect(r.success).toBe(false);
    expect(r.error).toMatch(/still present|Verification failed/);
    expect(aliases.find((x) => String(x['uuid']) === 'alias-3')).toBeDefined();
  });

  it('does not report absence when the verification search itself fails', async () => {
    const { client, aliases } = statefulClient({ aliasSeed: [aliasRow('alias-3')], readDown: true });
    const r = await act('firewall.alias.delete').execute(ctx(client), { uuid: 'alias-3' });
    // The del itself succeeded (the row is gone from the store) — but a
    // failed read is NEVER an affirmative "absent": success stays false.
    expect(aliases.find((x) => String(x['uuid']) === 'alias-3')).toBeUndefined();
    expect(r.success).toBe(false);
    expect(r.verified).not.toBe(true);
  });
});

describe('firewall.alias.reconfigure', () => {
  const seedAliases = (): Record<string, unknown>[] => [aliasRow('alias-a'), aliasRow('alias-b'), aliasRow('alias-c')];

  it('reports verified:true when the post-reconfigure alias set matches the pre-capture', async () => {
    const { client, calls } = statefulClient({ aliasSeed: seedAliases() });
    const r = await act('firewall.alias.reconfigure').execute(ctx(client), {});
    expect(r.success).toBe(true);
    expect(r.applied).toBe(true);
    expect(r.verified).toBe(true);
    expect(r.details?.['before']).toEqual({ uuids: ['alias-a', 'alias-b', 'alias-c'] });
    expect(r.details?.['after']).toEqual({ uuids: ['alias-a', 'alias-b', 'alias-c'] });
    // Capture order pinned: pre-search BEFORE reconfigure, post-search AFTER.
    expect(calls.map((c) => `${c.method} ${c.path}`)).toEqual([
      `get ${ALIAS_SEARCH}`,
      `post ${ALIAS_RECONFIGURE}`,
      `get ${ALIAS_SEARCH}`,
    ]);
  });

  it('reports verified:false when the alias set changed (concurrent edit or read unavailable)', async () => {
    // Concurrent edit: an alias disappears mid-reconfigure — SOFT verification,
    // success stays true (a concurrent edit must not fail a plan that applied).
    const { client } = statefulClient({
      aliasSeed: seedAliases(),
      onReconfigure: (rows) => {
        const i = rows.findIndex((x) => String(x['uuid']) === 'alias-b');
        if (i >= 0) rows.splice(i, 1);
      },
    });
    const r = await act('firewall.alias.reconfigure').execute(ctx(client), {});
    expect(r.success).toBe(true);
    expect(r.applied).toBe(true);
    expect(r.verified).toBe(false);
    expect(String(r.details?.['verification'])).toMatch(/concurrent edit|changed/);
    expect(r.details?.['before']).toEqual({ uuids: ['alias-a', 'alias-b', 'alias-c'] });
    expect(r.details?.['after']).toEqual({ uuids: ['alias-a', 'alias-c'] });

    // Read unavailable: post-capture search fails while the pre-capture worked.
    const down = statefulClient({ aliasSeed: seedAliases(), postReadDown: true });
    const r2 = await act('firewall.alias.reconfigure').execute(ctx(down.client), {});
    expect(r2.success).toBe(true);
    expect(r2.verified).toBe(false);
    expect(r2.details?.['before']).toEqual({ uuids: ['alias-a', 'alias-b', 'alias-c'] });
    expect(r2.details?.['after']).toEqual({ uuids: null });
    expect(String(r2.details?.['verification'])).toMatch(/unavailable|changed|concurrent edit/);
  });
});

// -----------------------------------------------------------------------------
// NAT families (firewall.dNat / sourceNat / oneToOne / npt × add/update/toggle/
// delete) — all 16 write actions are generated by ONE flatMap factory in
// firewall.ts, so the verification wiring is shared code. The it.each tests
// pin the per-kind wiring (right path base, right store, wire contract); the
// dNat deep-branch describe pins the verification semantics (one kind
// deep-pins the shared factory's behavior, the parameterized tests pin that
// every kind routes to its own endpoint).
// -----------------------------------------------------------------------------

describe('firewall NAT add (generated factory)', () => {
  it.each(['dNat', 'sourceNat', 'oneToOne', 'npt'] as const)(
    'firewall.%s.add reports verified:true when the re-read confirms it',
    async (kind) => {
      const base = NAT_BASE[kind];
      const natSeed: Record<NatBase, Record<string, unknown>[]> = { d_nat: [], source_nat: [], one_to_one: [], npt: [] };
      natSeed[base] = [natRow('nat-seed')];
      const { client, calls, natStores } = statefulClient({ natSeed });
      const rule = { interface: 'lan', protocol: 'TCP', description: `pin ${kind} add` };
      const r = await act(`firewall.${kind}.add`).execute(ctx(client), { rule });
      expect(r.success).toBe(true);
      expect(r.verified).toBe(true);
      expect(r.applied).toBe(false); // staged mutate — apply is a separate step
      expect(r.details?.['uuid']).toBe('new-nat-1');
      // Wire contract (pre-change): POST to the PER-KIND add_rule path with the
      // native object nested under { rule } — NAT rules pass through as-is
      // (no canonical→native mapping like the filter-rule family).
      const addCall = calls.find((c) => c.path === `/api/firewall/${base}/add_rule`);
      expect(addCall).toBeDefined();
      expect(addCall!.body).toEqual({ rule });
      // The re-read confirmed the row that actually landed in the per-kind store.
      const landed = natStores[base].find((x) => String(x['uuid']) === 'new-nat-1');
      expect(landed?.['description']).toBe(`pin ${kind} add`);
      expect(natSearches(calls, base).length).toBeGreaterThan(0);
    },
  );
});

describe('firewall NAT delete (generated factory)', () => {
  it.each(['dNat', 'sourceNat', 'oneToOne', 'npt'] as const)(
    'firewall.%s.delete reports verified:true when the re-read confirms absence',
    async (kind) => {
      const base = NAT_BASE[kind];
      const natSeed: Record<NatBase, Record<string, unknown>[]> = { d_nat: [], source_nat: [], one_to_one: [], npt: [] };
      natSeed[base] = [natRow('nat-3'), natRow('nat-4')];
      const { client, calls, natStores } = statefulClient({ natSeed });
      const r = await act(`firewall.${kind}.delete`).execute(ctx(client), { uuid: 'nat-3' });
      expect(r.success).toBe(true);
      expect(r.verified).toBe(true);
      expect(r.applied).toBe(false);
      expect(r.details?.['uuid']).toBe('nat-3');
      expect(natStores[base].find((x) => String(x['uuid']) === 'nat-3')).toBeUndefined();
      expect(calls.find((c) => c.path === `/api/firewall/${base}/del_rule/nat-3`)).toBeDefined();
      // The sibling rule survived — the delete targeted only the named uuid.
      expect(natStores[base].find((x) => String(x['uuid']) === 'nat-4')).toBeDefined();
    },
  );
});

describe('firewall NAT update (generated factory)', () => {
  it.each(['dNat', 'sourceNat', 'oneToOne', 'npt'] as const)(
    'firewall.%s.update reports verified:true when the re-read confirms the written fields',
    async (kind) => {
      const base = NAT_BASE[kind];
      // Seed the SAME uuid in ALL FOUR NAT stores so a wrong-kind ops mapping
      // would land on a sibling store — the untouched assertions below catch it.
      const natSeed: Record<NatBase, Record<string, unknown>[]> = {
        d_nat: [natRow('nat-1', { description: 'old desc', disabled: '0' })],
        source_nat: [natRow('nat-1', { description: 'old desc', enabled: '1' })],
        one_to_one: [natRow('nat-1', { description: 'old desc', enabled: '1' })],
        npt: [natRow('nat-1', { description: 'old desc', enabled: '1' })],
      };
      const { client, calls, natStores } = statefulClient({ natSeed });
      const fields = { description: 'new desc', interface: 'lan' };
      const r = await act(`firewall.${kind}.update`).execute(ctx(client), {
        uuid: 'nat-1',
        rule: fields,
      });
      expect(r.success).toBe(true);
      expect(r.verified).toBe(true);
      expect(r.applied).toBe(false);
      expect(r.details?.['uuid']).toBe('nat-1');
      // Per-kind wiring: the set hits THIS kind's endpoint with the { rule } body.
      const setCall = calls.find((c) => c.path === `/api/firewall/${base}/set_rule/nat-1`);
      expect(setCall).toBeDefined();
      expect(setCall!.body).toEqual({ rule: fields });
      // This kind's store row carries the written fields…
      const row = natStores[base].find((x) => String(x['uuid']) === 'nat-1');
      expect(row?.['description']).toBe('new desc');
      expect(row?.['interface']).toBe('lan');
      // …and the sibling stores are untouched.
      for (const other of NAT_BASES) {
        if (other === base) continue;
        expect(natStores[other].find((x) => String(x['uuid']) === 'nat-1')?.['description']).toBe('old desc');
      }
    },
  );
});

describe('firewall NAT toggle (generated factory)', () => {
  it.each(['dNat', 'sourceNat', 'oneToOne', 'npt'] as const)(
    'firewall.%s.toggle reports verified:true when the re-read confirms the flag the device wrote',
    async (kind) => {
      const base = NAT_BASE[kind];
      // R7 mirror in the stand-in: the toggle URL segment is written onto the
      // kind's flag field — dNat rows carry `disabled`, the other three
      // `enabled`. Seed the PRE-toggle state in ALL FOUR stores (same uuid)
      // so a wrong-kind ops mapping would flip a sibling store.
      const natSeed: Record<NatBase, Record<string, unknown>[]> = {
        d_nat: [natRow('nat-1', { disabled: '1' })],
        source_nat: [natRow('nat-1', { enabled: '0' })],
        one_to_one: [natRow('nat-1', { enabled: '0' })],
        npt: [natRow('nat-1', { enabled: '0' })],
      };
      const { client, calls, natStores } = statefulClient({ natSeed });
      // dNat: the client's segment is inverted relative to intent —
      // enabled:false ⇒ segment '0' ⇒ the device writes disabled:'0' (the
      // rule becomes ENABLED). The action verifies what the device actually
      // wrote: the inverted-but-honest verified:true outcome.
      // The other three: enabled:true ⇒ segment '1' ⇒ enabled:'1'.
      const enabled = kind !== 'dNat';
      const segment = enabled ? '1' : '0';
      const r = await act(`firewall.${kind}.toggle`).execute(ctx(client), {
        uuid: 'nat-1',
        enabled,
      });
      expect(r.success).toBe(true);
      expect(r.verified).toBe(true);
      expect(r.applied).toBe(false);
      expect(r.details?.['uuid']).toBe('nat-1');
      // Per-kind wiring: the toggle hits THIS kind's endpoint with the segment.
      expect(
        calls.find((c) => c.path === `/api/firewall/${base}/toggle_rule/nat-1/${segment}`),
      ).toBeDefined();
      // This kind's store row carries the segment on the flag the device writes.
      const flag = kind === 'dNat' ? 'disabled' : 'enabled';
      const row = natStores[base].find((x) => String(x['uuid']) === 'nat-1');
      expect(row?.[flag]).toBe(segment);
      // …and the sibling stores kept their pre-toggle flags.
      for (const other of NAT_BASES) {
        if (other === base) continue;
        const sib = natStores[other].find((x) => String(x['uuid']) === 'nat-1');
        expect(sib?.[other === 'd_nat' ? 'disabled' : 'enabled']).toBe(other === 'd_nat' ? '1' : '0');
      }
    },
  );
});

describe('firewall.dNat verification branches', () => {
  it('fails when the update re-read misses a written field', async () => {
    const { client, natStores } = statefulClient({
      natSeed: { d_nat: [natRow('nat-1', { description: 'old desc' })] },
      silentFail: true,
    });
    const r = await act('firewall.dNat.update').execute(ctx(client), {
      uuid: 'nat-1',
      rule: { description: 'new desc' },
    });
    expect(r.success).toBe(false);
    expect(r.error).toMatch(/Verification failed/);
    // The store kept the old value — the re-read caught the miss.
    expect(natStores.d_nat.find((x) => String(x['uuid']) === 'nat-1')?.['description']).toBe('old desc');
  });

  it('fails when the toggle re-read disagrees on the enabled state', async () => {
    // R7 pin: dNat rows carry `disabled` — DNatController::toggleRuleAction
    // writes the URL segment STRAIGHT onto it (the other three kinds write
    // `enabled` via toggleBase). The seed sets enabled='1' so a WRONG-field
    // comparison would falsely succeed; only comparing `disabled` (which
    // silentFail leaves at '0') fails honestly.
    const { client } = statefulClient({
      natSeed: { d_nat: [natRow('nat-2', { disabled: '0', enabled: '1' })] },
      silentFail: true,
    });
    const r = await act('firewall.dNat.toggle').execute(ctx(client), { uuid: 'nat-2', enabled: true });
    expect(r.success).toBe(false);
    expect(r.error).toMatch(/Verification failed/);
  });

  it('fails when the add response carries no uuid', async () => {
    const { client, calls } = statefulClient({ addWithoutUuid: true });
    const r = await act('firewall.dNat.add').execute(ctx(client), { rule: { description: 'uuidless nat' } });
    expect(r.success).toBe(false);
    expect(r.error).toMatch(/no uuid/);
    // Short-circuit: no verification search was attempted.
    expect(natSearches(calls, 'd_nat')).toHaveLength(0);
  });

  it('fails when the write silently did not take', async () => {
    const { client, natStores } = statefulClient({ silentFail: true });
    const r = await act('firewall.dNat.add').execute(ctx(client), { rule: { description: 'ghost nat' } });
    expect(r.success).toBe(false);
    expect(r.error).toMatch(/Verification failed/);
    expect(r.verified).not.toBe(true);
    // The store never received the row — the guard caught the silent non-write.
    expect(natStores.d_nat).toHaveLength(0);
  });

  it('does not report absence when the verification search fails', async () => {
    const { client, natStores } = statefulClient({
      natSeed: { d_nat: [natRow('nat-3')] },
      readDown: true,
    });
    const r = await act('firewall.dNat.delete').execute(ctx(client), { uuid: 'nat-3' });
    // The del itself succeeded (the row is gone from the store) — but a
    // failed read is NEVER an affirmative "absent": success stays false.
    expect(natStores.d_nat.find((x) => String(x['uuid']) === 'nat-3')).toBeUndefined();
    expect(r.success).toBe(false);
    expect(r.verified).not.toBe(true);
  });
});

// ---------------------------------------------------------------------------
// Domain-wide sweep ratchet (Task 5, tests-only).
//
// Every write/dangerous action in the module must be exercised against a
// state-aware stand-in and report verified:true. The coverage test below
// ratchets: a future write action added without a table entry (or without
// verification) fails the suite until it is wired or explicitly listed here
// with justification.
//
// R6: each entry gets a FRESH statefulClient seeded per the table notes -
// no cross-entry state bleed. The stand-in echoes written keys into rows,
// so every happy-path sweep confirms on the FIRST poll probe (no 10s
// windows; pollUntil is probe-first - see plugin-sdk verification.ts).
// ---------------------------------------------------------------------------

interface SweepEntry {
  /** Mock-level input for the action's execute(). */
  input: Record<string, unknown>;
  /** Stand-in seed options for this entry's FRESH client. */
  opts?: StandInOptions;
}

/** The NAT rule shape written by add/update and re-read by confirmNatWritten. */
const SWEEP_NAT_RULE: Record<string, unknown> = {
  interface: 'wan',
  protocol: 'TCP',
  target: '10.0.0.5',
};

/** Per-kind NAT seeds: uuid-nat-1 in each kind's store (R6: fresh per entry). */
function natSweepOpts(kind: NatKind): StandInOptions {
  const natSeed: Partial<Record<NatBase, Record<string, unknown>[]>> = {};
  natSeed[NAT_BASE[kind]] = [natRow('uuid-nat-1')];
  return { natSeed };
}

/**
 * The 25-entry sweep table - keyed by action id so the coverage ratchet can
 * diff key sets in BOTH directions. Seeded so re-reads confirm; the stand-in
 * echoes written keys into rows, pinning uuid plumbing + search wiring
 * (field semantics are pinned by the per-family fail-branch tests above).
 */
const SWEEP_TABLE: Record<string, SweepEntry> = {
  // --- rule family + apply (5) ---
  'firewall.rule.add': {
    input: {
      description: 'sweep-rule',
      action: 'allow',
      protocol: 'tcp',
      sourceIp: '10.0.0.0/8',
      destIp: '10.1.0.0/16',
      destPort: '443',
    },
  },
  'firewall.rule.update': {
    input: { vendorRuleId: 'uuid-rule-1', description: 'sweep-rule', action: 'deny' },
    opts: { seed: [ruleRow('uuid-rule-1')] },
  },
  'firewall.rule.toggle': {
    input: { vendorRuleId: 'uuid-rule-1', enabled: false },
    opts: { seed: [ruleRow('uuid-rule-1')] },
  },
  'firewall.rule.delete': {
    input: { vendorRuleId: 'uuid-rule-1' },
    opts: { seed: [ruleRow('uuid-rule-1')] },
  },
  'firewall.apply': {
    // Soft-verified: pre/post rule-uuid sets must be identical (sameUuidSet).
    input: {},
    opts: { seed: [ruleRow('uuid-rule-1')] },
  },
  // --- alias family (4) ---
  'firewall.alias.add': {
    input: { item: { name: 'sweep-alias', type: 'host', content: '10.2.0.1' } },
  },
  'firewall.alias.update': {
    input: { uuid: 'uuid-alias-1', item: { name: 'sweep-alias', content: '10.2.0.2' } },
    opts: { aliasSeed: [aliasRow('uuid-alias-1')] },
  },
  'firewall.alias.delete': {
    input: { uuid: 'uuid-alias-1' },
    opts: { aliasSeed: [aliasRow('uuid-alias-1')] },
  },
  'firewall.alias.reconfigure': {
    // Soft-verified: pre/post alias-uuid sets must be identical.
    input: {},
  },
};

// --- NAT families (16 = 4 kinds x add/update/toggle/delete; do not collapse) ---
for (const kind of ['dNat', 'sourceNat', 'oneToOne', 'npt'] as const) {
  SWEEP_TABLE[`firewall.${kind}.add`] = {
    input: { rule: { ...SWEEP_NAT_RULE } },
  };
  SWEEP_TABLE[`firewall.${kind}.update`] = {
    // The update writes fields confirmNatWritten re-reads, so verified holds.
    input: { uuid: 'uuid-nat-1', rule: { ...SWEEP_NAT_RULE } },
    opts: natSweepOpts(kind),
  };
  SWEEP_TABLE[`firewall.${kind}.toggle`] = {
    // dNat rows carry `disabled`, the other three `enabled` - the stand-in
    // mirrors the device (R7) and the action compares the field it wrote.
    input: { uuid: 'uuid-nat-1', enabled: false },
    opts: natSweepOpts(kind),
  };
  SWEEP_TABLE[`firewall.${kind}.delete`] = {
    input: { uuid: 'uuid-nat-1' },
    opts: natSweepOpts(kind),
  };
}

describe('firewall domain sweep (verified:true ratchet)', () => {
  it('sweep: every firewall write action reports verified:true against a state-aware device', async () => {
    const failures: string[] = [];
    for (const [id, entry] of Object.entries(SWEEP_TABLE)) {
      // R6: a FRESH stand-in per entry - each seeds its own rows, so no
      // cross-entry state bleed (deletes/toggles cannot leak between rows).
      const { client } = statefulClient(entry.opts ?? {});
      const r = await act(id).execute(ctx(client), entry.input);
      // jest's expect() takes no message argument, so the action id rides in
      // the collected-failure strings; a non-empty list names every offender.
      if (r.verified !== true) {
        failures.push(
          `${id} -> verified:${String(r.verified)}` +
            (r.error ? ` error:${r.error}` : ''),
        );
      }
    }
    expect(failures).toEqual([]);
  });

  it('sweep coverage: no write/dangerous action is missing from the sweep table', () => {
    const writeIds = firewallActions
      .filter((a) => a.riskLevel === 'write' || a.riskLevel === 'dangerous')
      .map((a) => a.id)
      .sort();
    const tableIds = Object.keys(SWEEP_TABLE).sort();
    // Assert BOTH directions; the failure message lists the drift.
    const missing = writeIds.filter((id) => !tableIds.includes(id));
    const extra = tableIds.filter((id) => !writeIds.includes(id));
    expect({ missing, extra }).toEqual({ missing: [], extra: [] });
  });
});
