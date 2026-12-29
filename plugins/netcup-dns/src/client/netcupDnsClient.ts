/**
 * Legacy netcup CCP DNS API client (read-only, phase 1).
 *
 * Endpoint: https://ccp.netcup.net/run/webservice/servers/endpoint.php?JSON
 * (the `?JSON` REST variant of the legacy CCP web-service endpoint).
 *
 * Wire format pinned from two independent battle-tested sources that agree
 * exactly (see test/netcupDnsClient.test.ts header):
 *   - acme.sh dns_netcup.sh (legacy login/logout/updateDnsRecords usage)
 *   - aellwein/netcup-dns-api pkg/v1/api.go (all six legacy operations)
 *
 * Session model: `login` mints an `apisessionid`; every subsequent call carries
 * it in `param`; `logout` releases it (best-effort — never throws). The plugin
 * logs in fresh per poll cycle, so no session state outlives a collection.
 *
 * Error classification (drives the plugin's health policy):
 *   - 'auth'      — HTTP 401/403, or a vendor error whose message/code smells
 *                   like credentials/session problems. Always surfaces as
 *                   device-critical (the user must fix the secret).
 *   - 'notfound'  — statuscode 5028 (zone/domain not in this account). Per-domain
 *                   and non-fatal: the poll skips that domain and keeps the rest.
 *   - 'transient' — everything else (network, 5xx, unknown vendor errors). The
 *                   caller may serve the last-good snapshot instead.
 */

import axios, { AxiosInstance } from 'axios';

export type NetcupDnsErrorKind = 'auth' | 'notfound' | 'transient';

export class NetcupDnsApiError extends Error {
  readonly kind: NetcupDnsErrorKind;
  readonly statuscode?: number;

  constructor(kind: NetcupDnsErrorKind, statuscode: number | undefined, message: string) {
    super(message);
    this.name = 'NetcupDnsApiError';
    this.kind = kind;
    this.statuscode = statuscode;
  }
}

/** Zone metadata as returned by `infoDnsZone` (aellwein DnsZoneData). */
export interface ZoneData {
  name: string;
  ttl: string;
  serial: string;
  refresh: string;
  retry: string;
  expire: string;
  dnssecstatus: boolean;
}

/** One DNS record as returned by `infoDnsRecords` (aellwein DnsRecord). */
export interface RecordData {
  id: string;
  hostname: string;
  type: string;
  priority: string;
  destination: string;
  deleterecord: boolean;
  state: string;
}

/**
 * One record operation in the `updateDnsRecords` wire shape — ALL fields are
 * STRINGS (pinned from acme.sh + aellwein): add = `id:""` +
 * `deleterecord:"false"` + `state:"yes"`; delete = `id:<recordId>` +
 * `deleterecord:"TRUE"`; update (inferred — see plan doc §1a) = `id:<recordId>`
 * + `deleterecord:"false"` + the new field values.
 */
export interface DnsRecordOp {
  id: string;
  hostname: string;
  type: string;
  /** "" when the type has no priority (MX/SRV only). */
  priority: string;
  destination: string;
  /** "false" = create/update, "TRUE" = delete (acme.sh spelling). */
  deleterecord: 'false' | 'TRUE';
  /** "yes" on create; echoed from the read record on update/delete. */
  state: string;
}

export interface NetcupDnsClientConfig {
  baseUrl: string;
  customerNumber: string;
  apiKey: string;
  apiSecret: string;
  timeoutMs?: number;
}

export interface NetcupDnsClient {
  /** Mints a session; returns the apisessionid. */
  login(): Promise<string>;
  /** Releases a session. Best-effort: resolves even on vendor/transport errors. */
  logout(sessionId: string): Promise<void>;
  infoDnsZone(sessionId: string, domain: string): Promise<ZoneData>;
  infoDnsRecords(sessionId: string, domain: string): Promise<RecordData[]>;
  /**
   * Applies record operations (legacy CCP `updateDnsRecords`) and returns the
   * updated record list — the response doubles as the verification re-read.
   */
  updateDnsRecords(sessionId: string, domain: string, ops: DnsRecordOp[]): Promise<RecordData[]>;
}

interface Envelope {
  serverrequestid?: string;
  clientrequestid?: string;
  action?: string;
  status?: string;
  statuscode?: number;
  shortmessage?: string;
  longmessage?: string;
  responsedata?: unknown;
}

/** Legacy statuscode meaning "domain/zone not found in this account" (acme.sh). */
const STATUS_NOT_FOUND = 5028;

/** Message fragments that indicate a credentials/session problem (auth-shaped). */
const AUTH_MESSAGE_RE = /auth|credential|api\s*key|api\s*password|login|password|session/i;

function classifyError(statuscode: number | undefined, httpStatus: number | undefined, message: string): NetcupDnsApiError {
  if (httpStatus === 401 || httpStatus === 403) {
    return new NetcupDnsApiError('auth', statuscode, message);
  }
  if (statuscode === STATUS_NOT_FOUND) {
    return new NetcupDnsApiError('notfound', statuscode, message);
  }
  if (AUTH_MESSAGE_RE.test(message)) {
    return new NetcupDnsApiError('auth', statuscode, message);
  }
  return new NetcupDnsApiError('transient', statuscode, message);
}

function envelopeMessage(env: Envelope): string {
  return [env.shortmessage, env.longmessage].filter(Boolean).join(' — ') || 'netcup CCP API error';
}

let requestCounter = 0;
function clientRequestId(): string {
  requestCounter += 1;
  return `unm-netcup-dns-${Date.now()}-${requestCounter}`;
}

/** Defensive record mapping — every field coerced to string (the wire speaks strings). */
function mapRecord(r: RecordData): RecordData {
  return {
    id: String(r.id ?? ''),
    hostname: String(r.hostname ?? ''),
    type: String(r.type ?? ''),
    priority: String(r.priority ?? ''),
    destination: String(r.destination ?? ''),
    deleterecord: Boolean(r.deleterecord),
    state: String(r.state ?? ''),
  };
}

export function createNetcupDnsClient(cfg: NetcupDnsClientConfig): NetcupDnsClient {
  const timeoutMs = Math.min(Math.max(cfg.timeoutMs ?? 9000, 1000), 9000);
  const http: AxiosInstance = axios.create({
    baseURL: cfg.baseUrl,
    timeout: timeoutMs,
    headers: { 'content-type': 'application/json', accept: 'application/json' },
    // Legacy CCP serves a valid cert; no agent overrides needed here (the
    // self-hosted `insecureHttpsAgent` is for UNM-managed devices, not netcup).
  });

  /** POST one action and unwrap the envelope; throws NetcupDnsApiError on failure. */
  async function call<T>(action: string, param: Record<string, unknown>, opts: { allowError?: boolean } = {}): Promise<Envelope> {
    let env: Envelope;
    try {
      const res = await http.post('', { action, param, clientrequestid: clientRequestId() });
      env = (res.data ?? {}) as Envelope;
    } catch (err: unknown) {
      if (axios.isAxiosError(err)) {
        const httpStatus = err.response?.status;
        const data = err.response?.data as Envelope | undefined;
        const msg = data ? envelopeMessage(data) : (err.message || 'transport failure');
        if (httpStatus && httpStatus >= 400 && httpStatus < 500 && httpStatus !== 429) {
          // 4xx (except 429) are definitive vendor rejections → auth-shaped when
          // they smell like credentials, transient otherwise.
          throw classifyError(data?.statuscode, httpStatus, msg);
        }
        throw new NetcupDnsApiError('transient', data?.statuscode, msg);
      }
      throw new NetcupDnsApiError('transient', undefined, (err as Error)?.message || 'transport failure');
    }

    if (env.status !== 'success') {
      const msg = envelopeMessage(env);
      if (opts.allowError) return env; // logout: caller ignores the outcome
      throw classifyError(env.statuscode, undefined, msg);
    }
    return env;
  }

  function baseParam(sessionId: string | null): Record<string, unknown> {
    const p: Record<string, unknown> = {
      customernumber: cfg.customerNumber,
      apikey: cfg.apiKey,
    };
    if (sessionId !== null) p.apisessionid = sessionId;
    return p;
  }

  return {
    async login(): Promise<string> {
      // login carries the API password and NO apisessionid (acme.sh + aellwein agree).
      const param = {
        ...baseParam(null),
        apipassword: cfg.apiSecret,
      };
      const env = await call('login', param);
      const data = env.responsedata as { apisessionid?: string } | undefined;
      const sid = data?.apisessionid;
      if (!sid) {
        throw new NetcupDnsApiError('transient', env.statuscode, 'login response missing apisessionid');
      }
      return sid;
    },

    async logout(sessionId: string): Promise<void> {
      try {
        await call('logout', { ...baseParam(sessionId) }, { allowError: true });
      } catch {
        // Best-effort: sessions expire server-side; a failed logout must never
        // break the poll that used it.
      }
    },

    async infoDnsZone(sessionId: string, domain: string): Promise<ZoneData> {
      const env = await call('infoDnsZone', { ...baseParam(sessionId), domainname: domain });
      const data = env.responsedata as ZoneData | undefined;
      if (!data || typeof data !== 'object') {
        throw new NetcupDnsApiError('transient', env.statuscode, `infoDnsZone response missing responsedata for ${domain}`);
      }
      return {
        name: String(data.name ?? domain),
        ttl: String(data.ttl ?? ''),
        serial: String(data.serial ?? ''),
        refresh: String(data.refresh ?? ''),
        retry: String(data.retry ?? ''),
        expire: String(data.expire ?? ''),
        dnssecstatus: Boolean(data.dnssecstatus),
      };
    },

    async infoDnsRecords(sessionId: string, domain: string): Promise<RecordData[]> {
      const env = await call('infoDnsRecords', { ...baseParam(sessionId), domainname: domain });
      const data = env.responsedata as { dnsrecords?: RecordData[] } | undefined;
      const records = Array.isArray(data?.dnsrecords) ? data!.dnsrecords! : [];
      return records.map(mapRecord);
    },

    async updateDnsRecords(sessionId: string, domain: string, ops: DnsRecordOp[]): Promise<RecordData[]> {
      const env = await call('updateDnsRecords', {
        ...baseParam(sessionId),
        domainname: domain,
        dnsrecordset: { dnsrecords: ops },
      });
      // The updated dnsrecords array rides the success response (acme.sh parses
      // the new record id out of it) — that IS the verification re-read. Parse
      // defensively: a missing/empty array is not an error; the caller compares.
      const data = env.responsedata as { dnsrecords?: RecordData[] } | undefined;
      const records = Array.isArray(data?.dnsrecords) ? data!.dnsrecords! : [];
      return records.map(mapRecord);
    },
  };
}
