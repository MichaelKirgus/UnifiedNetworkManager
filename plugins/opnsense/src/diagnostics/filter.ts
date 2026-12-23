/**
 * Capture-filter translator (diagnostics Task 1).
 *
 * Translates the SDK's free-form capture `filter` string — a tcpdump subset —
 * into the structured settings fields the OPNsense packet-capture model
 * accepts (references/mvc_app_models_OPNsense_Diagnostics_PacketCapture.xml).
 * Pure function: no device calls, no express wiring.
 *
 * Grammar (case-insensitive keywords):
 *   - terms: `host <addr>` · `port <n>` (1–65535) · bare protocol
 *     tcp|udp|icmp|icmp6 · bare family ip|ip6|arp · `not <term>`
 *   - separators: `and` / `&&`, with a term on both sides
 *   - `not` negates ports and protocols only — `not host` and `not <family>`
 *     are rejected (the firmware model has no field for them)
 *
 * Wire-format mapping (verified against references/scripts_interfaces_capture.py):
 * capture.py builds the tcpdump filter itself from the job settings —
 *   - `host` values pass through verbatim; capture.py maps CIDR tokens to
 *     `net <cidr>` and MAC-shaped tokens to `ether host <mac>`
 *   - `not <proto>`  -> {protocol: '<proto>', protocol_not: '1'}
 *   - `not port <n>` -> {port: n, port_not: 1}
 * capture.py compares both flags against the string '1' after the model
 * normalises them (the job JSON is written from the model's getNodes(), not
 * the raw POST body). protocol_not is emitted as the string '1' and port_not
 * as the number 1, per the plan's interface — Task 6 live verification
 * confirms `not port N` yields a negated filter on a real appliance
 * (one-line fallback if BooleanField does not normalise: emit '1').
 *
 * Anything outside the grammar is rejected with the grammar listed in the
 * message — no silent drops, no partial passes (plan review focus #3).
 * Duplicates of host/port/protocol/family are rejected because each maps to
 * a single firmware field (the plan names protocol/family duplicates
 * explicitly; host/port duplicates follow the same no-silent-overwrite rule).
 */

export interface OpnsenseCaptureFields {
  fam?: 'any' | 'ip' | 'ip6' | 'arp'
  protocol?: string
  protocol_not?: string
  host?: string
  port?: number
  port_not?: number
}

export function translateCaptureFilter(filter: string):
  | { ok: true; fields: OpnsenseCaptureFields }
  | { ok: false; error: string } {
  const PROTOCOLS = new Set(['tcp', 'udp', 'icmp', 'icmp6'])
  const FAMILIES = new Set(['ip', 'ip6', 'arp'])
  const GRAMMAR =
    'supported grammar: host <addr>, port <n> (1-65535), tcp|udp|icmp|icmp6, ' +
    'ip|ip6|arp, "not <token>", joined by "and" or "&&"'

  const reject = (reason: string): { ok: false; error: string } => ({
    ok: false,
    error: `invalid capture filter: ${reason}. ${GRAMMAR}`,
  })

  if (typeof filter !== 'string' || filter.trim().length === 0) {
    return reject('filter is empty')
  }
  if (filter.trimStart().startsWith('-')) {
    return reject("filter starts with '-' (tcpdump option injection is not allowed)")
  }
  if (/[\x00-\x1f\x7f]/.test(filter)) {
    return reject('filter contains control characters')
  }

  const tokens = filter.trim().split(/\s+/)
  const fields: OpnsenseCaptureFields = {}

  const portProblem = (raw: string | undefined): string =>
    raw === undefined
      ? "'port' must be followed by a number (1-65535)"
      : `port '${raw}' must be an integer between 1 and 65535`

  const parsePort = (raw: string | undefined): number | null => {
    if (raw === undefined || !/^[0-9]+$/.test(raw)) return null
    const n = Number(raw)
    return Number.isInteger(n) && n >= 1 && n <= 65535 ? n : null
  }

  /** Parses the term starting at `start`; returns the index just past it. */
  const parseTerm = (start: number): { next: number } | { error: string } => {
    const tok = tokens[start] as string
    const low = tok.toLowerCase()

    if (low === 'not') {
      const nxt = tokens[start + 1]
      if (nxt === undefined) {
        return { error: "'not' must be followed by a term (host, port, or protocol)" }
      }
      const low2 = nxt.toLowerCase()
      if (low2 === 'host') {
        return { error: "'not host' is not supported" }
      }
      if (FAMILIES.has(low2)) {
        return { error: `'not <family>' is not supported — '${low2}' cannot be negated` }
      }
      if (low2 === 'port') {
        const n = parsePort(tokens[start + 2])
        if (n === null) return { error: portProblem(tokens[start + 2]) }
        if (fields.port !== undefined) {
          return { error: `more than one port filter (port ${fields.port} already set)` }
        }
        fields.port = n
        fields.port_not = 1
        return { next: start + 3 }
      }
      if (PROTOCOLS.has(low2)) {
        if (fields.protocol !== undefined) {
          return { error: `more than one protocol filter ('${fields.protocol}' already set)` }
        }
        fields.protocol = low2
        fields.protocol_not = '1'
        return { next: start + 2 }
      }
      return { error: `unsupported token '${nxt}' after 'not'` }
    }

    if (low === 'host') {
      const val = tokens[start + 1]
      if (val === undefined) {
        return { error: "'host' must be followed by an address (IPv4, IPv6, CIDR, MAC, or hostname)" }
      }
      const lowVal = val.toLowerCase()
      if (
        lowVal === 'and' || lowVal === '&&' || lowVal === 'not' ||
        lowVal === 'host' || lowVal === 'port' ||
        PROTOCOLS.has(lowVal) || FAMILIES.has(lowVal)
      ) {
        return { error: `'${val}' is a filter keyword and cannot be used as a host address` }
      }
      if (fields.host !== undefined) {
        return { error: 'more than one host filter' }
      }
      // Verbatim passthrough — capture.py maps CIDR→`net`, MAC→`ether host`.
      fields.host = val
      return { next: start + 2 }
    }

    if (low === 'port') {
      const n = parsePort(tokens[start + 1])
      if (n === null) return { error: portProblem(tokens[start + 1]) }
      if (fields.port !== undefined) {
        return { error: `more than one port filter (port ${fields.port} already set)` }
      }
      fields.port = n
      return { next: start + 2 }
    }

    if (PROTOCOLS.has(low)) {
      if (fields.protocol !== undefined) {
        return { error: `more than one protocol filter ('${fields.protocol}' already set)` }
      }
      fields.protocol = low
      return { next: start + 1 }
    }

    if (FAMILIES.has(low)) {
      if (fields.fam !== undefined) {
        return { error: `more than one family filter ('${fields.fam}' already set)` }
      }
      fields.fam = low as 'ip' | 'ip6' | 'arp'
      return { next: start + 1 }
    }

    return { error: `unsupported token '${tok}'` }
  }

  // term (sep term)* — a separator is only ever consumed between terms.
  let i = 0
  while (i < tokens.length) {
    const tok = tokens[i] as string
    const low = tok.toLowerCase()
    if (low === 'and' || low === '&&') {
      return reject(`expected a filter term, found separator '${tok}'`)
    }

    const parsed = parseTerm(i)
    if ('error' in parsed) return reject(parsed.error)
    i = parsed.next

    if (i >= tokens.length) break // clean end
    const sep = tokens[i] as string
    const lowSep = sep.toLowerCase()
    if (lowSep === 'or') {
      return reject("unsupported token 'or' — join terms with 'and' or '&&'")
    }
    if (lowSep !== 'and' && lowSep !== '&&') {
      return reject(`expected 'and' or '&&' between filter terms, found '${sep}'`)
    }
    i += 1
    if (i >= tokens.length) {
      return reject('filter ends with a dangling separator (no term after it)')
    }
  }

  return { ok: true, fields }
}