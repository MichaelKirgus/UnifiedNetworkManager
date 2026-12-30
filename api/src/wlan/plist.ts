/**
 * Minimal Apple plist XML writer for .mobileconfig profile assembly.
 *
 * Hand-rolled, dependency-free recursive serializer (Task 1 — plan
 * 2026-12-18-wifi-mobileconfig). Emits a complete Apple Property List
 * document:
 *
 *   <?xml version="1.0" encoding="UTF-8"?>
 *   <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "...">
 *   <plist version="1.0">…</plist>
 *
 * Type mapping (per the Apple DTD):
 *   string            → <string>   (XML-escaped)
 *   integer number    → <integer>
 *   non-integer       → <real>
 *   boolean           → <true/> / <false/>
 *   Array             → <array>    (order preserved)
 *   plain object      → <dict>     (keys XML-escaped, insertion order kept)
 *   PlistData         → <data>     (base64, wrapped at 68 chars/line)
 */

/** Marker object whose base64 payload becomes a <data> block (P12/CA payloads). */
export interface PlistData {
  __plistData: string;
}

export type PlistValue =
  | string
  | number
  | boolean
  | PlistValue[]
  | { [key: string]: PlistValue }
  | PlistData;

const XML_DECLARATION = '<?xml version="1.0" encoding="UTF-8"?>';
const PLIST_DOCTYPE =
  '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" ' +
  '"http://www.apple.com/DTDs/PropertyList-1.0.dtd">';
const DATA_LINE_WIDTH = 68; // Apple convention for <data> payloads.

function escapeXml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

function isPlistData(value: object): value is PlistData {
  return typeof (value as PlistData).__plistData === 'string';
}

function wrapBase64(payload: string): string {
  const compact = payload.replace(/\s+/g, '');
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(compact)) {
    throw new Error('plist: invalid base64 payload in __plistData');
  }
  if (compact.length === 0) return '';
  const lines: string[] = [];
  for (let i = 0; i < compact.length; i += DATA_LINE_WIDTH) {
    lines.push(compact.slice(i, i + DATA_LINE_WIDTH));
  }
  return lines.join('\n');
}

function renderValue(value: PlistValue, indent: string): string {
  const pad = indent + '  ';
  if (typeof value === 'string') {
    return `${indent}<string>${escapeXml(value)}</string>`;
  }
  if (typeof value === 'boolean') {
    return `${indent}<${value ? 'true' : 'false'}/>`;
  }
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) {
      throw new Error(`plist: non-finite number ${value} cannot be serialized`);
    }
    const tag = Number.isInteger(value) ? 'integer' : 'real';
    return `${indent}<${tag}>${value}</${tag}>`;
  }
  if (Array.isArray(value)) {
    if (value.length === 0) return `${indent}<array/>`;
    const items = value.map((item) => renderValue(item, pad)).join('\n');
    return `${indent}<array>\n${items}\n${indent}</array>`;
  }
  if (value !== null && typeof value === 'object') {
    if (isPlistData(value)) {
      const body = wrapBase64(value.__plistData);
      if (body.length === 0) return `${indent}<data></data>`;
      // Base64 content lines sit at column 0 per Apple convention.
      return `${indent}<data>\n${body}\n${indent}</data>`;
    }
    const keys = Object.keys(value);
    if (keys.length === 0) return `${indent}<dict/>`;
    const entries = keys
      .map(
        (key) =>
          `${pad}<key>${escapeXml(key)}</key>\n${renderValue(
            (value as { [k: string]: PlistValue })[key],
            pad,
          )}`,
      )
      .join('\n');
    return `${indent}<dict>\n${entries}\n${indent}</dict>`;
  }
  throw new Error(`plist: unsupported value type ${typeof value} (${String(value)})`);
}

/**
 * Serialize a constrained plist value tree to a full Apple plist document.
 * Key order of dicts is the JS insertion order; base64 <data> payloads wrap
 * at 68 characters per line.
 */
export function toPlistXml(root: PlistValue): string {
  return (
    `${XML_DECLARATION}\n${PLIST_DOCTYPE}\n` +
    `<plist version="1.0">\n${renderValue(root, '  ')}\n</plist>\n`
  );
}