/**
 * Unit tests for the minimal Apple plist writer (Task 1 — plan
 * 2026-12-18-wifi-mobileconfig).
 *
 * Pure serializer tests: no DB, no network. The output must be a complete
 * Apple .mobileconfig-embeddable plist document per the Apple Property
 * List XML conventions (DOCTYPE, <plist version="1.0">, <data> wrapped at
 * 68 chars per Apple convention).
 */

import { execFileSync, execSync } from 'child_process';
import { mkdtempSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { toPlistXml, type PlistValue } from './plist';

// --- Minimal strict re-parser for the emitted plist subset -----------------
// Guards against subtle hand-rolled-writer bugs without needing plistlib:
// parses <plist>/<dict>/<array>/<string>/<integer>/<real>/<true>/<false>/<data>
// back into the constrained PlistValue tree and compares structurally.
const unescapeXml = (s: string): string =>
  s
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&amp;/g, '&');

function parsePlistXml(xml: string): PlistValue {
  const open = '<plist version="1.0">';
  const start = xml.indexOf(open);
  const end = xml.lastIndexOf('</plist>');
  if (start < 0 || end < 0) throw new Error('parse: missing plist wrapper');
  const body = xml.slice(start + open.length, end);
  let pos = 0;
  const ws = (): void => {
    while (pos < body.length && /\s/.test(body[pos])) pos++;
  };
  const readTag = (): { name: string; close: boolean; selfClosing: boolean } => {
    ws();
    const m = /^(<\/?)([A-Za-z][\w-]*)([^>]*?)(\/?)>/.exec(body.slice(pos));
    if (!m) throw new Error(`parse: bad tag at offset ${pos}`);
    pos += m[0].length;
    return { close: m[1] === '</', name: m[2], selfClosing: m[4] === '/' };
  };
  const readText = (): string => {
    const next = body.indexOf('<', pos);
    if (next < 0) throw new Error('parse: unterminated text');
    const raw = body.slice(pos, next);
    pos = next;
    return raw;
  };
  const expectClose = (name: string): void => {
    const t = readTag();
    if (!t.close || t.name !== name) throw new Error(`parse: expected </${name}>`);
  };
  const parseValue = (): PlistValue => {
    const t = readTag();
    if (t.close) throw new Error('parse: unexpected close tag');
    if (t.selfClosing) {
      if (t.name === 'true') return true;
      if (t.name === 'false') return false;
      if (t.name === 'dict') return {};
      if (t.name === 'array') return [];
      throw new Error(`parse: unexpected self-closing <${t.name}/>`);
    }
    if (t.name === 'string') {
      const txt = unescapeXml(readText());
      expectClose('string');
      return txt;
    }
    if (t.name === 'integer' || t.name === 'real') {
      const txt = readText().trim();
      expectClose(t.name);
      const n = Number(txt);
      if (!Number.isFinite(n)) throw new Error(`parse: bad numeric literal "${txt}"`);
      return n;
    }
    if (t.name === 'data') {
      const closeIdx = body.indexOf('</data>', pos);
      if (closeIdx < 0) throw new Error('parse: unterminated <data>');
      const payload = body.slice(pos, closeIdx).replace(/\s+/g, '');
      pos = closeIdx + '</data>'.length;
      return { __plistData: payload };
    }
    if (t.name === 'array') {
      const items: PlistValue[] = [];
      for (;;) {
        ws();
        if (body.startsWith('</array>', pos)) {
          pos += '</array>'.length;
          return items;
        }
        items.push(parseValue());
      }
    }
    if (t.name === 'dict') {
      const obj: { [k: string]: PlistValue } = {};
      for (;;) {
        ws();
        if (body.startsWith('</dict>', pos)) {
          pos += '</dict>'.length;
          return obj;
        }
        const kt = readTag();
        if (kt.close || kt.selfClosing || kt.name !== 'key') {
          throw new Error('parse: expected <key> inside <dict>');
        }
        const key = unescapeXml(readText());
        expectClose('key');
        obj[key] = parseValue();
      }
    }
    throw new Error(`parse: unknown tag <${t.name}>`);
  };
  const root = parseValue();
  ws();
  if (pos !== body.length) throw new Error('parse: trailing content after root value');
  return root;
}

describe('toPlistXml — document skeleton', () => {
  it('emits the XML declaration, Apple DOCTYPE, plist wrapper and closing tag', () => {
    const xml = toPlistXml({ PayloadType: 'Configuration Profile' });
    expect(xml.startsWith('<?xml version="1.0" encoding="UTF-8"?>')).toBe(true);
    expect(xml).toContain(
      '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">',
    );
    expect(xml).toContain('<plist version="1.0">');
    expect(xml.trimEnd().endsWith('</plist>')).toBe(true);
  });
});

describe('toPlistXml — scalar type mapping', () => {
  it('maps string to <string>', () => {
    expect(toPlistXml('hello')).toContain('<string>hello</string>');
  });

  it('maps integer numbers to <integer>', () => {
    expect(toPlistXml(42)).toContain('<integer>42</integer>');
    expect(toPlistXml(0)).toContain('<integer>0</integer>');
    expect(toPlistXml(-7)).toContain('<integer>-7</integer>');
  });

  it('maps non-integer numbers to <real>', () => {
    expect(toPlistXml(1.5)).toContain('<real>1.5</real>');
  });

  it('maps booleans to <true/> and <false/>', () => {
    expect(toPlistXml(true)).toContain('<true/>');
    expect(toPlistXml(false)).toContain('<false/>');
  });

  it('rejects non-finite numbers', () => {
    expect(() => toPlistXml(Number.NaN)).toThrow();
    expect(() => toPlistXml(Number.POSITIVE_INFINITY)).toThrow();
  });
});

describe('toPlistXml — containers', () => {
  it('maps arrays to <array> preserving order', () => {
    const xml = toPlistXml(['a', 'b', 'c']);
    expect(xml).toContain('<array>');
    const order = ['a', 'b', 'c'].map((s) => xml.indexOf(`<string>${s}</string>`));
    expect(order.every((i, k) => i >= 0 && (k === 0 || i > order[k - 1]))).toBe(true);
  });

  it('maps plain objects to <dict> preserving key insertion order', () => {
    const xml = toPlistXml({ zebra: 1, apple: 2, mango: 3 });
    const order = ['zebra', 'apple', 'mango'].map((k) => xml.indexOf(`<key>${k}</key>`));
    expect(order.every((i, k) => i >= 0 && (k === 0 || i > order[k - 1]))).toBe(true);
  });

  it('renders empty dict and empty array as self-closing tags', () => {
    expect(toPlistXml({})).toContain('<dict/>');
    expect(toPlistXml([])).toContain('<array/>');
  });

  it('serializes a representative nested tree (dict + array + dict + scalars + data)', () => {
    const tree: PlistValue = {
      PayloadType: 'Configuration',
      PayloadContent: [
        {
          PayloadType: 'com.apple.wifi.managed',
          SSIDStr: 'UNM-Guest',
          HIDDEN_NETWORK: false,
          AutoJoin: true,
        },
        {
          PayloadType: 'com.apple.security.p12',
          Content: { __plistData: 'MIIF' + 'A'.repeat(4) },
        },
      ],
      PayloadVersion: 1,
      PayloadRemovalDisallowed: true,
    };
    const xml = toPlistXml(tree);
    expect(xml).toContain('<key>SSIDStr</key>');
    expect(xml).toContain('<string>UNM-Guest</string>');
    expect(xml).toContain('<false/>');
    expect(xml).toContain('<true/>');
    expect(xml).toContain('<integer>1</integer>');
    expect(xml).toContain('<data>');
    // Structural sanity: every opened non-self-closing tag is closed.
    const opened = (xml.match(/<(?!\/|\?|!)[a-zA-Z][^>]*[^/]>/g) ?? []).length;
    const selfClosed = (xml.match(/<[a-zA-Z][^>]*\/>/g) ?? []).length;
    const closed = (xml.match(/<\/[a-zA-Z][^>]*>/g) ?? []).length;
    expect(opened).toBe(closed);
    expect(selfClosed).toBeGreaterThan(0);
  });
});

describe('toPlistXml — escaping', () => {
  it('escapes <, >, &, " and \' in string values', () => {
    const xml = toPlistXml('A & B <C> "D" \'E\'');
    expect(xml).toContain('<string>A &amp; B &lt;C&gt; &quot;D&quot; &apos;E&apos;</string>');
    // No raw angle brackets smuggled through inside the string element.
    expect(xml).not.toContain('<string>A & B');
  });

  it('escapes keys too', () => {
    const xml = toPlistXml({ 'a<b&c': 1 });
    expect(xml).toContain('<key>a&lt;b&amp;c</key>');
  });
});

describe('toPlistXml — PlistData base64 handling', () => {
  it('wraps base64 payloads at 68 chars per line (Apple convention)', () => {
    const payload = 'B'.repeat(150);
    const xml = toPlistXml({ __plistData: payload });
    const dataBlock = xml.match(/<data>\n([\s\S]*?)\n\s*<\/data>/);
    expect(dataBlock).not.toBeNull();
    const lines = (dataBlock as RegExpMatchArray)[1].split('\n');
    expect(lines.map((l) => l.length)).toEqual([68, 68, 14]);
    expect(lines.join('')).toBe(payload);
  });

  it('tolerates whitespace inside the base64 payload', () => {
    const xml = toPlistXml({ __plistData: 'QUJD\n REVG' });
    expect(xml).toContain('<data>');
    const b64 = (xml.match(/<data>\n([\s\S]*?)\n\s*<\/data>/) as RegExpMatchArray)[1];
    expect(b64.replace(/\s/g, '')).toBe('QUJDREVG');
  });

  it('renders empty data as a data element with no lines', () => {
    const xml = toPlistXml({ __plistData: '' });
    expect(xml).toContain('<data></data>');
  });

  it('rejects payloads with characters outside the base64 alphabet', () => {
    expect(() => toPlistXml({ __plistData: 'not base64!!' })).toThrow();
  });
});

describe('toPlistXml — round-trip pin (brief Step 5)', () => {
  const TREE: PlistValue = {
    PayloadType: 'Configuration',
    PayloadDisplayName: 'UNM <wifi> & "mobileconfig"',
    PayloadContent: [
      {
        PayloadType: 'com.apple.wifi.managed',
        SSIDStr: 'A & B <C> "D" \'E\'',
        HIDDEN_NETWORK: false,
        AutoJoin: true,
        StaticWEP: { Key: 'secret&<>"\'', Index: 1 },
      },
      {
        PayloadType: 'com.apple.security.p12',
        Content: { __plistData: Buffer.from('unm-p12-test-payload').toString('base64') },
      },
    ],
    PayloadVersion: 1,
    PayloadRemovalDisallowed: true,
    EmptyDict: {},
    EmptyArray: [],
    Ratio: 1.5,
  };

  it('strict structural re-parse reproduces the original tree exactly', () => {
    const xml = toPlistXml(TREE);
    expect(parsePlistXml(xml)).toEqual(TREE);
  });

  it('plistlib round-trip preserves structure when python3 is available', () => {
    let python3: string;
    try {
      execSync('command -v python3', { stdio: 'ignore' });
      python3 = 'python3';
    } catch {
      // python3 not present in this image — the strict re-parse above is the
      // mandatory pin; plistlib is a bonus check only.
      return;
    }
    const dir = mkdtempSync(join(tmpdir(), 'unm-plist-'));
    const file = join(dir, 'roundtrip.plist');
    writeFileSync(file, toPlistXml(TREE), 'utf8');
    const script = [
      'import plistlib, json, sys',
      'with open(sys.argv[1], "rb") as f:',
      '    d = plistlib.load(f)',
      'def conv(x):',
      '    if isinstance(x, dict): return {k: conv(v) for k, v in x.items()}',
      '    if isinstance(x, (list, tuple)): return [conv(v) for v in x]',
      '    if isinstance(x, bytes): return {"__b64": x.hex()}',
      '    return x',
      'print(json.dumps(conv(d)))',
    ].join('\n');
    const out = execFileSync(python3, ['-c', script, file], { encoding: 'utf8' });
    const parsed = JSON.parse(out) as Record<string, unknown>;
    expect(parsed['PayloadType']).toBe('Configuration');
    expect(parsed['PayloadVersion']).toBe(1);
    expect(parsed['Ratio']).toBe(1.5);
    expect(parsed['PayloadRemovalDisallowed']).toBe(true);
    expect(parsed['EmptyDict']).toEqual({});
    expect(parsed['EmptyArray']).toEqual([]);
    const content = parsed['PayloadContent'] as Record<string, unknown>[];
    expect(content).toHaveLength(2);
    expect((content[0] as Record<string, unknown>)['SSIDStr']).toBe('A & B <C> "D" \'E\'');
    expect((content[0] as Record<string, unknown>)['HIDDEN_NETWORK']).toBe(false);
    expect((content[0] as Record<string, unknown>)['StaticWEP']).toEqual({
      Key: 'secret&<>"\'',
      Index: 1,
    });
    const b64 = (content[1] as Record<string, unknown>)['Content'] as { __b64: string };
    expect(Buffer.from(b64.__b64, 'hex').toString('utf8')).toBe('unm-p12-test-payload');
  });
});
