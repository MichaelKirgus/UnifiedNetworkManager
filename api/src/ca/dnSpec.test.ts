/**
 * Unit tests for the CA DN field helpers (dnSpec.ts) —
 * plan docs/superpowers/plans/2026-12-15-ca-custom-dn.md, Task 2.
 *
 * Pure string handling only (no network, no CA, no DB) — the style of
 * chainImport.test.ts. The re-bootstrap request payload is the wire contract
 * with ca/entrypoint.sh: line 1 = caName (plain, `head -1` compatible), then
 * up to five `key=value` lines in CA_DN_FIELD_KEYS order. The
 * parseRebootstrapRequestPayload mirror below reproduces the entrypoint's bash
 * parser (line 1 verbatim; field lines from line 2+ only; value = everything
 * after the FIRST '='), so the round-trip tests pin both sides of the contract.
 */
import {
  CA_DN_FIELD_KEYS,
  CA_DN_FIELD_MAX_LENGTHS,
  buildRebootstrapRequestPayload,
  parseRebootstrapBody,
  parseRebootstrapRequestPayload,
  resolveRebootstrapDnFields,
  validateCaDnFieldValue,
  type CaDnFields,
} from './dnSpec';

const EMPTY: CaDnFields = {
  organization: '',
  organizationalUnit: '',
  country: '',
  province: '',
  locality: '',
};

describe('validateCaDnFieldValue', () => {
  it('accepts the empty string (attribute omitted) for every key', () => {
    for (const key of CA_DN_FIELD_KEYS) {
      expect(validateCaDnFieldValue(key, '')).toBeNull();
    }
  });

  it('accepts normal DN values', () => {
    expect(validateCaDnFieldValue('organization', 'Kirgus Bande')).toBeNull();
    expect(validateCaDnFieldValue('organizationalUnit', 'IT')).toBeNull();
    expect(validateCaDnFieldValue('country', 'DE')).toBeNull();
    expect(validateCaDnFieldValue('province', 'Bayern')).toBeNull();
    expect(validateCaDnFieldValue('locality', 'Kaiserslautern')).toBeNull();
  });

  it('rejects every character of the caName-forbidden class, naming the key', () => {
    const bad = ['a"b', 'a$b', 'a\\b', 'a`b', 'a\u0000b', 'a\u0001b', 'a\u001Fb', 'a\u007Fb'];
    for (const value of bad) {
      const err = validateCaDnFieldValue('organization', value);
      expect(err).toMatch(/^organization:/);
    }
  });

  it('rejects CR/LF — newline injection into the one-field-per-line trigger file', () => {
    expect(validateCaDnFieldValue('organization', 'a\nb')).toMatch(/^organization:/);
    expect(validateCaDnFieldValue('organization', 'a\rb')).toMatch(/^organization:/);
  });

  it('enforces the per-key maxLength boundary', () => {
    for (const key of CA_DN_FIELD_KEYS) {
      const max = CA_DN_FIELD_MAX_LENGTHS[key];
      expect(validateCaDnFieldValue(key, 'x'.repeat(max))).toBeNull();
      expect(validateCaDnFieldValue(key, 'x'.repeat(max + 1))).toMatch(new RegExp(`^${key}:`));
    }
  });

  it('allows 2-3 letter country codes (DE, DEU) and nothing longer', () => {
    expect(validateCaDnFieldValue('country', 'DE')).toBeNull();
    expect(validateCaDnFieldValue('country', 'DEU')).toBeNull();
    expect(validateCaDnFieldValue('country', 'DEUT')).toMatch(/^country:/);
  });
});

describe('parseRebootstrapBody', () => {
  it('errors when caName is missing, empty, or whitespace-only', () => {
    for (const body of [{}, { caName: '' }, { caName: '   ' }, { caName: 42 }]) {
      const r = parseRebootstrapBody(body);
      expect(r.errors.join(' ')).toContain('caName is required (1-128 chars)');
      expect(r.fields).toBeNull();
    }
  });

  it('errors on an over-long or forbidden-character caName (existing route rules)', () => {
    expect(parseRebootstrapBody({ caName: 'x'.repeat(129) }).errors).toHaveLength(1);
    expect(parseRebootstrapBody({ caName: 'Bad "Name" $`\\' }).errors).toHaveLength(1);
    expect(parseRebootstrapBody({ caName: 'ok\u0001name' }).errors).toHaveLength(1);
    // 128 chars is still fine
    expect(parseRebootstrapBody({ caName: 'x'.repeat(128) }).errors).toHaveLength(0);
  });

  it('trims a valid caName and reports no field keys as null (inherit settings)', () => {
    const r = parseRebootstrapBody({ caName: '  My CA  ' });
    expect(r.errors).toHaveLength(0);
    expect(r.caName).toBe('My CA');
    expect(r.fields).toBeNull();
  });

  it('maps all five setting keys to the field-key CaDnFields shape', () => {
    const r = parseRebootstrapBody({
      caName: 'My CA',
      caOrganization: 'Kirgus Bande',
      caOrganizationalUnit: 'IT',
      caCountry: 'DE',
      caProvince: 'Bayern',
      caLocality: 'Kaiserslautern',
    });
    expect(r.errors).toHaveLength(0);
    expect(r.fields).toEqual({
      organization: 'Kirgus Bande',
      organizationalUnit: 'IT',
      country: 'DE',
      province: 'Bayern',
      locality: 'Kaiserslautern',
    });
  });

  it('reports only the keys the body actually specified (missing keys inherit later)', () => {
    const r = parseRebootstrapBody({ caName: 'My CA', caCountry: 'DE' });
    expect(r.errors).toHaveLength(0);
    expect(r.fields).toEqual({ country: 'DE' });
  });

  it('accepts empty field values — present-but-empty = explicit clear at resolve time', () => {
    const r = parseRebootstrapBody({ caName: 'My CA', caOrganization: '', caCountry: '' });
    expect(r.errors).toHaveLength(0);
    expect(r.fields).toEqual({ organization: '', country: '' });
  });

  it('trims field values like caName', () => {
    const r = parseRebootstrapBody({ caName: 'My CA', caOrganization: '  Kirgus Bande  ' });
    expect(r.fields).toEqual({ organization: 'Kirgus Bande' });
  });

  it('rejects non-string field values, naming the setting key', () => {
    const r = parseRebootstrapBody({ caName: 'My CA', caOrganization: 5 });
    expect(r.errors.join(' ')).toContain('caOrganization');
  });

  it('rejects forbidden characters in a field value (DN field name in the error)', () => {
    const r = parseRebootstrapBody({ caName: 'My CA', caCountry: 'D"E' });
    expect(r.errors.join(' ')).toMatch(/country:/);
  });

  it('reports every error at once (no fail-fast on the first bad field)', () => {
    const r = parseRebootstrapBody({
      caName: 'My CA',
      caOrganization: 'a"b',
      caCountry: 'DEUT',
      caLocality: 7,
    });
    expect(r.errors.length).toBeGreaterThanOrEqual(3);
  });
});

describe('buildRebootstrapRequestPayload', () => {
  it('writes line 1 = caName then the five key=value lines in canonical order', () => {
    const payload = buildRebootstrapRequestPayload('My CA', {
      organization: 'Kirgus Bande',
      organizationalUnit: '',
      country: 'DE',
      province: 'Bayern',
      locality: 'Kaiserslautern',
    });
    expect(payload).toBe(
      'My CA\norganization=Kirgus Bande\norganizationalUnit=\ncountry=DE\nprovince=Bayern\nlocality=Kaiserslautern',
    );
    // No trailing newline: the old entrypoint reads `head -1` and the new one
    // reads fixed lines — an empty trailing line would be neither.
    expect(payload.endsWith('\n')).toBe(false);
  });

  it('preserves values containing = (the entrypoint splits on the FIRST = only)', () => {
    const payload = buildRebootstrapRequestPayload('My CA', { ...EMPTY, organization: 'A=B' });
    expect(payload.split('\n')[1]).toBe('organization=A=B');
  });

  it('keeps a caName that itself looks like a field line on line 1', () => {
    const payload = buildRebootstrapRequestPayload('organization=tricky', { ...EMPTY });
    expect(payload.split('\n')[0]).toBe('organization=tricky');
    expect(payload.split('\n')).toHaveLength(6);
  });
});

describe('parseRebootstrapRequestPayload — mirror of the entrypoint bash parser', () => {
  it('name-only payload (old API) parses with fields = null', () => {
    const r = parseRebootstrapRequestPayload('My CA');
    expect(r.caName).toBe('My CA');
    expect(r.fields).toBeNull();
  });

  it('round-trips a full payload', () => {
    const fields: CaDnFields = {
      organization: 'Kirgus Bande',
      organizationalUnit: 'IT',
      country: 'DE',
      province: 'Bayern',
      locality: 'Kaiserslautern',
    };
    const r = parseRebootstrapRequestPayload(buildRebootstrapRequestPayload('My CA', fields));
    expect(r.caName).toBe('My CA');
    expect(r.fields).toEqual(fields);
  });

  it('round-trips empty fields and = -containing values', () => {
    const fields: CaDnFields = { ...EMPTY, organization: 'A=B=C' };
    const r = parseRebootstrapRequestPayload(buildRebootstrapRequestPayload('N', fields));
    expect(r.fields).toEqual(fields);
  });

  it('strips CR (CRLF tolerance)', () => {
    const r = parseRebootstrapRequestPayload('My CA\r\norganization=Kirgus Bande\r\ncountry=DE\r\n');
    expect(r.caName).toBe('My CA');
    expect(r.fields).toEqual({ ...EMPTY, organization: 'Kirgus Bande', country: 'DE' });
  });

  it('ignores unknown keys and lines without =', () => {
    const r = parseRebootstrapRequestPayload('My CA\nbogus=1\norganization=O\nnoequalsline\n');
    expect(r.fields).toEqual({ ...EMPTY, organization: 'O' });
  });

  it('never re-reads line 1 as a field line (no double-parse of a tricky caName)', () => {
    const r = parseRebootstrapRequestPayload('organization=tricky\ncountry=DE\n');
    expect(r.caName).toBe('organization=tricky');
    expect(r.fields).toEqual({ ...EMPTY, country: 'DE' });
  });

  it('treats an empty value as present-but-unset (fields object, not null)', () => {
    const r = parseRebootstrapRequestPayload('My CA\norganization=\ncountry=DE\n');
    expect(r.fields).toEqual({ ...EMPTY, country: 'DE' });
  });
});

describe('resolveRebootstrapDnFields', () => {
  const EFFECTIVE: Record<string, unknown> = {
    caOrganization: 'Env Org',
    caOrganizationalUnit: 'IT',
    caCountry: 'DE',
    caProvince: 'Bayern',
    caLocality: 'Kaiserslautern',
  };

  it('inherits all five fields from the effective settings when the body specified none', () => {
    expect(resolveRebootstrapDnFields(null, EFFECTIVE)).toEqual({
      organization: 'Env Org',
      organizationalUnit: 'IT',
      country: 'DE',
      province: 'Bayern',
      locality: 'Kaiserslautern',
    });
  });

  it('specified fields win, missing ones inherit (per-field, not all-or-nothing)', () => {
    const r = resolveRebootstrapDnFields({ organization: 'New Org' }, EFFECTIVE);
    expect(r.organization).toBe('New Org');
    expect(r.organizationalUnit).toBe('IT');
    expect(r.country).toBe('DE');
  });

  it('an explicitly empty specified value clears that field (does not inherit)', () => {
    const r = resolveRebootstrapDnFields({ country: '' }, EFFECTIVE);
    expect(r.country).toBe('');
    expect(r.organization).toBe('Env Org');
  });

  it('coerces non-string effective values and maps missing ones to empty', () => {
    const r = resolveRebootstrapDnFields(null, { caOrganization: 5, caCountry: 'DE' });
    expect(r.organization).toBe('5');
    expect(r.country).toBe('DE');
    expect(r.province).toBe('');
    expect(r.locality).toBe('');
    expect(r.organizationalUnit).toBe('');
  });
});