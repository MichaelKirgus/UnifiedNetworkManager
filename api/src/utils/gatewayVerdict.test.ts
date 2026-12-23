/**
 * Unit tests for buildGatewayVerdict — the read-time join behind
 * gatewayVerdict/replyToVerdict on GET /firewall-rules. It answers "can this
 * rule's gateway/reply-to reference actually route right now?" from the
 * device's stored gateway-group + gateway inventory (no appliance round-trip).
 *
 * Contract pinned here (design doc §2, user-approved):
 *   - null when the field is empty OR the device reports no gateway data at all
 *     (never fabricate a ghost 'unresolved' — the Review-Focus pin);
 *   - group states: ok (all members online) / degraded (some online) /
 *     unavailable (none online) / empty (no members);
 *   - plain gateway: ok when online, else unavailable;
 *   - unresolved when data exists but the name matches neither list;
 *   - members capped at 32 with a "+N more" note suffix;
 *   - online = normalized statusTranslated (fallback status) contains
 *     'online' (case-insensitive) — same normalization as the plugin's
 *     route-enrichment ('Online' → online; 'Offline'/'Disabled or inactive'/'' → not).
 */
import { buildGatewayVerdict } from './firewallEnrichment';

/** A healthy online member in the plugin-normalized shape. */
const member = (name: string, over: Record<string, unknown> = {}) => ({
  name,
  tier: 0,
  status: 'online',
  loss: 0,
  delay: 9.2,
  statusTranslated: 'Online',
  label: 'success',
  ...over,
});

describe('buildGatewayVerdict', () => {
  it('empty ref yields null', () => {
    const groups = [{ name: 'V6_GROUP', tiers: [[member('GW_A')]] }];
    const gws = [{ name: 'GW_V6', extra: { status: 'online' } }];
    expect(buildGatewayVerdict('', groups, gws)).toBeNull();
    expect(buildGatewayVerdict('   ', groups, gws)).toBeNull();
  });

  it('group with all-healthy online members is ok', () => {
    const v = buildGatewayVerdict(
      'V6_GROUP',
      [{ name: 'V6_GROUP', tiers: [[member('GW_A'), member('GW_B')]] }],
      []
    );
    expect(v?.state).toBe('ok');
    expect(v?.kind).toBe('group');
    expect(v?.members).toHaveLength(2);
    expect(v?.members[0]).toMatchObject({
      name: 'GW_A',
      tier: 0,
      status: 'online',
      loss: 0,
      delay: 9.2,
      statusTranslated: 'Online',
      label: 'success',
    });
    // A member without an explicit tier falls back to its position in the tiers array.
    const v2 = buildGatewayVerdict(
      'G',
      [
        {
          name: 'G',
          tiers: [
            [member('A')],
            [{ name: 'B', status: 'online', statusTranslated: 'Online', label: 'success', loss: 0, delay: 1 }],
          ],
        },
      ],
      []
    );
    expect(v2?.members[1].tier).toBe(1);
  });

  it('group with one online and one disabled member is degraded', () => {
    const v = buildGatewayVerdict(
      'G',
      [
        {
          name: 'G',
          tiers: [
            [
              member('GW_A'),
              member('GW_B', {
                status: '',
                statusTranslated: 'Disabled or inactive',
                label: 'danger',
                loss: null,
                delay: null,
              }),
            ],
          ],
        },
      ],
      []
    );
    expect(v?.state).toBe('degraded');
    expect(v?.note).toContain('1/2');
    expect(v?.note).toContain('GW_B');
    expect(v?.note).toContain('Disabled or inactive');
  });

  it('group with zero online members is unavailable', () => {
    const offline = { status: 'down', statusTranslated: 'Offline', label: 'danger', loss: 100, delay: null };
    const v = buildGatewayVerdict('G', [{ name: 'G', tiers: [[member('A', offline), member('B', offline)]] }], []);
    expect(v?.state).toBe('unavailable');
    expect(v?.note).toContain('0/2');
  });

  it('group with no members is empty', () => {
    const v = buildGatewayVerdict('G', [{ name: 'G', tiers: [[]] }], []);
    expect(v?.state).toBe('empty');
    expect(v?.members).toHaveLength(0);
  });

  it('disabled-or-inactive member counts as unhealthy', () => {
    // Sparse member shape (name/label/statusTranslated only) — normalization
    // fills the rest; 'Disabled or inactive' is never online.
    const v = buildGatewayVerdict(
      'G',
      [{ name: 'G', tiers: [[{ name: 'A', label: 'danger', statusTranslated: 'Disabled or inactive' }]] }],
      []
    );
    expect(v?.state).toBe('unavailable');
    expect(v?.members[0].statusTranslated).toBe('Disabled or inactive');
  });

  it('plain gateway online is ok; offline is unavailable', () => {
    const gws = [
      { name: 'GW_V6', extra: { status: 'online', loss: 0, delay: 9.2, statusTranslated: 'Online' } },
      { name: 'GW_DOWN', extra: { status: 'down', statusTranslated: 'Offline', loss: 100, delay: null } },
    ];
    const ok = buildGatewayVerdict('GW_V6', [], gws);
    expect(ok?.state).toBe('ok');
    expect(ok?.kind).toBe('gateway');
    expect(ok?.members).toHaveLength(1);
    expect(ok?.members[0]).toMatchObject({ name: 'GW_V6', tier: 0, status: 'online', loss: 0, delay: 9.2 });
    const down = buildGatewayVerdict('GW_DOWN', [], gws);
    expect(down?.state).toBe('unavailable');
  });

  it('a disabled plain gateway is unavailable even when live status says online', () => {
    // Final-review fix (re-graded minor→Important): an administratively
    // disabled gateway cannot carry policy-routed traffic regardless of the
    // monitor probe — 'ok' there would be a false reassurance on the core
    // diagnostic. Mirrors the appliance's 'Disabled or inactive' treatment
    // of group members.
    const gws = [{ name: 'GW_X', extra: { statusTranslated: 'Online' }, disabled: true }];
    const v = buildGatewayVerdict('GW_X', [], gws);
    expect(v?.state).toBe('unavailable');
    expect(v?.kind).toBe('gateway');
    expect(v?.note).toMatch(/disabled/i);
  });

  it('unknown name is unresolved', () => {
    const v = buildGatewayVerdict(
      'GHOST',
      [{ name: 'G', tiers: [[member('A')]] }],
      [{ name: 'GW', extra: { status: 'online' } }]
    );
    expect(v?.state).toBe('unresolved');
    expect(v?.kind).toBe('gateway');
    expect(v?.members).toHaveLength(0);
    expect(v?.note).toContain('GHOST');
  });

  it('device has no group/gateway data at all yields null, NOT unresolved', () => {
    // Review-Focus pin: no data → we don't know → never a ghost verdict.
    expect(buildGatewayVerdict('V6_GROUP', [], [])).toBeNull();
  });

  it('member cap at 32 with +N more note', () => {
    const forty = Array.from({ length: 40 }, (_, i) => member(`GW_${i}`));
    const v = buildGatewayVerdict('G', [{ name: 'G', tiers: [forty] }], []);
    expect(v?.members).toHaveLength(32);
    expect(v?.note).toContain('+8 more');
    expect(v?.state).toBe('ok');
  });

  it('online determination follows the plugin normalization', () => {
    // statusTranslated wins when present; raw status is the fallback.
    const verdictFor = (statusTranslated: string, status = '') =>
      buildGatewayVerdict('G', [{ name: 'G', tiers: [[{ name: 'A', statusTranslated, status }]] }], []);
    expect(verdictFor('Online')?.state).toBe('ok');
    expect(verdictFor('ONLINE')?.state).toBe('ok');
    expect(verdictFor('', 'online')?.state).toBe('ok');
    expect(verdictFor('Offline')?.state).toBe('unavailable');
    expect(verdictFor('', 'Offline')?.state).toBe('unavailable');
    expect(verdictFor('')?.state).toBe('unavailable');
    expect(verdictFor('Disabled or inactive', 'online')?.state).toBe('unavailable');
  });
});