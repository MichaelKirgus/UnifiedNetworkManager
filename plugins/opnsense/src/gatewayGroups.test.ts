import { parseGatewayGroupsResponse } from './gatewayGroups';

// Recorded shape from GroupSettingsController::searchAction (OPNsense core master,
// read 2026-12-16): rows[] = groups, rows[].gateways[tierIdx][] = member status
// objects joined live with `interface gateways status`. Members whose gateway is
// not in the status payload come back as {name, label:'danger',
// status_translated:'Disabled or inactive'}. Live-wire pinning of the endpoint
// slug is deferred to deploy (no appliance reachable from the build container);
// the parser is defensive by construction.
const TIERS_RESPONSE = { rows: [
  { name: 'V6_GROUP', uuid: 'u1', trigger: 'down', poolopts: '', descr: '',
    gateways: [
      [ { name: 'GW_A', address: '2001:db8::1', status: 'online', loss: '0.0',
          delay: '9.2 ms', stddev: 0.1, monitor: 'GW_A', status_translated: 'Online', label: 'success' } ],
      [ { name: 'GW_B', address: '', status: '', loss: '', delay: '', stddev: 0,
          monitor: '', status_translated: '', label: 'default' } ],
    ] },
] };

describe('parseGatewayGroupsResponse', () => {
  test('parses tiers with member health', () => {
    const rows = parseGatewayGroupsResponse(TIERS_RESPONSE);
    expect(rows).toHaveLength(1);
    expect(rows[0].name).toBe('V6_GROUP');
    expect(rows[0].trigger).toBe('down');
    expect(rows[0].tiers).toHaveLength(2);
    expect(rows[0].tiers[0][0]).toEqual({
      name: 'GW_A', tier: 0, status: 'online', loss: 0, delay: 9.2,
      statusTranslated: 'Online', label: 'success',
    });
    expect(rows[0].tiers[1][0]).toMatchObject({ name: 'GW_B', tier: 1, loss: null, delay: null });
  });

  test('maps the appliance Disabled-or-inactive member', () => {
    const rows = parseGatewayGroupsResponse({ rows: [
      { name: 'G', gateways: [[{ name: 'GW_C', label: 'danger', status_translated: 'Disabled or inactive' }]] },
    ] });
    expect(rows[0].tiers[0][0]).toEqual({
      name: 'GW_C', tier: 0, status: '', loss: null, delay: null,
      statusTranslated: 'Disabled or inactive', label: 'danger',
    });
  });

  test('falls back to item fields when gateways tiers are absent', () => {
    const rows = parseGatewayGroupsResponse({ rows: [
      { name: 'G', item: 'GW_A', item2: 'GW_B' },
    ] });
    expect(rows[0].tiers).toHaveLength(2);
    expect(rows[0].tiers[0]).toEqual([{
      name: 'GW_A', tier: 0, status: '', loss: null, delay: null, statusTranslated: '', label: '',
    }]);
    expect(rows[0].tiers[1][0]).toMatchObject({ name: 'GW_B', tier: 1 });
  });

  test('skips non-object rows and empty names', () => {
    const rows = parseGatewayGroupsResponse({ rows: [null, { name: '' }, { name: 'G' }] });
    expect(rows).toHaveLength(1);
    expect(rows[0].name).toBe('G');
  });

  test('returns [] for malformed input', () => {
    expect(parseGatewayGroupsResponse(null)).toEqual([]);
    expect(parseGatewayGroupsResponse('x')).toEqual([]);
    expect(parseGatewayGroupsResponse({})).toEqual([]);
  });

  test('parses delay/loss display strings and nulls garbage', () => {
    const rows = parseGatewayGroupsResponse({ rows: [
      { name: 'G', gateways: [[
        { name: 'A', delay: '9.2 ms', loss: '0.0' },
        { name: 'B', delay: '', loss: '' },
        { name: 'C', delay: 'garbage', loss: 'x' },
      ]] },
    ] });
    expect(rows[0].tiers[0].map((m) => [m.delay, m.loss])).toEqual([[9.2, 0], [null, null], [null, null]]);
  });
});