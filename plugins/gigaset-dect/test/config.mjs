/**
 * Test config for plugins/gigaset-dect — see packages/plugin-test-kit README.
 * A pure-JS SNMP v2c agent serving an ein2MIB-shaped profile: system group +
 * one N610-shaped bsStatistics row (slot 1). The address is a bare host — the
 * SNMP port comes from settings (snmpPort), never from the address. Health 'ok'
 * needs ≥1 BS row; a dead target yields 'critical'.
 */

import { gigasetMib } from '../../../packages/plugin-test-kit/src/mocks/gigasetMibs.js';

export default {
  async setup({ startSnmpMock, getDeadUdpPort }) {
    const snmp = await startSnmpMock({ mib: gigasetMib() });
    return {
      mocks: [snmp],
      config: {
        monitoringAddress: '127.0.0.1', // bare host — port from settings.snmpPort
        deadAddress: '127.0.0.2', // distinct bare host — closed → fast fail
        settings: { snmpPort: snmp.port, timeoutMs: 1500, retries: 1 },
        settingsForDead: { snmpPort: await getDeadUdpPort(), timeoutMs: 1000, retries: 0 }, // closed → fast fail
        credentials: { version: 'v2c', community: 'public' },
        expectHealth: 'ok',
        expectDeadHealth: 'critical',
        extraChecks: async ({ rec }) => {
          const walks = snmp.requests.filter((r) => r.pdu === 'getbulk');
          rec.check('X', 'mock received a GetBulk walk (system + statistics)', walks.length >= 2, `requests=${snmp.requests.length}`);
        },
      },
    };
  },
};