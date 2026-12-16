import { MetricDescriptor } from '@unm/plugin-sdk';

// Re-exported so sibling files keep importing from './metrics' (generic-snmp pattern).
export type { MetricDescriptor };

/** Column order of the dect.baseStations table — matches the wiring's row shape. */
const BS_COLUMNS = [
  'mac', 'name', 'rpn', 'cluster', 'syncLevel', 'since', 'until',
  'conn', 'hoIn', 'hoOut', 'callDrop', 'syncLoss', 'busy', 'dpcOff',
  'callSetupRate', 'callDropRate', 'lanDropRate', 'syncLossRate',
];

/**
 * Descriptor set for one monitoring response. `bsKeys` are the BS MACs seen on
 * this device (drives the table rows so the UI always matches real data —
 * generic-snmp's descriptorsFromMetrics pattern).
 */
export function buildDescriptors(bsKeys: string[]): MetricDescriptor[] {
  return [
    // --- System group (SNMPv2-MIB) -------------------------------------
    { key: 'system.description', label: 'Description', type: 'string', visualization: 'text', group: 'System' },
    { key: 'system.objectId', label: 'Object ID', type: 'string', visualization: 'text', group: 'System' },
    { key: 'system.name', label: 'Sys name', type: 'string', visualization: 'text', group: 'System' },
    {
      key: 'system.uptime',
      label: 'Uptime',
      unit: 's',
      format: 'duration',
      type: 'number',
      visualization: 'text',
      group: 'System',
    },

    // --- DECT base stations (ein2MIB bsStatistics) ----------------------
    {
      key: 'dect.baseStations',
      label: 'DECT base stations',
      type: 'string',
      visualization: 'table',
      group: 'DECT',
      rows: bsKeys,
      columns: BS_COLUMNS,
    },
    {
      key: 'dect.baseCount',
      label: 'Base stations',
      type: 'number',
      visualization: 'text',
      group: 'DECT',
      summary: true, // headline quick metric in the devices table
    },
  ];
}

/** Static baseline set advertised in /discover (rows filled at runtime). */
export const DISCOVER_METRICS: MetricDescriptor[] = buildDescriptors([]);