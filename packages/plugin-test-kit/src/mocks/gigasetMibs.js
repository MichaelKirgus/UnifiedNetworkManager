/**
 * @unm/plugin-test-kit — ein2MIB (Gigaset Nx70) profile for gigaset-dect.
 *
 * Serves the enterprise statistics tree (1.3.6.1.4.1.32775.1.1) with a single
 * N610-shaped base-station row in slot 1, plus the SNMPv2-MIB system group.
 * Column layout per the MIB (rev 2017-06-28): bsEntry ::= { bsStatistics-NN 1 },
 * INDEX { bsMAC-NN } — column k of slot N walks to
 * 1.3.6.1.4.1.32775.1.1.N.1.k.<index>.
 *
 * The bsMAC index is served in raw-octet arcs (net-snmp style for a 6-octet
 * MAC): 00:11:22:33:44:55 → .0.17.34.51.68.85. The plugin's decodeMacIndex
 * tolerates length-prefixed and ASCII-hex encodings too; a live device walk
 * settles which one the N610 actually uses.
 *
 * Options (all optional — defaults = a healthy singlecell N610):
 *   sysObjectId — sysObjectID string (default: under the Gigaset enterprise tree)
 *   statistics  — false → system group only (drives the "no BS rows" verdict)
 *   counters    — partial counter overrides { conn, callDrop, syncLoss, dpcOff }
 */

const SYS = '.1.3.6.1.2.1.1'; // SNMPv2-MIB system group
const ROOT = '.1.3.6.1.4.1.32775.1.1'; // ein2MIB bsStatistics
const SLOT = 1; // bsStatistics-01 (singlecell N610)
const MAC_ARCS = '.0.17.34.51.68.85'; // 00:11:22:33:44:55 as raw index arcs

export function gigasetMib(opts = {}) {
  const sysObjectId = opts.sysObjectId ?? '.1.3.6.1.4.1.32775.1.1';
  const withStatistics = opts.statistics !== false;
  const c = opts.counters ?? {};

  const rows = [
    // System group (scalar instances carry a trailing ".0").
    { oid: `${SYS}.1.0`, value: { type: 'str', data: 'Gigaset N610 IP PRO (kit fixture)' } }, // sysDescr
    { oid: `${SYS}.2.0`, value: { type: 'str', data: sysObjectId } }, // sysObjectID (OID-as-string)
    { oid: `${SYS}.3.0`, value: { type: 'int', data: 86_400_00 } }, // sysUpTime (timeticks = 24h)
    { oid: `${SYS}.5.0`, value: { type: 'str', data: 'n610-fixture' } }, // sysName
  ];

  if (!withStatistics) return rows;

  // One base-station row in slot 1, indexed by bsMAC (raw octet arcs).
  const col = (k, value) => ({ oid: `${ROOT}.${SLOT}.1.${k}${MAC_ARCS}`, value });
  const int = (v) => ({ type: 'int', data: v });
  const str = (v) => ({ type: 'str', data: v });
  rows.push(
    col(1, { type: 'str', data: Buffer.from('001122334455', 'hex') }), // bsMAC
    col(2, str('2026-12-13 00:00')), // bsFrom (statistics window start)
    col(3, str('2026-12-13 01:00')), // bsTo   (statistics window end)
    col(4, str('0001234567')), // bsRPN (OCTET STRING per MIB)
    col(5, str('N610-BS1')), // bsName
    col(6, int(1)), // bsCl     (cluster)
    col(7, int(0)), // bsLv     (sync level)
    col(8, int(c.conn ?? 100)), // bsConn    (connection setups)
    col(9, int(5)), // bsHoIn   (handovers in)
    col(10, int(3)), // bsHoOut  (handovers out)
    col(11, int(c.callDrop ?? 2)), // bsCallDrop (calls dropped)
    col(12, int(c.syncLoss ?? 1)), // bsAsync    (DECT sync losses)
    col(13, int(4)), // bsBusy    (busy / max connections)
    col(14, int(c.dpcOff ?? 0)), // bsDpcOff  (LAN/TCP-IP drops)
  );
  return rows;
}