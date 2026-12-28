/**
 * Runtime stub for the `net-snmp` package.
 *
 * @unm/snmp-client depends on `net-snmp` (pure JS) at runtime, but it is not
 * installed in this offline environment, and these unit tests never perform a
 * live SNMP get/walk — the router side is faked (SFTP pool / stubbed file repo).
 *
 * snmp-client's compiled index only runs `__importStar(require('net-snmp'))`
 * at load time; `createSession`/`createV3Session` are called lazily inside
 * functions that these tests never invoke. An empty module therefore lets the
 * package load without touching any SNMP code path.
 */
module.exports = {};