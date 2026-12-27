/**
 * Certificate serial-number validation shared by the CA routes.
 *
 * Serials are hex strings of 1–64 characters (the format step-ca emits and
 * the format the WiFi-cert routes accept in :serial params). Pure module —
 * no db/step-ca imports — so it is unit-testable in isolation.
 */

/** True when `serial` is a plausible certificate serial: 1–64 hex chars. */
export function isHexSerial(serial: string): boolean {
  return /^[0-9a-fA-F]{1,64}$/.test(serial);
}
