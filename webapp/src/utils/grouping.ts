/**
 * Group rows by their (pluginId, deviceId) device key, collecting a per-group
 * list of values.
 *
 * Extracted (Task 13b) from five byte-identical local copies in the
 * Containers, Storage, Shares, Mail and Vms pages. The shared signature is
 * generic over the row type T and the grouped-value type V: four of the pages
 * group string values, while Mail groups mixed field types (domain / username
 * strings and mailcowId numbers — its local copy typed the value `unknown`).
 * Inferring V from `valOf` covers both, and no call site passes explicit type
 * arguments, so the migration is type- and behavior-preserving.
 */
export function groupByDevice<T, V>(rows: T[], keyOf: (r: T) => { pluginId: string; deviceId: string }, valOf: (r: T) => V): Map<string, { pluginId: string; deviceId: string; values: V[] }> {
  const m = new Map<string, { pluginId: string; deviceId: string; values: V[] }>();
  for (const r of rows) {
    const k = keyOf(r);
    const entry = m.get(`${k.pluginId}|${k.deviceId}`) ?? { pluginId: k.pluginId, deviceId: k.deviceId, values: [] };
    entry.values.push(valOf(r));
    m.set(`${k.pluginId}|${k.deviceId}`, entry);
  }
  return m;
}
