import { useState } from 'react';
import { GitMerge } from 'lucide-react';
import { api } from '../api/client';
import { InventoryImportWizard } from '../components/InventoryImportWizard';
import { parseRangesText, type RangeMode } from '../utils/inventoryImport';
import { chipInfoCls, chipWarningCls, fieldCompactCls } from '../components/styles';

/**
 * DocumentedHostImportPage — "Import from live inventory" (documented hosts).
 * Copies every host currently observed in the live inventory into the documented
 * hosts via an ADDITIVE merge: existing entries are never overwritten, only
 * missing addresses / MACs / network references are added; nothing is deleted.
 * A host that is ALSO a registered device inherits its site/layer/tags when they
 * are missing.
 *
 * The 3-step shell (OPTIONS filters → PREVIEW dry-run → DONE), the mutations and
 * the shared chrome live in <InventoryImportWizard> (task 20d extraction); this
 * page contributes the host-specific copy, filter fields, plan-table columns and
 * MAC-sync summary chips.
 */

type PublicIpPolicy = 'keep' | 'strip' | 'skip-host';
type MacSyncPolicy = 'keep' | 'replace' | 'add';

export default function DocumentedHostImportPage() {
  // --- Filters (same defaults as the previous modal) ---------------------------
  const [skipWithoutHostname, setSkipWithoutHostname] = useState(true);
  const [skipUnknownNetworks, setSkipUnknownNetworks] = useState(false);
  const [publicIpv4Policy, setPublicIpv4Policy] = useState<PublicIpPolicy>('keep');
  const [publicIpv6Policy, setPublicIpv6Policy] = useState<PublicIpPolicy>('keep');
  const [rangeMode, setRangeMode] = useState<RangeMode>('keep-all');
  const [rangesText, setRangesText] = useState('');
  const [skipWithoutVlan, setSkipWithoutVlan] = useState(false);
  const [maxAgeHours, setMaxAgeHours] = useState(24);
  const [macSyncPolicy, setMacSyncPolicy] = useState<MacSyncPolicy>('keep');

  /** The shared request body for both the dry-run and the real import. */
  function buildBody(dryRun: boolean) {
    return { skipWithoutHostname, skipUnknownNetworks, publicIpv4Policy, publicIpv6Policy, rangeMode, ranges: parseRangesText(rangesText), skipWithoutVlan, maxAgeHours, macSyncPolicy, dryRun };
  }

  // The reusable filter controls — rendered full in step 1 and compact in step 2.
  const publicV4Select = (
    <select className={fieldCompactCls} value={publicIpv4Policy} onChange={(e) => setPublicIpv4Policy(e.target.value as PublicIpPolicy)}>
      <option value="keep">Keep (import all)</option>
      <option value="strip">Strip public, keep internal</option>
      <option value="skip-host">Skip whole host</option>
    </select>
  );
  const publicV6Select = (
    <select className={fieldCompactCls} value={publicIpv6Policy} onChange={(e) => setPublicIpv6Policy(e.target.value as PublicIpPolicy)}>
      <option value="keep">Keep (import all)</option>
      <option value="strip">Strip public, keep internal</option>
      <option value="skip-host">Skip whole host</option>
    </select>
  );
  const rangeSelect = (
    <select className={fieldCompactCls} value={rangeMode} onChange={(e) => setRangeMode(e.target.value as RangeMode)}>
      <option value="keep-all">All networks (no filter)</option>
      <option value="include-only">Only selected ranges</option>
      <option value="exclude">Exclude selected ranges</option>
    </select>
  );
  const ageSelect = (
    <select className={fieldCompactCls} value={maxAgeHours} onChange={(e) => setMaxAgeHours(Number(e.target.value))}>
      <option value={0}>all time (no age limit)</option>
      <option value={6}>last 6 hours</option>
      <option value={24}>last 24 hours</option>
    </select>
  );
  const macSyncSelect = (
    <select className={fieldCompactCls} value={macSyncPolicy} onChange={(e) => setMacSyncPolicy(e.target.value as MacSyncPolicy)}>
      <option value="keep">No sync (flag mismatches only)</option>
      <option value="replace">Replace with inventory</option>
      <option value="add">Add new MAC to host</option>
    </select>
  );

  return (
    <InventoryImportWizard
      noun="host"
      defaultFrom="/documented-hosts"
      invalidateKey="documentedHosts"
      buildBody={buildBody}
      runImport={(body) => api.importDocumentedHostsFromInventory(body)}
      previewDeps={[skipWithoutHostname, skipUnknownNetworks, publicIpv4Policy, publicIpv6Policy, rangeMode, rangesText, skipWithoutVlan, maxAgeHours, macSyncPolicy]}
      totalOf={(plan) => plan.totalLiveHosts}
      step1Intro={(
        <p className="text-sm text-secondary">
          Copies every host currently observed in the inventory into the documented hosts. Existing entries are MERGED, never
          overwritten: their DNS names, friendly name, description and placement stay untouched — only new addresses, MACs and
          network references from the observation are added. A host that is ALSO a registered device inherits its site/layer/tags
          when they are missing. Nothing is deleted.
        </p>
      )}
      step1Filters={(
        <>
          <label className="flex items-center justify-between gap-3 rounded-md border border-border px-3 py-2" title="Hosts without an observed hostname get no DNS name — skip them, or document them under their MAC address.">
            <span className="text-secondary">Skip hosts without a hostname</span>
            <input type="checkbox" checked={skipWithoutHostname} onChange={(e) => setSkipWithoutHostname(e.target.checked)} />
          </label>
          <label className="flex items-center justify-between gap-3 rounded-md border border-border px-3 py-2" title="Only import hosts whose addresses fall into a known logical network (from the Networks inventory).">
            <span className="text-secondary">Skip hosts without a known network</span>
            <input type="checkbox" checked={skipUnknownNetworks} onChange={(e) => setSkipUnknownNetworks(e.target.checked)} />
          </label>
          <label className="flex items-center justify-between gap-3 rounded-md border border-border px-3 py-2" title="Only import hosts whose addresses resolve to a known logical network with a discovered VLAN id — drops hosts on untagged or unknown networks.">
            <span className="text-secondary">Skip hosts without a discovered VLAN</span>
            <input type="checkbox" checked={skipWithoutVlan} onChange={(e) => setSkipWithoutVlan(e.target.checked)} />
          </label>
          <label className="flex items-center justify-between gap-3 rounded-md border border-border px-3 py-2" title="How to treat publicly routable IPv4 addresses (RFC 1918 private ranges count as internal). Strip removes only the public v4 addresses — the host is still imported with its internal ones. Skip-host drops the whole host when it has any public v4 address.">
            <span className="text-secondary">Public IPv4 addresses</span>
            {publicV4Select}
          </label>
          <label className="flex items-center justify-between gap-3 rounded-md border border-border px-3 py-2" title="How to treat publicly routable IPv6 addresses (GUA 2000::/3; ULA fc00::/7 counts as internal). Strip removes only the public v6 addresses — the host is still imported with its internal ones. Skip-host drops the whole host when it has any public v6 address.">
            <span className="text-secondary">Public IPv6 addresses</span>
            {publicV6Select}
          </label>
          <div className="rounded-md border border-border px-3 py-2" title="Restrict the import to specific networks or IP ranges — applied BEFORE all other options. A host matches when ANY of its addresses falls into ANY entry.">
            <div className="flex items-center justify-between gap-3">
              <span className="text-secondary">Network / IP range filter</span>
              {rangeSelect}
            </div>
            {rangeMode !== 'keep-all' && (
              <textarea
                className={`${fieldCompactCls} w-full mt-2 font-mono`}
                rows={3}
                placeholder={'One CIDR or range per line, e.g.\n192.168.10.0/24\n10.0.5.10-10.0.5.50\nfd00:1::/64'}
                value={rangesText}
                onChange={(e) => setRangesText(e.target.value)}
              />
            )}
          </div>
          <label className="flex items-center justify-between gap-3 rounded-md border border-border px-3 py-2" title="Only consider hosts observed within this window (the inventory is swept after 24 h).">
            <span className="text-secondary">Observed within</span>
            {ageSelect}
          </label>
          <label className="flex items-center justify-between gap-3 rounded-md border border-border px-3 py-2" title="What to do when a documented MAC differs from what is currently observed for the same address — e.g. after a docker container re-creation or on clients with randomized MACs.">
            <span className="text-secondary">MAC sync</span>
            {macSyncSelect}
          </label>
        </>
      )}
      step2Filters={(
        <>
          <label className="flex items-center gap-2">
            <input type="checkbox" checked={skipWithoutHostname} onChange={(e) => setSkipWithoutHostname(e.target.checked)} />
            Skip without hostname
          </label>
          <label className="flex items-center gap-2">
            <input type="checkbox" checked={skipUnknownNetworks} onChange={(e) => setSkipUnknownNetworks(e.target.checked)} />
            Skip unknown networks
          </label>
          <label className="flex items-center gap-2">
            <input type="checkbox" checked={skipWithoutVlan} onChange={(e) => setSkipWithoutVlan(e.target.checked)} />
            Skip without VLAN
          </label>
          <label className="flex items-center gap-2 text-xs"><span className="text-faint">Public IPv4</span>{publicV4Select}</label>
          <label className="flex items-center gap-2 text-xs"><span className="text-faint">Public IPv6</span>{publicV6Select}</label>
          <label className="flex items-center gap-2 text-xs"><span className="text-faint">Ranges</span>{rangeSelect}</label>
          {rangeMode !== 'keep-all' && (
            <textarea
              className={`${fieldCompactCls} w-full font-mono`}
              rows={2}
              placeholder={'One CIDR or range per line'}
              value={rangesText}
              onChange={(e) => setRangesText(e.target.value)}
            />
          )}
          <label className="flex items-center gap-2 text-xs"><span className="text-faint">Observed within</span>{ageSelect}</label>
          <label className="flex items-center gap-2 text-xs" title="What to do when a documented MAC differs from what is currently observed for the same address.">
            <span className="text-faint">MAC sync</span>
            {macSyncSelect}
          </label>
        </>
      )}
      renderPlanChips={(plan) => {
        const mergedGroupCount = plan.mergedGroups ?? 0;
        return (
          <>
            {mergedGroupCount > 0 && (
              <span title="Live rows sharing one hostname were folded into a single documented host — multi-NIC machines no longer create duplicate rows." className="rounded bg-warning px-2 py-1 font-medium text-warning-fg">
                {mergedGroupCount} multi-NIC host(s) merged by hostname
              </span>
            )}
            {(plan.macReplaced ?? 0) > 0 && (
              <span title="Documented MACs that differ from the live observation would be REPLACED with the observed MAC." className="rounded bg-warning px-2 py-1 font-medium text-warning-fg">
                {plan.macReplaced} MAC(s) to replace
              </span>
            )}
            {(plan.macAdded ?? 0) > 0 && (
              <span title="Observed MACs that would be ADDED as additional identities of their host (the documented MAC is kept)." className="rounded bg-info px-2 py-1 font-medium text-info-fg">
                {plan.macAdded} MAC(s) to add
              </span>
            )}
          </>
        );
      }}
      renderAppliedChips={(applied) => (
        <>
          {(applied.macReplaced ?? 0) > 0 && (
            <span title="Documented MACs replaced with the observed one." className="rounded bg-warning px-2 py-1 font-medium text-warning-fg">
              {applied.macReplaced} MAC(s) replaced
            </span>
          )}
          {(applied.macAdded ?? 0) > 0 && (
            <span title="Observed MACs added as additional identities of their host." className="rounded bg-info px-2 py-1 font-medium text-info-fg">
              {applied.macAdded} MAC(s) added
            </span>
          )}
        </>
      )}
      planHeadCells={(
        <>
          <th className="px-2 py-1.5 font-medium">MAC</th>
          <th className="px-2 py-1.5 font-medium">Hostname</th>
          <th className="px-2 py-1.5 font-medium">IPs</th>
          <th className="px-2 py-1.5 font-medium" title="Planned MAC sync changes (only shown when a MAC sync policy is active)">MAC sync</th>
        </>
      )}
      renderRowCells={(p) => (
        <>
          <td className="px-2 py-1 font-mono">
            {p.mac}
            {(p.mergedFrom ?? []).length > 0 && (
              <span
                title={`Folded into one host by hostname — also covers MAC ${p.mergedFrom!.join(', ')}`}
                className={`ml-1 inline-flex items-center gap-0.5 ${chipWarningCls}`}
              >
                <GitMerge className="h-3 w-3" /> +{p.mergedFrom!.length}
              </span>
            )}
          </td>
          <td className="max-w-[220px] truncate px-2 py-1 font-mono" title={p.hostname ?? undefined}>
            {p.hostname ?? <span className="text-faint">—</span>}
          </td>
          <td className="px-2 py-1">
            {p.ips}
            {p.stripped ? (
              <span className="text-faint" title={`${p.stripped} public address(es) removed by the strip policy`}> · {p.stripped} stripped</span>
            ) : null}
          </td>
          <td className="px-2 py-1">
            {(p.macReplaced ?? 0) > 0 && (
              <span title={`${p.macReplaced} documented MAC(s) would be replaced with the observed one`} className={`mr-1 ${chipWarningCls}`}>
                {p.macReplaced} mac → replace
              </span>
            )}
            {(p.macAdded ?? 0) > 0 && (
              <span title={`${p.macAdded} observed MAC(s) would be added as additional identities of this host`} className={chipInfoCls}>
                {p.macAdded} mac → add
              </span>
            )}
          </td>
        </>
      )}
      rowKey={(p, i) => `${p.mac}-${i}`}
    />
  );
}
