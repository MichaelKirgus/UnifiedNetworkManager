import { useState } from 'react';
import { api } from '../api/client';
import { InventoryImportWizard } from '../components/InventoryImportWizard';
import { parseRangesText, type RangeMode } from '../utils/inventoryImport';
import { fieldCompactCls } from '../components/styles';

/**
 * DocumentedNetworkImportPage — "Import from live inventory" (documented
 * networks). Copies every logical network currently observed in the live
 * inventory into the documented networks via an ADDITIVE merge: existing
 * entries are never overwritten, only missing subnets / VLAN ids are added;
 * nothing is deleted.
 *
 * The 3-step shell (OPTIONS filters → PREVIEW dry-run → DONE), the mutations and
 * the shared chrome live in <InventoryImportWizard> (task 20d extraction); this
 * page contributes the network-specific copy, filter fields and plan-table
 * columns.
 */

/** One subnet chip — mono, IPv6 purple-tinted (same convention as the live pages). */
function SubnetChip({ cidr }: { cidr: string }) {
  return <span className={`font-mono text-xs ${cidr.includes(':') ? 'text-accent-purple-fg' : ''}`}>{cidr}</span>;
}

type PublicIpPolicy = 'keep' | 'strip' | 'skip-network';

export default function DocumentedNetworkImportPage() {
  // --- Filters (same defaults as the previous modal) ---------------------------
  const [skipWithoutSubnet, setSkipWithoutSubnet] = useState(true);
  const [skipWithoutVlan, setSkipWithoutVlan] = useState(false);
  const [version, setVersion] = useState<'all' | 'v4' | 'v6'>('all');
  const [publicIpv4Policy, setPublicIpv4Policy] = useState<PublicIpPolicy>('keep');
  const [publicIpv6Policy, setPublicIpv6Policy] = useState<PublicIpPolicy>('keep');
  const [rangeMode, setRangeMode] = useState<RangeMode>('keep-all');
  const [rangesText, setRangesText] = useState('');
  const [maxAgeHours, setMaxAgeHours] = useState(24);

  /** The shared request body for both the dry-run and the real import. */
  function buildBody(dryRun: boolean) {
    return { skipWithoutSubnet, skipWithoutVlan, version, publicIpv4Policy, publicIpv6Policy, rangeMode, ranges: parseRangesText(rangesText), maxAgeHours, dryRun };
  }

  // The reusable filter controls — rendered full in step 1 and compact in step 2.
  const familySelect = (
    <select className={fieldCompactCls} value={version} onChange={(e) => setVersion(e.target.value as 'all' | 'v4' | 'v6')}>
      <option value="all">All (v4 + v6)</option>
      <option value="v4">IPv4 only</option>
      <option value="v6">IPv6 only</option>
    </select>
  );
  const publicV4Select = (
    <select className={fieldCompactCls} value={publicIpv4Policy} onChange={(e) => setPublicIpv4Policy(e.target.value as PublicIpPolicy)}>
      <option value="keep">Keep (import all)</option>
      <option value="strip">Strip public, keep internal</option>
      <option value="skip-network">Skip whole network</option>
    </select>
  );
  const publicV6Select = (
    <select className={fieldCompactCls} value={publicIpv6Policy} onChange={(e) => setPublicIpv6Policy(e.target.value as PublicIpPolicy)}>
      <option value="keep">Keep (import all)</option>
      <option value="strip">Strip public, keep internal</option>
      <option value="skip-network">Skip whole network</option>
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

  return (
    <InventoryImportWizard
      noun="network"
      defaultFrom="/documented-networks"
      invalidateKey="documentedNetworks"
      buildBody={buildBody}
      runImport={(body) => api.importDocumentedNetworksFromInventory(body)}
      previewDeps={[skipWithoutSubnet, skipWithoutVlan, version, publicIpv4Policy, publicIpv6Policy, rangeMode, rangesText, maxAgeHours]}
      totalOf={(plan) => plan.totalLiveNetworks}
      step1Intro={(
        <p className="text-sm text-secondary">
          Copies every logical network currently observed in the inventory into the documented networks. Existing entries are
          MERGED, never overwritten: their name, subnets, gateways, DNS/NTP servers, description and placement stay untouched — only new
          subnets and VLAN ids from the observation are added. Nothing is deleted.
        </p>
      )}
      step1Filters={(
        <>
          <label className="flex items-center justify-between gap-3 rounded-md border border-border px-3 py-2" title="Pure SSID/VLAN groups without any IP address are skipped by default — enable to document them under their name.">
            <span className="text-secondary">Skip networks without a subnet</span>
            <input type="checkbox" checked={skipWithoutSubnet} onChange={(e) => setSkipWithoutSubnet(e.target.checked)} />
          </label>
          <label className="flex items-center justify-between gap-3 rounded-md border border-border px-3 py-2" title="Only import networks with a discovered VLAN id — drops untagged or unknown-VLAN networks.">
            <span className="text-secondary">Skip networks without a discovered VLAN</span>
            <input type="checkbox" checked={skipWithoutVlan} onChange={(e) => setSkipWithoutVlan(e.target.checked)} />
          </label>
          <label className="flex items-center justify-between gap-3 rounded-md border border-border px-3 py-2" title="Only import networks carrying at least one subnet of the chosen address family.">
            <span className="text-secondary">Address family</span>
            {familySelect}
          </label>
          <label className="flex items-center justify-between gap-3 rounded-md border border-border px-3 py-2" title="How to treat publicly routable IPv4 subnets (RFC 1918 private ranges count as internal). Strip removes only the public v4 subnets — the network is still documented with its internal ones. Skip-network drops the whole network when it has any public v4 subnet.">
            <span className="text-secondary">Public IPv4 subnets</span>
            {publicV4Select}
          </label>
          <label className="flex items-center justify-between gap-3 rounded-md border border-border px-3 py-2" title="How to treat publicly routable IPv6 subnets (GUA 2000::/3; ULA fc00::/7 counts as internal). Strip removes only the public v6 subnets — the network is still documented with its internal ones. Skip-network drops the whole network when it has any public v6 subnet.">
            <span className="text-secondary">Public IPv6 subnets</span>
            {publicV6Select}
          </label>
          <div className="rounded-md border border-border px-3 py-2" title="Restrict the import to specific networks or IP ranges — applied BEFORE all other options. A network matches when ANY of its subnets falls into ANY entry.">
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
          <label className="flex items-center justify-between gap-3 rounded-md border border-border px-3 py-2" title="Only consider networks observed within this window (the inventory is swept after 24 h).">
            <span className="text-secondary">Observed within</span>
            {ageSelect}
          </label>
        </>
      )}
      step2Filters={(
        <>
          <label className="flex items-center gap-2">
            <input type="checkbox" checked={skipWithoutSubnet} onChange={(e) => setSkipWithoutSubnet(e.target.checked)} />
            Skip without subnet
          </label>
          <label className="flex items-center gap-2">
            <input type="checkbox" checked={skipWithoutVlan} onChange={(e) => setSkipWithoutVlan(e.target.checked)} />
            Skip without VLAN
          </label>
          <label className="flex items-center gap-2 text-xs"><span className="text-faint">Family</span>{familySelect}</label>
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
        </>
      )}
      planHeadCells={(
        <>
          <th className="px-2 py-1.5 font-medium">Name</th>
          <th className="px-2 py-1.5 font-medium">Subnets</th>
          <th className="px-2 py-1.5 font-medium">VLAN</th>
        </>
      )}
      renderRowCells={(p) => (
        <>
          <td className="max-w-[220px] truncate px-2 py-1 font-medium" title={p.name}>{p.name}</td>
          <td className="px-2 py-1">
            {p.subnets.length > 0 ? (
              <span className="flex flex-wrap gap-x-2">{p.subnets.map((s) => <SubnetChip key={s} cidr={s} />)}</span>
            ) : (
              <span className="text-faint">—</span>
            )}
            {p.stripped ? (
              <span className="ml-1 text-faint" title={`${p.stripped} public subnet(s) removed by the strip policy`}> · {p.stripped} stripped</span>
            ) : null}
          </td>
          <td className="px-2 py-1">{p.vlanId != null ? `V${p.vlanId}` : <span className="text-faint">—</span>}</td>
        </>
      )}
      rowKey={(p, i) => `${p.name}-${i}`}
    />
  );
}
