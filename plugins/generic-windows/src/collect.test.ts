/**
 * Collector script + parser tests. No live server needed — parsers are pure
 * (string in → typed object out). Wire behavior stays covered by the phase-0
 * spike fixtures + the live TS suite (design doc §4.2).
 */

import {
  buildRebootScript,
  buildWuaInstallScript,
  INVENTORY_NET_SCRIPT,
  INVENTORY_SOFTWARE_SCRIPT,
  INVENTORY_SYS_SCRIPT,
  isValidUpdateId,
  MAX_UPDATE_IDS,
  mergeInventory,
  MONITOR_SCRIPT,
  osProductSlug,
  parseInventoryNet,
  parseInventorySys,
  parseMonitorSnapshot,
  parseSoftwareInventory,
  parseWuaInstall,
  parseWuaSearch,
  toInstalledPackagesRows,
  WUA_SEARCH_SCRIPT,
} from './collect';

describe('script hygiene', () => {
  it('monitor script is a single line and JSON-producing', () => {
    expect(MONITOR_SCRIPT).toContain('ConvertTo-Json');
    expect(MONITOR_SCRIPT).not.toContain('\n');
  });

  // WINRM command-length limit: measured 2682 chars OK / 3132 fails on the
  // reference VM ("Die Befehlszeile ist zu lang"). Every script must stay
  // under the 2600 budget or the server rejects it with rc=1.
  it('inventory scripts fit the WINRM command-length budget', () => {
    for (const [name, script] of [
      ['MONITOR', MONITOR_SCRIPT],
      ['INVENTORY_NET', INVENTORY_NET_SCRIPT],
      ['INVENTORY_SYS', INVENTORY_SYS_SCRIPT],
      ['INVENTORY_SOFTWARE', INVENTORY_SOFTWARE_SCRIPT],
      ['WUA_SEARCH', WUA_SEARCH_SCRIPT],
    ] as const) {
      expect(script.length).toBeLessThan(2600);
      expect(script).not.toContain('\n');
      expect(script).toContain('ConvertTo-Json');
      expect(script).toMatch(/^\$ErrorActionPreference='Stop';/);
    }
  });

  it('inventory scripts use correctly escaped regex + registry paths', () => {
    // Single backslashes in TS strings vanish — these must survive to the wire.
    expect(INVENTORY_NET_SCRIPT).toContain("-notmatch '^127\\.'");
    expect(INVENTORY_NET_SCRIPT).toContain("-notmatch '^fe80'");
    expect(INVENTORY_SYS_SCRIPT).toContain('HKLM:\\SOFTWARE\\Microsoft\\Windows');
    expect(INVENTORY_SYS_SCRIPT).toContain('HKLM:\\SYSTEM\\CurrentControlSet');
    expect(INVENTORY_SOFTWARE_SCRIPT).toContain('HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall');
    expect(INVENTORY_SOFTWARE_SCRIPT).toContain('HKCU:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall');
    // No doubled PS quotes ('' inside a single-quoted string is a literal
    // quote, not an escape — it would silently corrupt the regexes).
    expect(INVENTORY_NET_SCRIPT).not.toContain("''");
    expect(INVENTORY_SOFTWARE_SCRIPT).not.toContain("''");
  });

  it('WUA search script handles the empty case with []', () => {
    expect(WUA_SEARCH_SCRIPT).toContain("'[]'");
    expect(WUA_SEARCH_SCRIPT).toContain('Microsoft.Update.Session');
  });

  it('reboot script is cancellable shutdown /r with clamped delay', () => {
    expect(buildRebootScript(15)).toContain('shutdown /r /t 15 /f');
    // clamps: negative → 0, absurd → 3600
    expect(buildRebootScript(-5)).toContain('/t 0');
    expect(buildRebootScript(99999)).toContain('/t 3600');
  });
});

describe('isValidUpdateId', () => {
  it('accepts GUID-like identities', () => {
    expect(isValidUpdateId('a1b2c3d4-e5f6-7890-abcd-ef1234567890')).toBe(true);
  });

  it('rejects injection attempts and junk', () => {
    expect(isValidUpdateId("'; Remove-Item C:\\ -WhatIf")).toBe(false);
    expect(isValidUpdateId('')).toBe(false);
    expect(isValidUpdateId('has space')).toBe(false);
    expect(isValidUpdateId('<script>')).toBe(false);
  });
});

describe('buildWuaInstallScript', () => {
  it('embeds only validated ids', () => {
    const s = buildWuaInstallScript(['a1b2c3d4-e5f6-7890-abcd-ef1234567890', 'BAD ID; rm']);
    expect(s).toContain('a1b2c3d4-e5f6-7890-abcd-ef1234567890');
    expect(s).not.toContain('rm');
  });

  it('throws when no valid ids remain', () => {
    expect(() => buildWuaInstallScript(['bad; id'])).toThrow(/No valid update ids/);
  });

  it('caps batch size to stay under the command-length budget', () => {
    const mk = (i: number) => `${i.toString(16).padStart(8, '0')}-1234-5678-9abc-0123456789ef`;
    const many = Array.from({ length: MAX_UPDATE_IDS + 1 }, (_, i) => mk(i));
    expect(() => buildWuaInstallScript(many)).toThrow(/Too many update ids/);
    const ok = Array.from({ length: MAX_UPDATE_IDS }, (_, i) => mk(i));
    expect(buildWuaInstallScript(ok).length).toBeLessThan(2600);
  });
});

describe('parseSoftwareInventory', () => {
  const okPayload = JSON.stringify({
    apps: [
      { name: 'Google Chrome', version: '120.0.6099.109', publisher: 'Google LLC', installDate: '20261101', key: '{GUID-1}' },
      { name: '7-Zip', version: '24.09', publisher: null, installDate: null, key: '7-Zip' },
    ],
    os: {
      caption: 'Microsoft Windows 11 Pro',
      version: '10.0.26300',
      build: '26300',
      arch: '64-bit',
      displayVersion: '24H2',
      currentBuild: '26300',
      ubr: 9457,
    },
  });

  it('parses apps + OS identity', () => {
    const s = parseSoftwareInventory(okPayload);
    expect(s).not.toBeNull();
    expect(s!.apps).toHaveLength(2);
    expect(s!.apps[0]).toEqual({ name: 'Google Chrome', version: '120.0.6099.109', publisher: 'Google LLC', installDate: '20261101' });
    expect(s!.apps[1].version).toBe('24.09');
    expect(s!.os.caption).toBe('Microsoft Windows 11 Pro');
    expect(s!.os.displayVersion).toBe('24H2');
    expect(s!.os.ubr).toBe('9457'); // numeric JSON coerced to string
  });

  it('handles ConvertTo-Json single-object collapse (one app)', () => {
    const one = JSON.stringify({
      apps: { name: 'Only App', version: '1.0', publisher: null, installDate: null, key: 'k' },
      os: { caption: 'Microsoft Windows 11 Pro', version: '10.0.26300', build: '26300', arch: '64-bit', displayVersion: '24H2', currentBuild: '26300', ubr: 1 },
    });
    const s = parseSoftwareInventory(one);
    expect(s!.apps).toHaveLength(1);
    expect(s!.apps[0].name).toBe('Only App');
  });

  it('dedupes apps by name (multi-hive duplicates)', () => {
    const dup = JSON.stringify({
      apps: [
        { name: 'Same App', version: '1.0', publisher: 'P', installDate: null, key: 'a' },
        { name: 'Same App', version: '2.0', publisher: 'P', installDate: null, key: 'b' },
      ],
      os: { caption: 'Microsoft Windows 11 Pro', version: '10.0.26300', build: '26300', arch: '64-bit', displayVersion: '24H2', currentBuild: '26300', ubr: 1 },
    });
    const s = parseSoftwareInventory(dup);
    expect(s!.apps).toHaveLength(1);
    expect(s!.apps[0].version).toBe('1.0'); // keep first
  });

  it('returns null on garbage, arrays, and empty inventories', () => {
    expect(parseSoftwareInventory('not json')).toBeNull();
    expect(parseSoftwareInventory('[1,2]')).toBeNull();
    expect(parseSoftwareInventory(JSON.stringify({ apps: [], os: {} }))).toBeNull();
  });
});

describe('toInstalledPackagesRows', () => {
  it('slugs OS product names predictably', () => {
    expect(osProductSlug('Microsoft Windows 11 Pro')).toBe('windows_11_pro');
    expect(osProductSlug('Microsoft Windows Server 2022 Standard')).toBe('windows_server_2022_standard');
    expect(osProductSlug('Microsoft Windows 10 Pro')).toBe('windows_10_pro');
  });

  it('emits the OS row first, then apps, all tagged ecosystem windows', () => {
    const s = parseSoftwareInventory(
      JSON.stringify({
        apps: [{ name: 'Google Chrome', version: '120.0.6099.109', publisher: 'Google LLC', installDate: '20261101', key: 'g' }],
        os: { caption: 'Microsoft Windows 11 Pro', version: '10.0.26300', build: '26300', arch: '64-bit', displayVersion: '24H2', currentBuild: '26300', ubr: 9457 },
      })!,
    );
    const rows = toInstalledPackagesRows(s!);
    expect(rows).toHaveLength(2);
    expect(rows[0]).toEqual({
      name: 'windows_11_pro',
      version: '10.0.26300',
      ecosystem: 'windows',
      extra: { kind: 'os', build: '26300', displayVersion: '24H2', ubr: '9457', arch: '64-bit' },
    });
    expect(rows[1]).toEqual({
      name: 'Google Chrome',
      version: '120.0.6099.109',
      ecosystem: 'windows',
      extra: { kind: 'app', publisher: 'Google LLC', installDate: '20261101', source: 'registry' },
    });
  });

  it('versionless apps get no version value (undefined)', () => {
    const s = parseSoftwareInventory(
      JSON.stringify({
        apps: [{ name: 'No Version App', version: null, publisher: null, installDate: null, key: 'n' }],
        os: { caption: 'Microsoft Windows 11 Pro', version: '10.0.26300', build: '26300', arch: '64-bit', displayVersion: '24H2', currentBuild: '26300', ubr: 1 },
      })!,
    );
    const rows = toInstalledPackagesRows(s!);
    expect(rows[1].version).toBeUndefined();
  });
});

describe('parseMonitorSnapshot', () => {
  it('parses a full payload with string coercion', () => {
    const stdout = JSON.stringify({
      cpuPercent: 12.3,
      memTotalKB: '16777216',
      memFreeKB: '8388608',
      swapTotalMB: '4096',
      swapUsedMB: '1024',
      uptimeSec: '3600',
      hostname: 'DESKTOP-TEST',
      osCaption: 'Microsoft Windows 11 Pro',
      osVersion: '10.0.26300',
      buildNumber: '26300',
      privilege: 'admin',
      counters: { vEthernet: { rx: '1000', tx: '2000' } },
    });
    const snap = parseMonitorSnapshot(stdout);
    expect(snap.cpuPercent).toBe(12.3);
    expect(snap.memTotalKB).toBe(16777216);
    expect(snap.privilege).toBe('admin');
    expect(snap.counters).toEqual({ vEthernet: { rx: 1000, tx: 2000 } });
  });

  it('handles null cpu/swap (no page file) and missing counters', () => {
    const stdout = JSON.stringify({
      cpuPercent: null,
      memTotalKB: 1024,
      memFreeKB: 512,
      swapTotalMB: null,
      swapUsedMB: null,
      uptimeSec: 10,
      hostname: 'X',
      osCaption: 'Y',
      osVersion: 'Z',
      buildNumber: '1',
      privilege: 'user',
    });
    const snap = parseMonitorSnapshot(stdout);
    expect(snap.cpuPercent).toBeNull();
    expect(snap.swapTotalMB).toBeNull();
    expect(snap.counters).toEqual({});
  });
});

describe('parseInventoryNet / parseInventorySys / mergeInventory', () => {
  const netPayload = {
    networks: [{ name: 'vEthernet (Nat)', ip: '10.36.3.2', prefix: 24, version: 'ipv4', mac: '00155D1A2B3C', status: 'Up' }],
    arp: [{ mac: 'AA:BB:CC:DD:EE:FF', ip: '10.36.3.1', intf: 'vEthernet (Nat)' }],
    ndp: [],
    routes: [{ destination: '0.0.0.0/0', gateway: '10.36.3.1', protocol: 'PersistentStore', status: 'Permanent' }],
  };
  const sysPayload = {
    services: [{ name: 'WinRM', type: 'Auto', status: 'Running', description: 'WinRM service' }],
    filesystems: [{ name: 'System', type: 'NTFS', sizeBytes: '100000', availBytes: '50000', usedBytes: '50000', mountpoint: 'C:' }],
    disks: [{ model: 'Virtual Disk', serial: 'NVME0001', sizeBytes: '68719476736', interfaceType: 'SCSI', partitions: 3 }],
    pendingReboot: { csvm: false, wua: true, fileRename: false, any: true },
    osCaption: 'Microsoft Windows 11 Pro',
    osVersion: '10.0.26300',
    buildNumber: '26300',
    hostname: 'DESKTOP-TEST',
    uptimeSec: 3600,
  };

  it('net tier parses with string coercion', () => {
    const net = parseInventoryNet(JSON.stringify(netPayload));
    expect(net.networks[0].prefix).toBe(24);
    expect(net.routes[0].gateway).toBe('10.36.3.1');
    expect(net.arp).toEqual([{ mac: 'AA:BB:CC:DD:EE:FF', ip: '10.36.3.1', intf: 'vEthernet (Nat)' }]);
  });

  it('sys tier parses with string coercion', () => {
    const sys = parseInventorySys(JSON.stringify(sysPayload));
    expect(sys.filesystems[0].sizeBytes).toBe(100000);
    expect(sys.disks[0].partitions).toBe(3);
    expect(sys.pendingReboot).toEqual({ csvm: false, wua: true, fileRename: false, any: true });
    expect(sys.buildNumber).toBe('26300');
  });

  it('handles ConvertTo-Json single-object collapse (one ARP entry → object, not array)', () => {
    const single = { ...netPayload, arp: { mac: 'AA:BB', ip: '1.2.3.4', intf: 'eth0' } };
    const net = parseInventoryNet(JSON.stringify(single));
    expect(net.arp).toEqual([{ mac: 'AA:BB', ip: '1.2.3.4', intf: 'eth0' }]);
  });

  it('drops neighbors without mac/ip and empty tables stay empty', () => {
    const dirty = { ...netPayload, arp: [{ ip: '1.2.3.4' }, { mac: 'X', ip: '1.2.3.5', intf: 'e' }] };
    const net = parseInventoryNet(JSON.stringify(dirty));
    expect(net.arp).toHaveLength(1);
    expect(net.ndp).toEqual([]);
  });

  it('merge produces the full snapshot', () => {
    const inv = mergeInventory(parseInventoryNet(JSON.stringify(netPayload)), parseInventorySys(JSON.stringify(sysPayload)));
    expect(inv.networks).toHaveLength(1);
    expect(inv.services).toHaveLength(1);
    expect(inv.hostname).toBe('DESKTOP-TEST');
    expect(inv.uptimeSec).toBe(3600);
  });
});

describe('parseWuaSearch', () => {
  it('empty stdout → no updates', () => {
    expect(parseWuaSearch('')).toEqual({ resultCode: 2, updates: [] });
  });

  it('[] → no updates', () => {
    expect(parseWuaSearch('[]')).toEqual({ resultCode: 2, updates: [] });
  });

  it('parses rows and drops entries without Identity', () => {
    const stdout = JSON.stringify([
      { title: 'Update for Windows', kb: '5143579', id: 'aaa-bbb', mb: 12.5, reboot: true, url: 'http://x' },
      { title: 'No identity', kb: '', id: '', mb: null, reboot: false, url: null },
    ]);
    const r = parseWuaSearch(stdout);
    expect(r.updates).toHaveLength(1);
    expect(r.updates[0]).toEqual({ title: 'Update for Windows', kb: '5143579', id: 'aaa-bbb', mb: 12.5, reboot: true, url: 'http://x' });
  });

  it('handles ConvertTo-Json single-row collapse', () => {
    const stdout = JSON.stringify({ title: 'Solo', kb: '1', id: 'x1', mb: null, reboot: false, url: null });
    expect(parseWuaSearch(stdout).updates).toHaveLength(1);
  });
});

describe('parseWuaInstall', () => {
  it('parses the install result envelope', () => {
    const stdout = JSON.stringify({ installResult: 2, rebootRequired: true, matched: 2, perUpdate: [2, 2] });
    expect(parseWuaInstall(stdout)).toEqual({ installResult: 2, rebootRequired: true, matched: 2, perUpdate: [2, 2] });
  });
});