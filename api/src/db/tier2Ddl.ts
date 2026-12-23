/**
 * Flow-tier DDL — the sFlow/NetFlow high-volume time-series tables
 * (flow_micro / flow_agg_5m / flow_agg_1h). Raw DDL only: deliberately NOT
 * declared in db/schema.ts because drizzle-kit cannot express RANGE
 * partitioning. Extracted verbatim from db.ts (2026-12, telemetry split)
 * so BOTH bootstraps execute the identical statements:
 *   - initDbSteps()     -> core pool (single-instance mode; post-split the
 *                         core keeps its historical flow tables as shells)
 *   - initDbTelemetry() -> tier-2 pool (split mode: new data lands here)
 * Every statement is idempotent (IF NOT EXISTS / ALTER guards). Partition
 * creation/dropping stays in workers/flows.ts (ensureFlowPartitions).
 * Edit HERE — not in db.ts — or the two bootstraps drift apart.
 */
export const FLOW_TIER_DDL: readonly string[] = [
  // ── Flow data (sFlow/NetFlow collector feature) ────────────────────────────
  // Deliberate exception to the repo's TEXT-timestamp convention: this is true
  // high-volume time-series data, so it uses real timestamptz columns, weekly
  // RANGE partitions and BRIN indexes. Retention = instant DROP PARTITION
  // (no multi-GB cutoff DELETE / VACUUM pressure). Managed entirely by raw DDL
  // here — NOT in db/schema.ts — because drizzle-kit push cannot express
  // partitioning and would otherwise create plain tables on fresh setups.
  // workers/flows.ts owns partition creation/dropping (ensureFlowPartitions).
  `
    CREATE TABLE IF NOT EXISTS flow_micro (
      ts TIMESTAMPTZ NOT NULL,
      "collectorId" TEXT NOT NULL,
      "srcIp" INET NOT NULL,
      "dstIp" INET NOT NULL,
      proto SMALLINT NOT NULL DEFAULT 0,
      bytes BIGINT NOT NULL DEFAULT 0,
      packets BIGINT NOT NULL DEFAULT 0,
      "sampleCount" INTEGER NOT NULL DEFAULT 1,
      "sampleRate" INTEGER NOT NULL DEFAULT 1,
      PRIMARY KEY (ts, "srcIp", "dstIp", proto, "collectorId")
    ) PARTITION BY RANGE (ts)`,
  // L4 ports — added after the table went live. Deliberately NOT part of the
  // PK: changing a partitioned table's PK would require recreating every
  // existing partition (data loss). Consequence: two tuples with the same
  // window/collector/IP-pair/proto but DIFFERENT ports merge into one row and
  // keep the first-seen ports — port statistics are therefore approximate for
  // co-occurring ports on the same IP pair within a 5 s collector window.
  // Ports are INTEGER, not SMALLINT — L4 ports go up to 65535 (smallint max is 32767).
  `ALTER TABLE flow_micro ADD COLUMN IF NOT EXISTS "srcPort" INTEGER NOT NULL DEFAULT 0`,
  `ALTER TABLE flow_micro ADD COLUMN IF NOT EXISTS "dstPort" INTEGER NOT NULL DEFAULT 0`,
  `ALTER TABLE flow_micro ALTER COLUMN "srcPort" TYPE INTEGER`,
  `ALTER TABLE flow_micro ALTER COLUMN "dstPort" TYPE INTEGER`,
  // Exporter identity (multi-exporter dedup, added after the table went live):
  // agentIp = the exporter whose counters were kept for this tuple — when several
  // devices on the path export the SAME flow, every one sees ~100% of its packets,
  // so summing all exporters would overcount ×N. The collector plugin dedups per
  // window (best observation = highest estimated bytes) and reports agentCount =
  // how many distinct exporters saw the tuple (>1 = deduped). NULL/0 on rows from
  // older collector versions that predate exporter tracking.
  `ALTER TABLE flow_micro ADD COLUMN IF NOT EXISTS "agentIp" TEXT`,
  `ALTER TABLE flow_micro ADD COLUMN IF NOT EXISTS "agentCount" INTEGER NOT NULL DEFAULT 0`,
  `
    CREATE TABLE IF NOT EXISTS flow_agg_5m (
      bucket TIMESTAMPTZ NOT NULL,
      "srcIp" INET NOT NULL,
      "dstIp" INET NOT NULL,
      proto SMALLINT NOT NULL DEFAULT 0,
      bytes BIGINT NOT NULL DEFAULT 0,
      packets BIGINT NOT NULL DEFAULT 0,
      "estBytes" BIGINT NOT NULL DEFAULT 0,
      "srcDeviceId" TEXT,
      "dstDeviceId" TEXT,
      "srcClass" TEXT NOT NULL DEFAULT 'unknown',
      "dstClass" TEXT NOT NULL DEFAULT 'unknown',
      PRIMARY KEY (bucket, "srcIp", "dstIp", proto)
    ) PARTITION BY RANGE (bucket)`,
  // Network context + representative L4 ports — added after the table went
  // live (ADD COLUMN only; PKs of partitioned tables cannot change without
  // recreating partitions). Ports are ATTRIBUTES, not key columns: they do
  // not multiply tuple cardinality. "Representative" = MAX() over the window
  // (see workers/flows.ts) — accurate for destination ports in the common
  // case; source ports of long-lived pairs with many ephemeral connections
  // collapse to one value per tuple.
  `ALTER TABLE flow_agg_5m ADD COLUMN IF NOT EXISTS "srcPort" INTEGER NOT NULL DEFAULT 0`,
  `ALTER TABLE flow_agg_5m ADD COLUMN IF NOT EXISTS "dstPort" INTEGER NOT NULL DEFAULT 0`,
  `ALTER TABLE flow_agg_5m ALTER COLUMN "srcPort" TYPE INTEGER`,
  `ALTER TABLE flow_agg_5m ALTER COLUMN "dstPort" TYPE INTEGER`,
  `ALTER TABLE flow_agg_5m ADD COLUMN IF NOT EXISTS "srcNetworkName" TEXT`,
  `ALTER TABLE flow_agg_5m ADD COLUMN IF NOT EXISTS "dstNetworkName" TEXT`,
  `ALTER TABLE flow_agg_5m ADD COLUMN IF NOT EXISTS "srcVlanId" INTEGER`,
  `ALTER TABLE flow_agg_5m ADD COLUMN IF NOT EXISTS "dstVlanId" INTEGER`,
  // Per-endpoint hostnames from the live hosts inventory — identifies WHICH
  // host on a device an IP belongs to (container/VM name, DHCP lease), not
  // just which device. Filled at rollup time + backfilled for history.
  `ALTER TABLE flow_agg_5m ADD COLUMN IF NOT EXISTS "srcHostname" TEXT`,
  `ALTER TABLE flow_agg_5m ADD COLUMN IF NOT EXISTS "dstHostname" TEXT`,
  // Where a stored hostname came from: 'inventory' (hosts table — authoritative,
  // local) or 'reverse-dns' (PTR lookup via the configured resolver). NULL when
  // no name is known. Lets the UI tell its own names apart from external PTR
  // records (workers/flows.ts rollup + workers/reverseDns.ts backfill).
  `ALTER TABLE flow_agg_5m ADD COLUMN IF NOT EXISTS "srcHostnameSource" TEXT`,
  `ALTER TABLE flow_agg_5m ADD COLUMN IF NOT EXISTS "dstHostnameSource" TEXT`,
  // Exporter identity carried through from flow_micro (see the flow_micro
  // comment): which exporter's counters were kept + how many exporters saw it.
  `ALTER TABLE flow_agg_5m ADD COLUMN IF NOT EXISTS "agentIp" TEXT`,
  `ALTER TABLE flow_agg_5m ADD COLUMN IF NOT EXISTS "agentCount" INTEGER NOT NULL DEFAULT 0`,
  // Stored GeoIP country (ISO-3166 alpha-2) per endpoint — filled at rollup
  // time from the active database + backfilled for history by the geoip
  // worker. STORED (not looked up per request) so /flows/internet can do a
  // cheap GROUP BY "dstCountryCode" country aggregation over large windows,
  // and top-talkers enrichment stays O(1) per row instead of one lookup each.
  `ALTER TABLE flow_agg_5m ADD COLUMN IF NOT EXISTS "srcCountryCode" TEXT`,
  `ALTER TABLE flow_agg_5m ADD COLUMN IF NOT EXISTS "dstCountryCode" TEXT`,
  // Partial indexes over the STILL-UNFILLED external rows — let the geoip
  // worker's backfill discover pending work with an index-only scan instead of
  // a windowed BRIN query (BRIN summaries go stale for in-place UPDATEs, so a
  // `bucket >= …` scan would intermittently miss already-updated pages). The
  // indexes shrink to zero as rows get filled and stay tiny at steady state.
  `CREATE INDEX IF NOT EXISTS idx_flow_agg_5m_src_geo_pending ON flow_agg_5m ("srcIp") WHERE "srcClass" = 'internet' AND "srcCountryCode" IS NULL`,
  `CREATE INDEX IF NOT EXISTS idx_flow_agg_5m_dst_geo_pending ON flow_agg_5m ("dstIp") WHERE "dstClass" = 'internet' AND "dstCountryCode" IS NULL`,
  // Same idea for INTERNAL rows still missing their stored country (site-country /
  // localTrafficCountry attribution) — backfillInternalCountries() in workers/flows.ts
  // discovers pending work with an index-only scan; these shrink to zero as it fills.
  `CREATE INDEX IF NOT EXISTS idx_flow_agg_5m_src_internal_country_pending ON flow_agg_5m ("srcIp") WHERE "srcClass" = 'internal' AND "srcCountryCode" IS NULL`,
  `CREATE INDEX IF NOT EXISTS idx_flow_agg_5m_dst_internal_country_pending ON flow_agg_5m ("dstIp") WHERE "dstClass" = 'internal' AND "dstCountryCode" IS NULL`,
  // Partial indexes over the STILL-UNNAMED external rows — let the rDNS
  // backfill worker (workers/reverseDns.ts) discover pending PTR work with an
  // index-only scan in 'external' mode (the default). Like the geoip pending
  // indexes they shrink to zero as rows get filled and stay tiny at steady
  // state. (internal/all modes fall back to a windowed BRIN scan instead.)
  `CREATE INDEX IF NOT EXISTS idx_flow_agg_5m_src_rdns_pending ON flow_agg_5m ("srcIp") WHERE "srcClass" = 'internet' AND "srcHostname" IS NULL`,
  `CREATE INDEX IF NOT EXISTS idx_flow_agg_5m_dst_rdns_pending ON flow_agg_5m ("dstIp") WHERE "dstClass" = 'internet' AND "dstHostname" IS NULL`,
  `CREATE INDEX IF NOT EXISTS brin_flow_agg_5m_bucket ON flow_agg_5m USING BRIN (bucket)`,
  `CREATE INDEX IF NOT EXISTS idx_flow_agg_5m_src_device ON flow_agg_5m ("srcDeviceId")`,
  `CREATE INDEX IF NOT EXISTS idx_flow_agg_5m_dst_device ON flow_agg_5m ("dstDeviceId")`,
  // Per-IP lookup for GET /v1/flows/ip-history: ("srcIp" = $x OR "dstIp" = $x)
  // over a bucket range. The IP column leads so the equality is an index probe
  // and bucket follows to serve the range + ORDER BY bucket DESC; without these
  // an IP search seq-scans the whole time range (only BRIN-on-bucket + device
  // btrees exist otherwise).
  `CREATE INDEX IF NOT EXISTS idx_flow_agg_5m_src_ip_bucket ON flow_agg_5m ("srcIp", bucket)`,
  `CREATE INDEX IF NOT EXISTS idx_flow_agg_5m_dst_ip_bucket ON flow_agg_5m ("dstIp", bucket)`,
  // Hourly aggregates rolled from the 5-minute tier; longest retention.
  `
    CREATE TABLE IF NOT EXISTS flow_agg_1h (
      bucket TIMESTAMPTZ NOT NULL,
      "srcIp" INET NOT NULL,
      "dstIp" INET NOT NULL,
      proto SMALLINT NOT NULL DEFAULT 0,
      bytes BIGINT NOT NULL DEFAULT 0,
      packets BIGINT NOT NULL DEFAULT 0,
      "estBytes" BIGINT NOT NULL DEFAULT 0,
      "srcDeviceId" TEXT,
      "dstDeviceId" TEXT,
      "srcClass" TEXT NOT NULL DEFAULT 'unknown',
      "dstClass" TEXT NOT NULL DEFAULT 'unknown',
      PRIMARY KEY (bucket, "srcIp", "dstIp", proto)
    ) PARTITION BY RANGE (bucket)`,
  // Representative L4 ports on the hourly tier (MAX over the hour — see the
  // 5m comment for why these are attributes, not key columns).
  `ALTER TABLE flow_agg_1h ADD COLUMN IF NOT EXISTS "srcPort" INTEGER NOT NULL DEFAULT 0`,
  `ALTER TABLE flow_agg_1h ADD COLUMN IF NOT EXISTS "dstPort" INTEGER NOT NULL DEFAULT 0`,
  `ALTER TABLE flow_agg_1h ALTER COLUMN "srcPort" TYPE INTEGER`,
  `ALTER TABLE flow_agg_1h ALTER COLUMN "dstPort" TYPE INTEGER`,
  `ALTER TABLE flow_agg_1h ADD COLUMN IF NOT EXISTS "srcNetworkName" TEXT`,
  `ALTER TABLE flow_agg_1h ADD COLUMN IF NOT EXISTS "dstNetworkName" TEXT`,
  `ALTER TABLE flow_agg_1h ADD COLUMN IF NOT EXISTS "srcVlanId" INTEGER`,
  `ALTER TABLE flow_agg_1h ADD COLUMN IF NOT EXISTS "dstVlanId" INTEGER`,
  // Per-endpoint hostnames (see the flow_agg_5m comment above).
  `ALTER TABLE flow_agg_1h ADD COLUMN IF NOT EXISTS "srcHostname" TEXT`,
  `ALTER TABLE flow_agg_1h ADD COLUMN IF NOT EXISTS "dstHostname" TEXT`,
  // Hostname attribution carried through from the 5-minute tier (see there).
  `ALTER TABLE flow_agg_1h ADD COLUMN IF NOT EXISTS "srcHostnameSource" TEXT`,
  `ALTER TABLE flow_agg_1h ADD COLUMN IF NOT EXISTS "dstHostnameSource" TEXT`,
  // Exporter identity carried through from the 5-minute tier (see there).
  `ALTER TABLE flow_agg_1h ADD COLUMN IF NOT EXISTS "agentIp" TEXT`,
  `ALTER TABLE flow_agg_1h ADD COLUMN IF NOT EXISTS "agentCount" INTEGER NOT NULL DEFAULT 0`,
  // Stored GeoIP country (see the flow_agg_5m comment) — carried through by
  // the hourly rollup so long-term windows aggregate without lookups.
  `ALTER TABLE flow_agg_1h ADD COLUMN IF NOT EXISTS "srcCountryCode" TEXT`,
  `ALTER TABLE flow_agg_1h ADD COLUMN IF NOT EXISTS "dstCountryCode" TEXT`,
  // Pending-geo partial indexes (see the flow_agg_5m comment).
  `CREATE INDEX IF NOT EXISTS idx_flow_agg_1h_src_geo_pending ON flow_agg_1h ("srcIp") WHERE "srcClass" = 'internet' AND "srcCountryCode" IS NULL`,
  `CREATE INDEX IF NOT EXISTS idx_flow_agg_1h_dst_geo_pending ON flow_agg_1h ("dstIp") WHERE "dstClass" = 'internet' AND "dstCountryCode" IS NULL`,
  // Same idea for INTERNAL rows still missing their stored country (site-country /
  // localTrafficCountry attribution) — see the 5m pair above.
  `CREATE INDEX IF NOT EXISTS idx_flow_agg_1h_src_internal_country_pending ON flow_agg_1h ("srcIp") WHERE "srcClass" = 'internal' AND "srcCountryCode" IS NULL`,
  `CREATE INDEX IF NOT EXISTS idx_flow_agg_1h_dst_internal_country_pending ON flow_agg_1h ("dstIp") WHERE "dstClass" = 'internal' AND "dstCountryCode" IS NULL`,
  // Pending-rDNS partial indexes (see the flow_agg_5m comment).
  `CREATE INDEX IF NOT EXISTS idx_flow_agg_1h_src_rdns_pending ON flow_agg_1h ("srcIp") WHERE "srcClass" = 'internet' AND "srcHostname" IS NULL`,
  `CREATE INDEX IF NOT EXISTS idx_flow_agg_1h_dst_rdns_pending ON flow_agg_1h ("dstIp") WHERE "dstClass" = 'internet' AND "dstHostname" IS NULL`,
  `CREATE INDEX IF NOT EXISTS brin_flow_agg_1h_bucket ON flow_agg_1h USING BRIN (bucket)`,
  `CREATE INDEX IF NOT EXISTS idx_flow_agg_1h_src_device ON flow_agg_1h ("srcDeviceId")`,
  `CREATE INDEX IF NOT EXISTS idx_flow_agg_1h_dst_device ON flow_agg_1h ("dstDeviceId")`,
  // Per-IP lookup mirror of the 5m tier (see above) — the hourly tier serves
  // windows beyond 31 days, where the 5m partitions no longer exist.
  `CREATE INDEX IF NOT EXISTS idx_flow_agg_1h_src_ip_bucket ON flow_agg_1h ("srcIp", bucket)`,
  `CREATE INDEX IF NOT EXISTS idx_flow_agg_1h_dst_ip_bucket ON flow_agg_1h ("dstIp", bucket)`,
];
