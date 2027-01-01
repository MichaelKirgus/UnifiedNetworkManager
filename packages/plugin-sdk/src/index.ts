/**
 * @unm/plugin-sdk — shared SDK for UnifiedNetworkManager plugins.
 *
 * Single entry point: contract types + runtime helpers. See docs/PLUGIN-DEVELOPMENT.md
 * for the full developer guide and plugins/_template for a copy-paste starting point.
 */

export * from './types';
export { resolvePluginIdentity, DEFAULT_PLUGIN_PORT } from './identity';
export type { PluginIdentity, PluginIdentityInput } from './identity';
export type { WorkloadAccessDescriptor, WorkloadResolveRequestBody, WorkloadResolveResult, WorkloadExecRequestBody, WorkloadExecResult, WorkloadLogsRequestBody, WorkloadLogsResult, WorkloadFilesRequestBody, WorkloadFilesResult } from './workload';
export { parseDockerInspect, capOutput } from './workload';
// Container-row contract (webapp containers[]/images[] metrics) + compose-project
// grouping helpers, shared by plugins/docker and plugins/generic-ssh. See containerRows.ts.
export { COMPOSE_PROJECT_LABEL, containerName, stateOf, cleanStartedAt, startedAtOf, engineApiNetDetail, inspectNetDetail, volumeMounts, serviceDetail, aggregateState, dedupePortMappings, dedupeVolumes, buildContainerRows, summarizeComposeProjects } from './containerRows';
export type { DockerPort, DockerNetworkEntry, DockerNetworkSettings, DockerMount, DockerContainerRaw, DockerImageRaw, ContainerVolume, PortMapping, ContainerServiceDetail, ContainerRow, UnmContainerRow, ImageRow, UnmImageRow, ComposeProjectEntry, ComposeProjectSummary, ContainerNetDetail, ContainerNetDetailResolver, ContainerRowsOptions } from './containerRows';
export { createPluginServer, buildDiscoverPayload, requirePluginKey, stateHandler, probeHandler, filesystemHandler, quickActionHandler, configActionHandler, ConfigActionSoftError } from './server';
export type { TlsEnrollHandle } from './server';
export type { PluginServerOptions, PluginServer, DiscoveryExtras } from './server';
// POST /config action-route factory shared by the device plugins (additive —
// quickActionHandler & friends untouched). See server.ts.
export type { ConfigActionHandlerOptions, ConfigActionRequestInfo, ConfigActionAddressGuard, ConfigActionErrorLogInfo, ConfigActionErrorLogEntry, ConfigActionResultInfo } from './server';
// Push-based self-registration with the UNM API (POST /plugin/register) — the
// primary discovery mechanism; no pre-configured endpoint list needed. See register.ts.
export { startRegistration, registerWithApi } from './register';
export type { RegisterOptions } from './register';
export { readSettings, readGlobalSettings, clampInt, hostFromAddress, pickString, pickNumber, pickBool, normalizeMac, resolveUserPass } from './settings';
export type { UserPassCreds, ResolveUserPassResult } from './settings';
// IP address math — the ONE place that parses IPv4/IPv6 literals and does CIDR
// containment / network-address / scope (loopback, link-local, private,
// multicast, public) classification. Pure + browser-safe; the webapp keeps a
// documented mirror at webapp/src/utils/ip.ts. See ip.ts.
export { stripZoneId, ipFamily, ipv4ToInt, ipv4FromInt, ipv6ToWords, ipv6FromWords, ipv6ToBigInt, ipv6FromBigInt, splitCidr, ipInCidr, cidrsOverlap, v4PrefixMatch, v6PrefixMatch, ipToWords, wordsContain, subnetOf, isPrivateIpv4, isLoopbackIpv4, isLinkLocalIpv4, isMulticastIpv4, isReservedIpv4, isUlaIpv6, isLoopbackIpv6, isLinkLocalIpv6, isMulticastIpv6, isDocumentationIpv6, isPublicIpv4, isPublicIpv6, ipScope, nextFreeAddressInCidr } from './ip';
export type { IpScope } from './ip';
// Outbound device-HTTP shared layer (endpoint resolution + TLS/error primitives). See http.ts.
export { withPort, resolveEndpointCandidates, toWsUrl, buildWebUiUrl, insecureHttpsAgent, isNetworkLevelError, isTransientTransportError, basicAuthHeader } from './http';
export type { DeviceApiResult, EndpointTransport, EndpointPorts, EndpointOptions, WebUiUrlOptions } from './http';
export { suggestPortLayout, portNumberFromKey } from './portLayout';
export { INVENTORY_INTERVAL_MS, errorDescriptor, modelFirmwareDescriptors, gaugeMetric, textMetric, tableMetric } from './metrics';
export { validateInput, isValidInput, createRegistry, DESTRUCTIVE_ID_PATTERN, isDestructiveActionId, validatePermissionDeclarations } from './actions';
export type { ValidationIssue, ActionDescriptor, ActionRegistry, RegistryOptions } from './actions';
export { PlanningError, STEP_TOKEN_PATTERN, shiftStepTokens, finalizePlan, SYSTEM_STEP_WAIT, SYSTEM_STEP_INVENTORY_REFRESH, isSystemStepAction, appendSettleAndRefresh } from './planning';
// Canonical fleet intents (cross-vendor network rollout contract). See intents.ts.
export { INTENT_NETWORK_CREATE, INTENT_NETWORK_DELETE, INTENT_DNS_SET, INTENT_DNS_DELETE, INTENT_DNS_RENAME, INTENT_DNSZONE_RECORD_ADD, INTENT_DNSZONE_RECORD_UPDATE, INTENT_DNSZONE_RECORD_DELETE, INTENT_CONTAINERS_IMAGE_SET, INTENT_FIREWALL_RULE_ADD, INTENT_FIREWALL_RULE_UPDATE, INTENT_FIREWALL_RULE_TOGGLE, INTENT_FIREWALL_RULE_DELETE, INTENT_FIREWALL_APPLY, INTENT_REVERSEPROXY_HOST_ADD, INTENT_REVERSEPROXY_HOST_UPDATE, INTENT_REVERSEPROXY_HOST_TOGGLE, INTENT_REVERSEPROXY_HOST_DELETE, CANONICAL_INTENTS, isCanonicalIntent, NETWORK_CREATE_SCHEMA, NETWORK_DELETE_SCHEMA, DNS_SET_SCHEMA, DNS_DELETE_SCHEMA, DNS_RENAME_SCHEMA, DNSZONE_RECORD_ADD_SCHEMA, DNSZONE_RECORD_UPDATE_SCHEMA, DNSZONE_RECORD_DELETE_SCHEMA, CONTAINER_IMAGE_SET_SCHEMA, FIREWALL_RULE_ADD_SCHEMA, FIREWALL_RULE_UPDATE_SCHEMA, FIREWALL_RULE_TOGGLE_SCHEMA, FIREWALL_RULE_DELETE_SCHEMA, FIREWALL_APPLY_SCHEMA, REVERSEPROXY_HOST_ADD_SCHEMA, REVERSEPROXY_HOST_UPDATE_SCHEMA, REVERSEPROXY_HOST_TOGGLE_SCHEMA, REVERSEPROXY_HOST_DELETE_SCHEMA, CANONICAL_INTENT_SCHEMAS } from './intents';
// LLM gateway canonical intents (LiteLLM plugin, phase 1). See intents.ts.
export { INTENT_LLM_DEPLOYMENT_TOGGLE, INTENT_LLM_TEST_CONNECTION, LLM_DEPLOYMENT_TOGGLE_SCHEMA, LLM_TEST_CONNECTION_SCHEMA } from './intents';
export type { PreflightConfidence, PreflightValue, PreflightResult, PreflightRequest, PreflightPort, PreflightInterfaceOption, PreflightCapabilities } from './intents';
// L2 topology abstraction (interface layering: ports → bundles/bridges). See intents.ts.
export { INTENT_L2_TOPOLOGY_READ, suggestL2AttachPoint, suggestL2VlanPorts, portTrunkStatus } from './intents';
export type { L2PhysicalPort, L2Bridge, L2Bundle, L2Topology } from './intents';
// Device support metadata + effective-capability evaluation (license/help/docs,
// supported-device matrix with feature/slot/firmware gating). See deviceSupport.ts.
export { DETECTED_FEATURES_METRIC_KEY, matchSupportProfile, describeProfile, evaluateDeviceSupport } from './deviceSupport';
export type { PluginLicense, SupportCondition, SupportCapabilityGrant, SupportIntentGrant, DeviceSupportProfile, DeviceSupport, CapabilityEvaluation, DeviceSupportContext, DeviceSupportEvaluation } from './deviceSupport';
export { pollUntil, stateEquals } from './verification';
export type { PollUntilOptions, PollUntilResult } from './verification';
export type { FinalizePlanOptions } from './planning';
export { CounterTracker } from './rates';
export type { CounterTrackerOptions } from './rates';
export { TtlCache } from './ttlCache';
export type { TtlCacheOptions } from './ttlCache';
export { createApiClient, isNotFound, webFetchViaApi } from './apiClient';
export type { ApiClientOptions, WebFetchViaApiOptions, WebFetchViaApiResult } from './apiClient';
// Central file repository client (capability 'fileRepo'): the ONE implementation of
// the API's /plugin/files/* contract — list/get/upload/remove/recordUse. See fileRepo.ts.
export { createFileRepoClient, FILE_REPO_PROVIDER_INPUT, RETENTION_POLICY_INPUT } from './fileRepo';
export type { FileRepoEntry, FileRepoClient, FileRepoClientOptions } from './fileRepo';
// Shared config-backup naming convention (all vendors store backups in the same
// <device>__config-backup-<UTC-timestamp>.<ext> pattern). See configBackup.ts.
export { configBackupFileName, sanitizeBackupDevicePart, backupTimestamp } from './configBackup';
export type { ConfigBackupNameOptions } from './configBackup';
export { createPluginLogger, warnOnce, LOG_LEVELS } from './logging';
export type { PluginLogger, PluginLoggerOptions, PluginLogEntry, LogLevel, LogCallOptions } from './logging';
export { createNotifier, NOTIFICATION_SEVERITIES } from './notifications';
export type { PluginNotifier, NotifierOptions, PluginNotification, NotificationSeverity } from './notifications';
export { createSelfMetrics } from './selfMetrics';
export type { PluginSelfMetrics, SelfMetricsOptions, SelfMetricsLoggerLike } from './selfMetrics';
// Device clock / timezone contract for the Time page (see deviceTime.ts).
export { parseDeviceTimeToEpochMs, buildDeviceTimeInfo, ianaZoneToOffsetMinutes, parseLooseDeviceDatetime, tzAbbrToOffsetMinutes, TZ_ABBR_OFFSET_MINUTES } from './deviceTime';
export type { DeviceTimeInfo, LooseDeviceDatetime } from './deviceTime';
// NTP/SNTP client (RFC 1305/4330) — query a device's time service for the
// instant it serves. See ntp.ts.
export { queryNtp } from './ntp';
export type { NtpQueryResult } from './ntp';
// Update gathering (capability 'updates'): row contract + version comparison +
// SSH package-manager adapters. See updates.ts.
export { compareVersions, isUpdateAvailable, firmwareRow, extractMajorMinor, latestCatalogLine, catalogFirmwareRow, PACKAGE_MANAGER_ADAPTERS, detectPackageManager, readOsReleaseIds, listUpgradablePackages, listInstalledPackages, readAlpineRelease, runPackageUpgrade, runPackageUpgradeList, holdPackages, unholdPackages, listHeldPackages, runForceFullUpgrade, packageRequiresReboot, buildDetachedUpgradeScript, buildUpgradeStatusScript, parseDetachedUpgradeStatus, UPGRADE_DONE_MARKER, DETACHED_ALREADY_RUNNING_EXIT } from './updates';
export type { InstalledPackage, InstalledPackagesResult } from './updates';
export type { UpdateKind, UpdateRow, UpdateExecBackend, UpgradablePackage, PmAdapter, SshUpdatesOptions, PackageUpgradeResult, DetachedUpgradeStatus } from './updates';
// Container BOM probe (installedPackages with component='container'): shared
// in-container shell script + line-protocol parser. See bom.ts.
export { BOM_PROBE_SCRIPT, bomExecCommand, parseBomOutput } from './bom';
export type { BomPackage, BomProbeResult } from './bom';
// Security checks (capability 'securityChecks'): row contract for the cross-device
// Security page. See security.ts.
export type { SecurityCheckKind, SecurityCheckRow } from './security';
// Security checks (capability 'securityChecks'): shared TOFU file-integrity,
// auth-failure classification, account-hygiene and best-effort wiring primitives
// extracted from the generic-ssh/openwrt plugins. See securityChecks.ts.
export {
  FILE_INTEGRITY_NAMESPACE,
  AUTH_FAILURE_LINE_RE,
  ACCOUNT_HYGIENE_PROBE,
  checkFiles,
  extractMarkedSection,
  topAuthSources,
  classifyAuthFailures,
  buildAuthFailureRow,
  accountHygieneRows,
  collectAccountHygiene,
  parseSecurityChecksSettings,
  securityChecksWiring,
} from './securityChecks';
export type {
  SecurityChecksExecFn,
  AuthSourceCount,
  AuthFailureThresholds,
  AuthFailureStatus,
  AuthFailureRowOptions,
  SecurityChecksSettings,
  SecurityChecksWiringOptions,
} from './securityChecks';
// DHCP inventory (generic `dhcpNetworks[]` / `dhcpReservations[]` metrics):
// row contract for the cross-device DHCP page. See dhcp.ts.
export type { DhcpNetworkRow, DhcpReservationRow } from './dhcp';
// GPU detection + live metrics (generic `gpus[]` metric): PCI enumeration over
// sysfs + nvidia-smi / rocm-smi parsers — vendor-neutral (NVIDIA/AMD/Intel). See gpu.ts.
export { collectGpuRows, buildGpuProbeScript, parsePciGpuSection, parseNvidiaSmiSection, normalizeNvidiaSlot, detectGpuVendor, gpuNameFromPci } from './gpu';
export type { GpuRow, GpuExecBackend, PciGpuEntry } from './gpu';
// Rotation-aware plain log file tailing — shared core for any plugin with a
// shell-exec primitive (config grammar, rotation decision table, host read
// script + sectioned output codec, line heuristics, security-events push). See fileTail.ts.
export { FILE_TAIL_STATE_NAMESPACE, FILE_TAIL_MAX_FILES_PER_BEAT, FILE_TAIL_MAX_BYTES_PER_FILE, FILE_TAIL_DEFAULT_BASELINE_LINES, FILE_TAIL_DEFAULT_INTERVAL_MS, FILE_TAIL_BASELINE_BYTES, FILE_TAIL_MARKER_OFFSET, FILE_TAIL_MARKER_STAT, FILE_TAIL_MARKER_FILE, FILE_TAIL_MARKER_DATA_BEGIN, FILE_TAIL_MARKER_DATA_END, parseLogSources, decideFileTailActions, decodeBase64Block, buildFileTailReadScript, parseFileTailOutput, parseHostZuluOffset, parseLogLineTimestampMs, detectLogLevel, fileTailVendorEventId, buildFileTailRows, logSourcePatternToRegex, matchLogSource, collectAndPushFileTailLines } from './fileTail';
export type { LogLineLevel, LogSourceSpec, FileTailCursor, FileTailStat, FileTailPlan, FileTailDecision, FileTailReadOptions, FileTailSection, ParsedFileTailRead, FileTailEventRow, BuildFileTailRowsArgs, BuildFileTailRowsResult, FileTailExecResult, FileTailExec, FileTailCollectOptions } from './fileTail';
// Generic plugin state store — persistent opaque JSON blobs in the UNM database
// across polls/restarts (baselines, counters, TOFU fingerprints). See stateStore.ts.
export { createPluginStateStore } from './stateStore';

// Automation template advertisement (see automations.ts).
export type { AutomationTemplate } from './automations';
export type { PluginStateStore, PluginStateEntry, PluginStateRow, PluginStateStoreOptions } from './stateStore';
// Pure SSH helpers (credential resolution, privilege wrapping, fingerprint + PEM
// normalization). No ssh2 dependency, so the root entry loads without the optional
// ssh2/ws peers. The ssh2-dependent client/pool lives at '@unm/plugin-sdk/ssh'.
export { resolveSshCredentials, resolveSlotFields, resolveRootSlotCredentials, wrapSudo, probePrivilege, shQuote, normalizeFingerprint, fingerprintMatches, computeFingerprint, normalizePrivateKey } from './sshPrimitives';
export { SshError, SshAuthError, SshHostKeyError, SshTimeoutError } from './sshPrimitives';
export type { SshCredentials, ExecResult, SshFingerprint, SudoExecBackend, PrivilegeMode, PrivilegeProbe, ResolveSshOptions } from './sshPrimitives';
// Certificate collection + chain validation for the Certificates page. See certificates.ts.
export { parseCertificate, validateChain, probeTlsEndpoint, probeSshHostKey, collectDeviceCertificates, collectCertificatesForBaseUrl, parseProbeTarget } from './certificates';
export type { CertificateInfo, RawCertificate, CertificateRow, TlsProbeOptions, TlsProbeResult, SshProbeOptions, SshProbeResult, DeviceCertOptions, ChainValidation } from './certificates';
// Service-inventory contract for the Services page (see services.ts).
export { SERVICE_STATUSES } from './services';
export type { ServiceType, ServiceStatus, ServiceRow } from './services';
// Certificate/host-key PINNING — refuse connections whose key differs from UNM's inventory. See pinning.ts.
export { pinningContextFromRequest, knownFingerprint, verifyTlsFingerprint, verifyEndpointForRequest, endpointUsesTls, createPinningGuard, rememberPinningContext, currentPinningContextFor, dynamicSshHostVerifier, makeSshHostVerifier, resolveSshPinnedFingerprint, normalizeCertFingerprint, certFingerprintMatches, endpointKey, recordObservedFingerprint, observedFingerprintFor, sshPinningErrorMessage, CertificatePinningError, resolveHttpsPort, resolveHttpPort, resolveSshPort } from './pinning';
export type { PinningMode, KnownCertificate, PinningContext, TlsPreflightOptions, TlsPreflightResult, EndpointCheckOptions, PinningGuard, PinningGuardOptions, PinningPorts } from './pinning';
// mTLS (Stage 1): minimal RFC 8555 ACME client for UNM's step-ca + the
// enrollment/cert-lifecycle helper. See acmeClient.ts / tlsIdentity.ts.
export { AcmeClient, AcmeError, buildCsr, derToRawSig, jwkThumbprint } from './acmeClient';
export type { AcmeDirectory, AcmeChallenge, AcmeAuthorization, AcmeOrder, AcmeClientOptions } from './acmeClient';
export { ensureTlsIdentity, scheduleTlsRenewal, describeTlsCert, describeLeaf } from './tlsIdentity';
export type { TlsIdentity, TlsIdentityOptions, TlsCertInfo } from './tlsIdentity';
// Client-only mTLS enrollment (services that present a leaf but never serve TLS). See clientMtls.ts.
export { startClientMtls } from './clientMtls';
export type { ClientMtlsHandle, ClientMtlsOptions } from './clientMtls';
// Vendor-neutral firewall alias resolution: expand alias/address-list refs in
// rule fields to their concrete members (case-insensitive, cycle/depth-capped).
// Shared by the firewall plugins so every vendor resolves aliases the same way. See firewallAliases.ts.
export * from './firewallAliases';
// Device-originated network diagnostics (capability 'diagnostics'): request/
// result contracts, default hard limits, the shared request validator + ping
// parser, and the /discover descriptor shape. See diagnostics.ts.
export { DEFAULT_DIAGNOSTIC_LIMITS, validateDiagnosticsRequest, parsePingOutput } from './diagnostics';
export type {
  DiagnosticsTestType,
  DiagnosticsPingParams,
  DiagnosticsPortCheckParams,
  DiagnosticsTracerouteParams,
  DiagnosticsDnsCheckParams,
  DiagnosticsRouteLookupParams,
  DiagnosticsCaptureParams,
  DiagnosticsPingResult,
  DiagnosticsPortCheckResult,
  DiagnosticsTracerouteResult,
  DiagnosticsTracerouteHop,
  DiagnosticsDnsCheckResult,
  DiagnosticsRouteLookupResult,
  DiagnosticsCaptureSummary,
  DiagnosticsCaptureResult,
  PluginDiagnosticsDescriptor,
} from './diagnostics';
