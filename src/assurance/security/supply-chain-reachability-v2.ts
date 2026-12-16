import { redactSecretMarkers } from "../../browser/secret-markers.js";

export type ReachabilityFacetStateV2 = "yes" | "no" | "unknown";
export type DependencyEdgeClassV2 = "direct" | "transitive" | "dev" | "optional" | "generated" | "runtime";

export interface PackageIdentityTupleV2 {
  readonly ecosystem: string;
  readonly normalized_name: string;
  readonly version: string;
  readonly origin: string;
  readonly integrity: string;
  readonly target: string;
}

export interface PackageComponentRecordV2 {
  readonly identity: PackageIdentityTupleV2;
  readonly edge_class: DependencyEdgeClassV2;
  readonly installed: ReachabilityFacetStateV2;
  readonly referenced: ReachabilityFacetStateV2;
  readonly loaded: ReachabilityFacetStateV2;
  readonly observed: ReachabilityFacetStateV2;
  readonly potentially_reachable: ReachabilityFacetStateV2;
  readonly lockfile_present: boolean;
  readonly artifact_present: boolean;
  readonly license_id: string;
  readonly copyleft_or_exception: boolean;
}

export interface DatedAdvisorySnapshotV2 {
  readonly source: string;
  readonly db_digest: string;
  readonly available: boolean;
  readonly issued_at_ms: number;
  readonly acquired_at_ms: number;
  readonly max_age_ms: number;
  readonly now_ms: number;
}

export interface AdvisoryFindingV2 {
  readonly advisory_id: string;
  readonly component_key: string;
  readonly severity: "critical" | "high" | "medium" | "low";
  readonly detail: string;
}

export interface ReconciledSupplyChainReportV2 {
  readonly status: "VERIFIED_CLEAN" | "FINDINGS" | "INCOMPLETE";
  readonly blocking_reasons: readonly string[];
  readonly advisory_db_status: "FRESH" | "STALE" | "MISSING";
  readonly component_count: number;
  readonly reconcilable_tuple_keys: readonly string[];
  readonly unverified_presence_gaps: readonly string[];
  readonly reachable_vulnerability_keys: readonly string[];
  readonly installed_only_risk_keys: readonly string[];
  readonly license_exceptions: readonly { readonly component_key: string; readonly license_id: string }[];
  readonly redacted_findings: readonly AdvisoryFindingV2[];
}

export function formatPackageTupleKeyV2(id: PackageIdentityTupleV2): string {
  return [
    id.ecosystem.toLowerCase(),
    id.normalized_name.toLowerCase(),
    id.version,
    id.origin,
    id.integrity,
    id.target,
  ].join("|");
}

/**
 * Reconciles multi-version lockfile, artifact, and installed packages against dated advisory
 * provenance while separating installation from execution reachability and license exceptions
 * from security vulnerabilities.
 */
export function evaluateSupplyChainReachabilityV2(
  components: readonly PackageComponentRecordV2[],
  advisorySnapshot: DatedAdvisorySnapshotV2,
  advisories: readonly AdvisoryFindingV2[],
): ReconciledSupplyChainReportV2 {
  const tupleKeys = new Set<string>();
  const blockingReasons: string[] = [];
  const presenceGaps: string[] = [];
  const licenseExceptions: { readonly component_key: string; readonly license_id: string }[] = [];
  const byKey = new Map<string, PackageComponentRecordV2>();

  for (const comp of components) {
    const key = formatPackageTupleKeyV2(comp.identity);
    if (tupleKeys.has(key)) {
      throw new Error(`DUPLICATE_PACKAGE_TUPLE:${key}`);
    }
    tupleKeys.add(key);
    byKey.set(key, comp);
    if (!comp.lockfile_present || !comp.artifact_present || comp.installed !== "yes") {
      presenceGaps.push(key);
    }
    if (
      comp.referenced === "unknown" ||
      comp.loaded === "unknown" ||
      comp.observed === "unknown" ||
      comp.potentially_reachable === "unknown"
    ) {
      blockingReasons.push(`UNKNOWN_REACHABILITY_FACET:${key}`);
    }
    if (comp.copyleft_or_exception) {
      licenseExceptions.push({ component_key: key, license_id: comp.license_id });
    }
  }

  let dbStatus: "FRESH" | "STALE" | "MISSING" = "FRESH";
  const snapshotNumsOk =
    Number.isFinite(advisorySnapshot.issued_at_ms) &&
    Number.isFinite(advisorySnapshot.acquired_at_ms) &&
    Number.isFinite(advisorySnapshot.max_age_ms) &&
    Number.isFinite(advisorySnapshot.now_ms) &&
    advisorySnapshot.max_age_ms >= 0;
  if (!advisorySnapshot.available || advisorySnapshot.db_digest.trim().length === 0) {
    dbStatus = "MISSING";
    blockingReasons.push("ADVISORY_DB_UNAVAILABLE");
  } else if (
    !snapshotNumsOk ||
    advisorySnapshot.acquired_at_ms < advisorySnapshot.issued_at_ms ||
    advisorySnapshot.now_ms < advisorySnapshot.issued_at_ms ||
    advisorySnapshot.now_ms - advisorySnapshot.issued_at_ms > advisorySnapshot.max_age_ms
  ) {
    dbStatus = "STALE";
    blockingReasons.push("ADVISORY_DB_STALE");
  }

  if (presenceGaps.length > 0) {
    blockingReasons.push(`COMPONENT_RECONCILIATION_GAP:${presenceGaps.length}`);
  }

  const reachableVulns = new Set<string>();
  const installedOnlyRisks = new Set<string>();
  const redactedFindings: AdvisoryFindingV2[] = [];

  for (const adv of advisories) {
    const cleanDetail = redactSecretMarkers(adv.detail);
    redactedFindings.push({ ...adv, detail: cleanDetail });
    const comp = byKey.get(adv.component_key);
    if (comp === undefined) {
      blockingReasons.push(`UNMATCHED_ADVISORY_COMPONENT:${adv.advisory_id}`);
      continue;
    }
    if (comp.observed === "yes" || comp.loaded === "yes" || comp.potentially_reachable === "yes") {
      reachableVulns.add(adv.component_key);
    } else {
      // Unreachable/unknown installed dependency stays a separate risk observation, not inferred exploit
      installedOnlyRisks.add(adv.component_key);
    }
  }

  let status: "VERIFIED_CLEAN" | "FINDINGS" | "INCOMPLETE" = "VERIFIED_CLEAN";
  if (reachableVulns.size > 0) {
    status = "FINDINGS";
  } else if (blockingReasons.length > 0 || installedOnlyRisks.size > 0) {
    status = "INCOMPLETE";
  }

  return {
    status,
    blocking_reasons: blockingReasons,
    advisory_db_status: dbStatus,
    component_count: components.length,
    reconcilable_tuple_keys: Array.from(tupleKeys).sort(),
    unverified_presence_gaps: presenceGaps.sort(),
    reachable_vulnerability_keys: Array.from(reachableVulns).sort(),
    installed_only_risk_keys: Array.from(installedOnlyRisks).sort(),
    license_exceptions: licenseExceptions,
    redacted_findings: redactedFindings,
  };
}
