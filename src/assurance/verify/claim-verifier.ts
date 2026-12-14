import { lstatSync, readdirSync } from "node:fs";
import { dirname, isAbsolute, join, resolve } from "node:path";
import { defaultRunSafeGitBufferV2 } from "../review/git-review-scope.js";

import { redactSecretMarkers } from "../../browser/secret-markers.js";
import { composeDriftCheckSourceState, composeSourceState } from "../../check.js";
import { redactLocalPathFromError } from "../../command-functions.js";
import { canonicalRepositoryRoot } from "../../discovery.js";
import { isValidSha256HexV1, readBoundedRegularFileV1, redactEvidenceTextV1, sha256HexV1 } from "../../evidence/cas-store.js";
import {
  EVIDENCE_KINDS,
  isValidEvidenceIdV1,
  listEvidenceManifestsV1,
  recordEvidenceV1,
  verifyEvidenceV1,
  type EvidenceKindV1,
  type EvidenceManifestV1,
  type EvidenceSourceIdentityV1,
} from "../../evidence/manifest.js";
import { getCasObjectV1 } from "../../evidence/cas-store.js";
import { readWorkingTreeComparison, refuseUnsupportedRepository } from "../../git.js";
import type { SourceStateV1 } from "../../receipt/model.js";
import { M1_RECOGNIZED_SECRET_ENV_NAMES, selectedSecretValues } from "../../redact.js";
import { escapeTerminalText } from "../../terminal-text.js";
import { ASCOUT_PACKAGE_VERSION } from "../../version.js";

export const CLAIM_VERIFY_SCHEMA_VERSION = 1 as const;
export const CLAIM_PREDICATE_KINDS = [
  "files_changed",
  "tests_passed",
  "no_regressions",
  "security_clean",
  "browser_verified",
  "runtime_healthy",
  "evidence_recorded",
  "build_succeeded",
  "security_vulnerability_fixed",
  "feature_implemented",
  "desktop_app_launched",
  "api_endpoint_verified",
  "installer_verified",
  "artifact_matches_manifest",
  "regression_resolved",
  "files_created",
  "files_deleted",
  "dependencies_installed",
  "benchmark_verified",
  "git_commit_verified",
  "pull_request_verified",
  "ci_verified",
  "deployment_verified",
  "project_completed",
] as const;

export type ClaimPredicateKindV1 = (typeof CLAIM_PREDICATE_KINDS)[number];
export type ClaimPredicateStatusV1 = "VERIFIED" | "REFUTED" | "INCOMPLETE" | "NOT_VERIFIED";
export type ClaimClassificationV1 =
  | "VERIFIED"
  | "REFUTED"
  | "INSUFFICIENT_EVIDENCE"
  | "INVALID_EVIDENCE"
  | "STALE_EVIDENCE"
  | "UNSUPPORTED_CLAIM";
export type ClaimVerifyVerdictV1 =
  | "VERIFIED"
  | "REFUTED"
  | "PARTIALLY_VERIFIED"
  | "INCOMPLETE"
  | "NOT_VERIFIED";

const MAX_CLAIMS_FILE_BYTES = 256 * 1024;
const MAX_CLAIMS_COUNT = 64;
const MAX_PATHS_PER_CLAIM = 256;
const MAX_VERIFY_ARTIFACT_BYTES = 32 * 1024 * 1024;
const REGRESSION_DOMAINS = ["check", "test", "browser", "runtime"] as const;
const PLATFORMS = ["linux", "darwin", "win32"] as const;
type ClaimRegressionDomainV1 = (typeof REGRESSION_DOMAINS)[number];
type ClaimPlatformV1 = (typeof PLATFORMS)[number];

export interface ClaimPredicateInputV1 {
  readonly id?: string;
  readonly kind: ClaimPredicateKindV1;
  readonly statement?: string;
  readonly paths?: readonly string[];
  readonly exact?: boolean;
  readonly evidence_id?: string;
  readonly kinds?: readonly EvidenceKindV1[];
  readonly task?: string;
  readonly rule_id?: string;
  readonly path?: string;
  readonly baseline_evidence_id?: string;
  readonly require_diff?: boolean;
  readonly journey_id?: string;
  readonly command?: string;
  readonly endpoint?: string;
  readonly expected_status?: number;
  readonly artifact_path?: string;
  readonly expected_sha256?: string;
  readonly artifact_role?: string;
  readonly domain?: ClaimRegressionDomainV1;
  readonly expected_head_sha?: string;
  readonly expected_platform?: ClaimPlatformV1;
  readonly expected_node_major?: number;
  readonly commit_sha?: string;
  readonly commit_subject?: string;
  readonly allow_skipped?: boolean;
  readonly required_domains?: readonly EvidenceKindV1[];
  readonly min_cases?: number;
  readonly pr_number?: number;
  readonly environment_name?: string;
}

export interface ClaimInputManifestV1 {
  readonly version: 1;
  readonly agent?: string;
  readonly strict_kinds?: boolean;
  readonly claims: readonly ClaimPredicateInputV1[];
}

export interface ClaimPredicateResultV1 {
  readonly id: string;
  readonly kind: ClaimPredicateKindV1 | string;
  readonly status: ClaimPredicateStatusV1;
  readonly classification?: ClaimClassificationV1;
  readonly reason_code: string;
  readonly detail: string;
  readonly supporting_evidence_refs: readonly string[];
  readonly contradicting_evidence_refs: readonly string[];
}

export interface ClaimVerifyReportV1 {
  readonly schema_version: typeof CLAIM_VERIFY_SCHEMA_VERSION;
  readonly kind: "verify";
  readonly ascout_version: string;
  readonly claims_path: string;
  readonly agent: string | null;
  readonly source_identity: string;
  readonly source_drifted: boolean;
  readonly verdict: ClaimVerifyVerdictV1;
  readonly exit_code: 0 | 1 | 3 | 4;
  readonly reason_code: string;
  readonly reason_text: string;
  readonly predicates: readonly ClaimPredicateResultV1[];
  readonly supporting_evidence_refs: readonly string[];
  readonly contradicting_evidence_refs: readonly string[];
  readonly evidence_id?: string;
  readonly environment?: Readonly<{
    readonly platform: NodeJS.Platform;
    readonly arch: string;
    readonly node_version: string;
  }>;
}

export type ClaimManifestLoadResultV1 =
  | { readonly kind: "ok"; readonly pathRel: string; readonly manifest: ClaimInputManifestV1 }
  | { readonly kind: "error"; readonly message: string };

export interface VerifyClaimsOptionsV1 {
  readonly record?: boolean;
  readonly allowUnsupportedClaims?: boolean;
  readonly skipUnsupportedRepoCheck?: boolean;
  readonly readSourceState?: (repoRoot: string) => SourceStateV1;
  readonly readCasObject?: typeof getCasObjectV1;
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function internalDirLabel(relPath: string): ".git/" | ".ascout/" | null {
  const lower = relPath.toLowerCase();
  if (lower === ".git" || lower.startsWith(".git/")) return ".git/";
  if (lower === ".ascout" || lower.startsWith(".ascout/")) return ".ascout/";
  return null;
}

function activeSecretValuesV1(): readonly string[] {
  return selectedSecretValues(process.env, {
    recognized_names: M1_RECOGNIZED_SECRET_ENV_NAMES,
    configured_names: [],
    minimum_value_bytes: 8,
  });
}

function findEnclosingRepoRootV1(startDir: string): string | null {
  let cur = startDir;
  while (true) {
    if (lstatSync(join(cur, ".git"), { bigint: true, throwIfNoEntry: false }) !== undefined) {
      return cur;
    }
    const parent = dirname(cur);
    if (parent === cur) return null;
    cur = parent;
  }
}

/** Redacts local paths, recognized env tokens, secret markers, and terminal controls from text. */
export function sanitizeAssuranceTextV1(raw: string, repoRoot: string): string {
  const redPath = redactLocalPathFromError(raw, repoRoot);
  const exactRed = redactEvidenceTextV1(redPath, activeSecretValuesV1(), { repoRoot }).text;
  return escapeTerminalText(redactSecretMarkers(exactRed));
}

/** Sanitizes an operational error message for single-line stderr rendering without leaking paths or secrets. */
export function sanitizeAssuranceErrorV1(error: unknown, repoRoot: string): string {
  let effectiveRoot = resolve(repoRoot);
  try {
    effectiveRoot = canonicalRepositoryRoot(repoRoot);
  } catch {
    // Missing or unreadable cwd falls back to resolved path for enclosing-repo lookup.
  }
  const enclosingRoot = findEnclosingRepoRootV1(effectiveRoot);
  let msg = redactLocalPathFromError(error, effectiveRoot);
  if (repoRoot !== effectiveRoot) {
    msg = redactLocalPathFromError(msg, repoRoot);
  }
  if (enclosingRoot !== null && enclosingRoot !== effectiveRoot) {
    msg = redactLocalPathFromError(msg, enclosingRoot);
  }
  const singleLine = msg.split("\n")[0]!;
  const exactRed = redactEvidenceTextV1(singleLine, activeSecretValuesV1(), {
    repoRoot: enclosingRoot ?? effectiveRoot,
  }).text;
  return escapeTerminalText(redactSecretMarkers(exactRed));
}

function normalizeClaimPathV1(rawPath: string): string | null {
  if (rawPath.length === 0 || rawPath.includes("\0") || isAbsolute(rawPath) || /^[A-Za-z]:/u.test(rawPath)) {
    return null;
  }
  const normalized = rawPath.replace(/\\/gu, "/").replace(/^(?:\.\/)+/u, "");
  if (normalized.split("/").some((seg) => /^(?:\.\.?|)$/u.test(seg) || /^[A-Za-z]:/u.test(seg))) return null;
  return normalized;
}

type ContainedPathCheckResultV1 =
  | { readonly kind: "ok"; readonly pathRel: string; readonly realAbs: string }
  | { readonly kind: "error"; readonly message: string };

function validateContainedClaimPathV1(
  canonicalRoot: string,
  rawPath: string,
  label: string,
  mustExistFile: boolean,
): ContainedPathCheckResultV1 {
  const pathRel = normalizeClaimPathV1(rawPath);
  if (pathRel === null) {
    return { kind: "error", message: `${label} must be a safe repository-relative file: ${rawPath}` };
  }
  const internalLabel = internalDirLabel(pathRel);
  if (internalLabel !== null) {
    return { kind: "error", message: `${label} must not reside inside internal ${internalLabel}: ${pathRel}` };
  }

  const parts = pathRel.split("/");
  let cur = canonicalRoot;
  for (let i = 0; i < parts.length; i += 1) {
    cur = join(cur, parts[i]!);
    const st = lstatSync(cur, { bigint: true, throwIfNoEntry: false });
    if (st === undefined) {
      if (mustExistFile) {
        return { kind: "error", message: `${label} not found: ${pathRel}` };
      }
      break;
    }
    if (st.isSymbolicLink()) {
      return { kind: "error", message: `${label} must not traverse a symbolic link or junction: ${pathRel}` };
    }
    if (i < parts.length - 1 && !st.isDirectory()) {
      return { kind: "error", message: `${label} parent path is not a directory: ${pathRel}` };
    }
  }

  return { kind: "ok", pathRel, realAbs: resolve(canonicalRoot, pathRel) };
}

function isSafeEvidenceIdV1(rawId: string): boolean {
  return !rawId.includes("\0") && !rawId.includes("..") && isValidEvidenceIdV1(rawId);
}

/** Maps predicate status and reason code to the canonical 6-state assurance classification. */
export function classifyPredicateResultV1(
  status: ClaimPredicateStatusV1,
  reasonCode: string,
): ClaimClassificationV1 {
  if (status === "VERIFIED") return "VERIFIED";
  if (status === "REFUTED") return "REFUTED";
  if (reasonCode === "UNSUPPORTED_CLAIM_KIND") return "UNSUPPORTED_CLAIM";
  if (reasonCode === "STALE_EVIDENCE" || reasonCode === "REVISION_MISMATCH") return "STALE_EVIDENCE";
  if (
    reasonCode === "EVIDENCE_STORE_TAMPERED" ||
    reasonCode === "TAMPERED_EVIDENCE" ||
    reasonCode === "RECORDED_EVIDENCE_INVALID" ||
    reasonCode === "INVALID_SECURITY_PAYLOAD" ||
    reasonCode === "BASELINE_EVIDENCE_INVALID" ||
    reasonCode === "INVALID_BASELINE_DOMAIN"
  ) {
    return "INVALID_EVIDENCE";
  }
  return "INSUFFICIENT_EVIDENCE";
}

/**
 * Loads and schema-validates an agent completion claim manifest strictly contained within
 * `repoRoot`.
 */
export function loadClaimManifestV1(
  repoRoot: string,
  rawPath: string,
  options: { readonly allowUnsupportedClaims?: boolean } = {},
): ClaimManifestLoadResultV1 {
  const canonicalRoot = canonicalRepositoryRoot(repoRoot);
  const pathCheck = validateContainedClaimPathV1(canonicalRoot, rawPath, "Claims path", true);
  if (pathCheck.kind === "error") {
    return pathCheck;
  }

  const read = readBoundedRegularFileV1(pathCheck.realAbs, MAX_CLAIMS_FILE_BYTES);
  if (read.kind !== "ok") {
    return { kind: "error", message: `Claims file could not be read (${read.kind}): ${pathCheck.pathRel}` };
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(read.bytes.toString("utf8"));
  } catch {
    return { kind: "error", message: `Malformed JSON in claims file: ${pathCheck.pathRel}` };
  }
  const parsedResult = parseClaimManifestObjectV1(canonicalRoot, parsed, options);
  if (parsedResult.kind === "error") {
    return parsedResult;
  }

  return {
    kind: "ok",
    pathRel: pathCheck.pathRel,
    manifest: parsedResult.manifest,
  };
}

export type ClaimManifestParseResultV1 =
  | { readonly kind: "ok"; readonly manifest: ClaimInputManifestV1 }
  | { readonly kind: "error"; readonly message: string };

/** Validates an in-memory parsed claim manifest object against Ascout schema and containment rules. */
export function parseClaimManifestObjectV1(
  repoRoot: string,
  parsed: unknown,
  options: { readonly allowUnsupportedClaims?: boolean } = {},
): ClaimManifestParseResultV1 {
  const canonicalRoot = canonicalRepositoryRoot(repoRoot);
  if (!isPlainRecord(parsed) || parsed.version !== 1) {
    return { kind: "error", message: "Claims manifest must be a JSON object with version: 1." };
  }
  if (parsed.agent !== undefined && typeof parsed.agent !== "string") {
    return { kind: "error", message: "Claims manifest agent must be a string." };
  }
  if (parsed.strict_kinds !== undefined && typeof parsed.strict_kinds !== "boolean") {
    return { kind: "error", message: "Claims manifest strict_kinds must be a boolean." };
  }
  if (!Array.isArray(parsed.claims) || parsed.claims.length > MAX_CLAIMS_COUNT) {
    return { kind: "error", message: `Claims manifest claims must be an array of at most ${MAX_CLAIMS_COUNT} items.` };
  }

  const allowUnsupported = options.allowUnsupportedClaims === true || parsed.strict_kinds === false;
  const normalizedClaims: ClaimPredicateInputV1[] = [];
  for (let i = 0; i < parsed.claims.length; i += 1) {
    const item = parsed.claims[i];
    if (!isPlainRecord(item) || typeof item.kind !== "string") {
      return { kind: "error", message: `claims[${i}] must be a JSON object with a string kind.` };
    }
    const isKnownKind = (CLAIM_PREDICATE_KINDS as readonly string[]).includes(item.kind);
    if (!isKnownKind && !allowUnsupported) {
      return { kind: "error", message: `claims[${i}].kind is unsupported: ${item.kind}` };
    }
    if (item.id !== undefined && (typeof item.id !== "string" || item.id.trim() === "")) {
      return { kind: "error", message: `claims[${i}].id must be a non-empty string when provided.` };
    }
    if (item.statement !== undefined && typeof item.statement !== "string") {
      return { kind: "error", message: `claims[${i}].statement must be a string when provided.` };
    }
    const kind = item.kind as ClaimPredicateKindV1;
    const id = typeof item.id === "string" ? item.id.trim() : `claim-${i + 1}`;

    let paths: string[] | undefined;
    if (
      kind === "files_changed" ||
      kind === "files_created" ||
      kind === "files_deleted" ||
      kind === "feature_implemented" ||
      (kind === "git_commit_verified" && item.paths !== undefined)
    ) {
      if (!Array.isArray(item.paths) || item.paths.length === 0 || item.paths.length > MAX_PATHS_PER_CLAIM) {
        return { kind: "error", message: `claims[${i}].paths must contain 1..${MAX_PATHS_PER_CLAIM} paths.` };
      }
      paths = [];
      for (const rawEntry of item.paths) {
        if (typeof rawEntry !== "string") {
          return { kind: "error", message: `claims[${i}].paths entries must be strings.` };
        }
        const entryCheck = validateContainedClaimPathV1(canonicalRoot, rawEntry, `claims[${i}].paths entry`, false);
        if (entryCheck.kind === "error") {
          return entryCheck;
        }
        paths.push(entryCheck.pathRel);
      }
    }

    if (item.exact !== undefined && typeof item.exact !== "boolean") {
      return { kind: "error", message: `claims[${i}].exact must be a boolean.` };
    }
    if (item.require_diff !== undefined && typeof item.require_diff !== "boolean") {
      return { kind: "error", message: `claims[${i}].require_diff must be a boolean.` };
    }
    if (item.evidence_id !== undefined) {
      if (typeof item.evidence_id !== "string" || !isSafeEvidenceIdV1(item.evidence_id.trim())) {
        return { kind: "error", message: `claims[${i}].evidence_id must be a valid evidence id.` };
      }
    }
    if (item.baseline_evidence_id !== undefined) {
      if (typeof item.baseline_evidence_id !== "string" || !isSafeEvidenceIdV1(item.baseline_evidence_id.trim())) {
        return { kind: "error", message: `claims[${i}].baseline_evidence_id must be a valid evidence id.` };
      }
    }
    if (kind === "regression_resolved" && item.baseline_evidence_id === undefined) {
      return { kind: "error", message: `claims[${i}].baseline_evidence_id is required for regression_resolved.` };
    }
    if (kind === "security_vulnerability_fixed" && (typeof item.rule_id !== "string" || item.rule_id.trim() === "")) {
      return { kind: "error", message: `claims[${i}].rule_id must be a non-empty string for security_vulnerability_fixed.` };
    }
    if (kind === "api_endpoint_verified" && (typeof item.endpoint !== "string" || item.endpoint.trim() === "")) {
      return { kind: "error", message: `claims[${i}].endpoint must be a non-empty string for api_endpoint_verified.` };
    }
    let artifactPath: string | undefined;
    if (kind === "installer_verified" || kind === "artifact_matches_manifest" || item.artifact_path !== undefined) {
      if (typeof item.artifact_path !== "string") {
        return { kind: "error", message: `claims[${i}].artifact_path must be a contained file path.` };
      }
      const artCheck = validateContainedClaimPathV1(canonicalRoot, item.artifact_path, `claims[${i}].artifact_path`, false);
      if (artCheck.kind === "error") {
        return artCheck;
      }
      artifactPath = artCheck.pathRel;
    }
    let expectedSha256: string | undefined;
    if (item.expected_sha256 !== undefined) {
      if (typeof item.expected_sha256 !== "string" || !isValidSha256HexV1(item.expected_sha256.trim().toLowerCase())) {
        return { kind: "error", message: `claims[${i}].expected_sha256 must be a 64-character hex digest.` };
      }
      expectedSha256 = item.expected_sha256.trim().toLowerCase();
    }
    if (kind === "artifact_matches_manifest" && expectedSha256 === undefined && item.evidence_id === undefined) {
      return {
        kind: "error",
        message: `claims[${i}] (artifact_matches_manifest) requires expected_sha256 or evidence_id.`,
      };
    }
    for (const optStrKey of ["task", "rule_id", "path", "journey_id", "command", "endpoint", "artifact_role", "expected_head_sha", "commit_sha", "commit_subject", "environment_name"] as const) {
      const val = item[optStrKey];
      if (val !== undefined && (typeof val !== "string" || val.trim() === "")) {
        return { kind: "error", message: `claims[${i}].${optStrKey} must be a non-empty string when provided.` };
      }
    }
    for (const optIntKey of ["expected_status", "expected_node_major", "min_cases", "pr_number"] as const) {
      const val = item[optIntKey];
      if (val !== undefined && (!Number.isSafeInteger(val) || (val as number) <= 0)) {
        return { kind: "error", message: `claims[${i}].${optIntKey} must be a positive integer when provided.` };
      }
    }
    if (item.allow_skipped !== undefined && typeof item.allow_skipped !== "boolean") {
      return { kind: "error", message: `claims[${i}].allow_skipped must be a boolean.` };
    }
    let requiredDomains: EvidenceKindV1[] | undefined;
    if (item.required_domains !== undefined) {
      if (
        !Array.isArray(item.required_domains) ||
        item.required_domains.length === 0 ||
        item.required_domains.some((k) => typeof k !== "string" || !(EVIDENCE_KINDS as readonly string[]).includes(k))
      ) {
        return { kind: "error", message: `claims[${i}].required_domains must contain valid Ascout evidence kinds.` };
      }
      requiredDomains = [...new Set(item.required_domains as readonly EvidenceKindV1[])];
    }
    if (item.domain !== undefined && (typeof item.domain !== "string" || !(REGRESSION_DOMAINS as readonly string[]).includes(item.domain))) {
      return { kind: "error", message: `claims[${i}].domain must be one of check, test, browser, runtime.` };
    }
    if (item.expected_platform !== undefined && (typeof item.expected_platform !== "string" || !(PLATFORMS as readonly string[]).includes(item.expected_platform))) {
      return { kind: "error", message: `claims[${i}].expected_platform must be one of linux, darwin, win32.` };
    }
    let kinds: EvidenceKindV1[] | undefined;
    if (item.kinds !== undefined) {
      if (
        !Array.isArray(item.kinds) ||
        item.kinds.length === 0 ||
        item.kinds.some((k) => typeof k !== "string" || !(EVIDENCE_KINDS as readonly string[]).includes(k))
      ) {
        return { kind: "error", message: `claims[${i}].kinds must contain valid Ascout evidence kinds.` };
      }
      kinds = [...new Set(item.kinds as readonly EvidenceKindV1[])];
    }

    normalizedClaims.push({
      id,
      kind,
      ...(typeof item.statement === "string" ? { statement: item.statement } : {}),
      ...(paths === undefined ? {} : { paths: [...new Set(paths)].sort() }),
      ...(item.exact === undefined ? {} : { exact: item.exact }),
      ...(item.require_diff === undefined ? {} : { require_diff: item.require_diff }),
      ...(typeof item.evidence_id === "string" ? { evidence_id: item.evidence_id.trim() } : {}),
      ...(typeof item.baseline_evidence_id === "string" ? { baseline_evidence_id: item.baseline_evidence_id.trim() } : {}),
      ...(typeof item.task === "string" ? { task: item.task.trim() } : {}),
      ...(typeof item.rule_id === "string" ? { rule_id: item.rule_id.trim() } : {}),
      ...(typeof item.path === "string" ? { path: item.path.trim() } : {}),
      ...(typeof item.journey_id === "string" ? { journey_id: item.journey_id.trim() } : {}),
      ...(typeof item.command === "string" ? { command: item.command.trim() } : {}),
      ...(typeof item.endpoint === "string" ? { endpoint: item.endpoint.trim() } : {}),
      ...(typeof item.expected_status === "number" ? { expected_status: item.expected_status } : {}),
      ...(artifactPath === undefined ? {} : { artifact_path: artifactPath }),
      ...(expectedSha256 === undefined ? {} : { expected_sha256: expectedSha256 }),
      ...(typeof item.artifact_role === "string" ? { artifact_role: item.artifact_role.trim() } : {}),
      ...(typeof item.domain === "string" ? { domain: item.domain as ClaimRegressionDomainV1 } : {}),
      ...(typeof item.expected_head_sha === "string" ? { expected_head_sha: item.expected_head_sha.trim() } : {}),
      ...(typeof item.expected_platform === "string"
        ? { expected_platform: item.expected_platform as ClaimPlatformV1 }
        : {}),
      ...(typeof item.expected_node_major === "number" ? { expected_node_major: item.expected_node_major } : {}),
      ...(typeof item.commit_sha === "string" ? { commit_sha: item.commit_sha.trim() } : {}),
      ...(typeof item.commit_subject === "string" ? { commit_subject: item.commit_subject.trim() } : {}),
      ...(typeof item.allow_skipped === "boolean" ? { allow_skipped: item.allow_skipped } : {}),
      ...(typeof item.min_cases === "number" ? { min_cases: item.min_cases } : {}),
      ...(typeof item.pr_number === "number" ? { pr_number: item.pr_number } : {}),
      ...(typeof item.environment_name === "string" ? { environment_name: item.environment_name.trim() } : {}),
      ...(kinds === undefined ? {} : { kinds }),
      ...(requiredDomains === undefined ? {} : { required_domains: requiredDomains }),
    });
  }

  return {
    kind: "ok",
    manifest: {
      version: 1,
      ...(typeof parsed.agent === "string" ? { agent: parsed.agent } : {}),
      ...(typeof parsed.strict_kinds === "boolean" ? { strict_kinds: parsed.strict_kinds } : {}),
      claims: normalizedClaims,
    },
  };
}

/** Returns whether an evidence manifest matches the repository's current head and worktree digest. */
export function manifestMatchesSourceV1(manifest: EvidenceManifestV1, source: SourceStateV1): boolean {
  return (
    manifest.source.head_sha !== null &&
    manifest.source.worktree_tree_digest !== null &&
    manifest.source.head_sha === source.head_sha &&
    manifest.source.worktree_tree_digest === source.tree_digest
  );
}

/** Returns whether repository identity, HEAD, or worktree digest changed between two captures. */
export function hasSourceDriftedV1(start: SourceStateV1, end: SourceStateV1): boolean {
  return (
    end.repository_id !== start.repository_id ||
    end.head_sha !== start.head_sha ||
    end.tree_digest !== start.tree_digest
  );
}

function evaluateManifestBackedPredicate(
  id: string,
  claimKind: ClaimPredicateKindV1,
  targetKinds: readonly EvidenceKindV1[],
  targetEvidenceId: string | undefined,
  allowDeterministicRefutation: boolean,
  source: SourceStateV1,
  manifests: readonly EvidenceManifestV1[],
  statusById: ReadonlyMap<string, string>,
  storeTampered: boolean,
): ClaimPredicateResultV1 {
  const candidates = targetEvidenceId !== undefined
    ? manifests.filter((m) => m.evidence_id === targetEvidenceId && targetKinds.includes(m.kind))
    : manifests.filter((m) => targetKinds.includes(m.kind));

  if (candidates.length === 0) {
    return {
      id,
      kind: claimKind,
      status: storeTampered ? "INCOMPLETE" : "NOT_VERIFIED",
      reason_code: storeTampered ? "EVIDENCE_STORE_TAMPERED" : "MISSING_EVIDENCE",
      detail: storeTampered
        ? "Evidence store failed integrity verification before evaluating this predicate."
        : `No recorded evidence found for ${targetKinds.join("/")}.`,
      supporting_evidence_refs: [],
      contradicting_evidence_refs: [],
    };
  }

  const bound = candidates.filter((m) => manifestMatchesSourceV1(m, source));
  if (bound.length === 0) {
    return {
      id,
      kind: claimKind,
      status: "INCOMPLETE",
      reason_code: "STALE_EVIDENCE",
      detail: `Latest ${targetKinds.join("/")} evidence is bound to a different repository state.`,
      supporting_evidence_refs: [],
      contradicting_evidence_refs: [],
    };
  }

  const untrusted = bound.find((m) => statusById.get(m.evidence_id) !== "CONTENT_INTEGRITY_VERIFIED");
  if (untrusted !== undefined || storeTampered) {
    const flagged = untrusted ?? bound[0]!;
    return {
      id,
      kind: claimKind,
      status: "INCOMPLETE",
      reason_code: "TAMPERED_EVIDENCE",
      detail: `Evidence ${flagged.evidence_id} failed local integrity verification.`,
      supporting_evidence_refs: [],
      contradicting_evidence_refs: [],
    };
  }

  const failing = bound.filter((m) => m.exit_code === 1);
  if (failing.length > 0) {
    const primary = failing[0]!;
    if (allowDeterministicRefutation) {
      return {
        id,
        kind: claimKind,
        status: "REFUTED",
        reason_code: "CONTRADICTED_BY_DETERMINISTIC_EVIDENCE",
        detail: `Source-bound deterministic ${primary.kind} evidence ${primary.evidence_id} failed (exit 1).`,
        supporting_evidence_refs: [],
        contradicting_evidence_refs: failing.map((m) => m.evidence_id),
      };
    }
    return {
      id,
      kind: claimKind,
      status: "INCOMPLETE",
      reason_code: "HEURISTIC_FINDINGS_CANNOT_REFUTE",
      detail: `Heuristic/scanner ${primary.kind} evidence ${primary.evidence_id} reported findings; cannot prove clean or emit REFUTED.`,
      supporting_evidence_refs: [],
      contradicting_evidence_refs: [],
    };
  }

  const incomplete = bound.find((m) => m.exit_code !== 0 && bound.find((k) => k.kind === m.kind) === m);
  if (incomplete !== undefined) {
    return {
      id,
      kind: claimKind,
      status: "INCOMPLETE",
      reason_code: "EVIDENCE_INCOMPLETE",
      detail: `Source-bound ${incomplete.kind} evidence ${incomplete.evidence_id} ended incomplete (exit ${incomplete.exit_code}).`,
      supporting_evidence_refs: [],
      contradicting_evidence_refs: [],
    };
  }

  const selected = bound[0]!;
  return {
    id,
    kind: claimKind,
    status: "VERIFIED",
    reason_code: "EVIDENCE_VERIFIED",
    detail: `Source-bound ${selected.kind} evidence ${selected.evidence_id} passed.`,
    supporting_evidence_refs: [selected.evidence_id],
    contradicting_evidence_refs: [],
  };
}

function readVerifiedCasJson(
  repoRoot: string,
  manifest: EvidenceManifestV1,
  readCas: typeof getCasObjectV1,
): unknown | null {
  const obj = readCas(repoRoot, manifest.payload_sha256);
  if (!obj.ok) return null;
  try {
    return JSON.parse(obj.bytes.toString("utf8")) as unknown;
  } catch {
    return null;
  }
}

function extractTaskRecords(payload: unknown): readonly Record<string, unknown>[] | null {
  if (!isPlainRecord(payload)) return null;
  const raw = Array.isArray(payload.tasks)
    ? payload.tasks
    : isPlainRecord(payload.check) && Array.isArray(payload.check.tasks)
      ? payload.check.tasks
      : null;
  if (raw === null) return null;
  return raw.filter(isPlainRecord);
}

function taskPassed(task: Record<string, unknown>): boolean {
  return task.status === "pass" || task.status === "PASS";
}

function incompletePredicate(
  id: string,
  kind: ClaimPredicateKindV1,
  reason_code: string,
  detail: string,
): ClaimPredicateResultV1 {
  return {
    id,
    kind,
    status: "INCOMPLETE",
    reason_code,
    detail,
    supporting_evidence_refs: [],
    contradicting_evidence_refs: [],
  };
}

function refutedPredicate(
  id: string,
  kind: ClaimPredicateKindV1,
  reason_code: string,
  detail: string,
  refs: readonly string[],
): ClaimPredicateResultV1 {
  return {
    id,
    kind,
    status: "REFUTED",
    reason_code,
    detail,
    supporting_evidence_refs: [],
    contradicting_evidence_refs: refs,
  };
}

function validateClaimPathsArrayV1(
  canonicalRoot: string,
  rawPaths: unknown,
  label: string,
): readonly string[] {
  if (!Array.isArray(rawPaths) || rawPaths.length === 0) {
    throw new Error(`${label} predicate must include at least one contained path.`);
  }
  const claimed: string[] = [];
  for (const rawEntry of rawPaths) {
    if (typeof rawEntry !== "string") {
      throw new Error(`${label} path entries must be strings.`);
    }
    const entryCheck = validateContainedClaimPathV1(canonicalRoot, rawEntry, `${label} path`, false);
    if (entryCheck.kind === "error") {
      throw new Error(entryCheck.message);
    }
    claimed.push(entryCheck.pathRel);
  }
  return [...new Set(claimed)];
}

function checkRevisionAndEnvBindings(
  id: string,
  predicate: ClaimPredicateInputV1,
  source: SourceStateV1,
): ClaimPredicateResultV1 | null {
  if (
    predicate.expected_head_sha !== undefined &&
    predicate.expected_head_sha.toLowerCase() !== source.head_sha.toLowerCase()
  ) {
    return incompletePredicate(
      id,
      predicate.kind,
      "REVISION_MISMATCH",
      `Claim expected HEAD ${predicate.expected_head_sha}, but current HEAD is ${source.head_sha}.`,
    );
  }
  const nodeMajor = Number(process.versions.node.split(".")[0]);
  if (
    (predicate.expected_platform !== undefined && predicate.expected_platform !== process.platform) ||
    (predicate.expected_node_major !== undefined && predicate.expected_node_major !== nodeMajor)
  ) {
    return incompletePredicate(
      id,
      predicate.kind,
      "ENVIRONMENT_MISMATCH",
      `Environment (${process.platform}, Node ${nodeMajor}) does not match claim environment expectation.`,
    );
  }
  return null;
}

/**
 * Verifies structured AI agent completion claims against live Git state and tamper-checked CAS
 * evidence manifests, strictly enforcing Amendment A10 Clause 3 Qualified Contradiction rules.
 */
export async function verifyClaimsV1(
  repoRoot: string,
  claimsPathRel: string,
  manifest: ClaimInputManifestV1,
  options: VerifyClaimsOptionsV1 = {},
): Promise<ClaimVerifyReportV1> {
  const canonicalRoot = canonicalRepositoryRoot(repoRoot);
  if (options.skipUnsupportedRepoCheck !== true) {
    refuseUnsupportedRepository(canonicalRoot);
  }

  const claimsCheck = validateContainedClaimPathV1(canonicalRoot, claimsPathRel, "Claims path", false);
  if (claimsCheck.kind === "error") {
    throw new Error(claimsCheck.message);
  }
  const safeClaimsRel = sanitizeAssuranceTextV1(claimsCheck.pathRel, canonicalRoot);

  const readSource = options.readSourceState ?? composeDriftCheckSourceState;
  const readEndSource = options.readSourceState ?? composeDriftCheckSourceState;
  const readCas = options.readCasObject ?? getCasObjectV1;
  const startSource = readSource(canonicalRoot);
  const startEvidenceSource: EvidenceSourceIdentityV1 = {
    head_sha: startSource.head_sha,
    detached: startSource.detached,
    worktree_tree_digest: startSource.tree_digest,
    dirty: startSource.unstaged_changed_count > 0 || startSource.included_untracked_count > 0,
  };
  const sourceIdentity = `${startSource.head_sha}:${startSource.tree_digest}`;
  let cachedActualChangedPaths: Set<string> | null = null;
  let cachedChangeKindByPath: Map<string, string> | null = null;
  const ensureWorkingTreeComparison = (): {
    readonly actualChangedPaths: Set<string>;
    readonly changeKindByPath: Map<string, string>;
  } => {
    if (cachedActualChangedPaths === null || cachedChangeKindByPath === null) {
      const comparison = readWorkingTreeComparison(canonicalRoot, startSource.head_sha);
      cachedActualChangedPaths = new Set<string>(comparison.changed_files.map((item) => item.path));
      cachedChangeKindByPath = new Map<string, string>(comparison.changed_files.map((item) => [item.path, item.change_kind]));
    }
    return { actualChangedPaths: cachedActualChangedPaths, changeKindByPath: cachedChangeKindByPath };
  };
  const gitRef = `git:working-tree-comparison:${startSource.head_sha}:${startSource.tree_digest}`;

  const listed = listEvidenceManifestsV1(canonicalRoot);
  const verifiedStore = verifyEvidenceV1(canonicalRoot, "all", { listed });
  const statusById = new Map<string, string>(verifiedStore.items.map((item) => [item.evidence_id, item.status]));
  const storeTampered = verifiedStore.status === "TAMPERED";

  const byId = new Map<string, EvidenceManifestV1>(listed.manifests.map((m) => [m.evidence_id, m]));
  const envInfo = {
    platform: process.platform,
    arch: process.arch,
    node_version: process.version,
  } as const;

  const results: ClaimPredicateResultV1[] = [];
  for (let i = 0; i < manifest.claims.length; i += 1) {
    const predicate = manifest.claims[i]!;
    const rawId = typeof predicate.id === "string" && predicate.id.trim() !== "" ? predicate.id.trim() : `claim-${i + 1}`;
    const id = sanitizeAssuranceTextV1(rawId, canonicalRoot);
    if (predicate.evidence_id !== undefined && (typeof predicate.evidence_id !== "string" || !isSafeEvidenceIdV1(predicate.evidence_id))) {
      throw new Error(`Invalid predicate evidence_id: ${String(predicate.evidence_id)}`);
    }
    const envMismatch = checkRevisionAndEnvBindings(id, predicate, startSource);
    if (envMismatch !== null) {
      results.push(envMismatch);
      continue;
    }
    if (predicate.kind === "files_changed" || predicate.kind === "files_created" || predicate.kind === "files_deleted") {
      const uniqueClaimed = validateClaimPathsArrayV1(canonicalRoot, predicate.paths, predicate.kind);
      const { actualChangedPaths, changeKindByPath } = ensureWorkingTreeComparison();
      if (predicate.kind === "files_created") {
        const failed = uniqueClaimed.filter((p) => {
          const kind = changeKindByPath.get(p);
          const st = lstatSync(join(canonicalRoot, p), { bigint: true, throwIfNoEntry: false });
          return (kind !== "added" && kind !== "untracked") || st === undefined || st.isSymbolicLink() || !st.isFile();
        });
        results.push(
          failed.length === 0
            ? {
                id,
                kind: "files_created",
                status: "VERIFIED",
                reason_code: "FILES_CREATED_VERIFIED",
                detail: `All ${uniqueClaimed.length} claimed created file(s) exist cleanly as added/untracked in Git.`,
                supporting_evidence_refs: [gitRef],
                contradicting_evidence_refs: [],
              }
            : refutedPredicate(
                id,
                "files_created",
                "FILES_CREATED_CONTRADICTED",
                `Claimed created path(s) missing or not newly created: ${failed.map((m) => sanitizeAssuranceTextV1(m, canonicalRoot)).join(", ")}`,
                [gitRef],
              ),
        );
        continue;
      }
      if (predicate.kind === "files_deleted") {
        const failed = uniqueClaimed.filter((p) => {
          const st = lstatSync(join(canonicalRoot, p), { bigint: true, throwIfNoEntry: false });
          return changeKindByPath.get(p) !== "deleted" || st !== undefined;
        });
        results.push(
          failed.length === 0
            ? {
                id,
                kind: "files_deleted",
                status: "VERIFIED",
                reason_code: "FILES_DELETED_VERIFIED",
                detail: `All ${uniqueClaimed.length} claimed deleted file(s) are absent from disk and marked deleted in Git.`,
                supporting_evidence_refs: [gitRef],
                contradicting_evidence_refs: [],
              }
            : refutedPredicate(
                id,
                "files_deleted",
                "FILES_DELETED_CONTRADICTED",
                `Claimed deleted path(s) remain on disk or not deleted in Git: ${failed.map((m) => sanitizeAssuranceTextV1(m, canonicalRoot)).join(", ")}`,
                [gitRef],
              ),
        );
        continue;
      }
      const missing = uniqueClaimed.filter((p) => !actualChangedPaths.has(p));
      const extraMismatch = predicate.exact === true && actualChangedPaths.size !== uniqueClaimed.length;
      if (missing.length === 0 && !extraMismatch) {
        results.push({
          id,
          kind: "files_changed",
          status: "VERIFIED",
          reason_code: "FILES_CHANGED_VERIFIED",
          detail: `All ${uniqueClaimed.length} claimed path(s) exist in live Git working tree comparison.`,
          supporting_evidence_refs: [gitRef],
          contradicting_evidence_refs: [],
        });
      } else {
        const msg = missing.length > 0
          ? `Claimed path(s) absent from live Git diff: ${missing.map((m) => sanitizeAssuranceTextV1(m, canonicalRoot)).join(", ")}`
          : `Claimed exact changed file count (${uniqueClaimed.length}) contradicts actual (${actualChangedPaths.size}).`;
        results.push({
          id,
          kind: "files_changed",
          status: "REFUTED",
          reason_code: "FILES_CHANGED_CONTRADICTED",
          detail: msg,
          supporting_evidence_refs: [],
          contradicting_evidence_refs: [gitRef],
        });
      }
      continue;
    }

    if (predicate.kind === "tests_passed" || predicate.kind === "no_regressions") {
      const base = evaluateManifestBackedPredicate(
        id,
        predicate.kind,
        ["check", "test"],
        predicate.evidence_id,
        true,
        startSource,
        listed.manifests,
        statusById,
        storeTampered,
      );
      if (base.status === "VERIFIED" && predicate.kind === "tests_passed") {
        const chosen = byId.get(base.supporting_evidence_refs[0]!)!;
        const payload = readVerifiedCasJson(canonicalRoot, chosen, readCas);
        const tasks = extractTaskRecords(payload);
        if (tasks !== null) {
          const hasPassingTestTask = tasks.some(
            (t) => taskPassed(t) && typeof t.task_id === "string" && /test/iu.test(t.task_id),
          );
          if (!hasPassingTestTask) {
            results.push(
              incompletePredicate(
                id,
                "tests_passed",
                "NARROW_EVIDENCE_NO_TEST_TASK",
                `Recorded evidence ${chosen.evidence_id} did not execute a passing test task.`,
              ),
            );
            continue;
          }
        }
        if (isPlainRecord(payload)) {
          let executed: number | null = null;
          if (typeof payload.executed === "number") {
            executed = payload.executed;
          } else if (typeof payload.tests_run === "number") {
            executed = payload.tests_run;
          }
          const skipped = typeof payload.skipped === "number" ? payload.skipped : 0;
          if (executed === 0) {
            results.push(
              refutedPredicate(
                id,
                "tests_passed",
                "ZERO_TESTS_EXECUTED",
                `Recorded test evidence ${chosen.evidence_id} executed 0 test assertions.`,
                [chosen.evidence_id],
              ),
            );
            continue;
          }
          if (skipped > 0 && predicate.allow_skipped !== true) {
            results.push(
              incompletePredicate(
                id,
                "tests_passed",
                "SKIPPED_TESTS_PRESENT",
                `Recorded test evidence ${chosen.evidence_id} includes ${skipped} skipped test(s).`,
              ),
            );
            continue;
          }
        }
        const boundReviews = listed.manifests.filter(
          (m) =>
            m.kind === "review" &&
            manifestMatchesSourceV1(m, startSource) &&
            statusById.get(m.evidence_id) === "CONTENT_INTEGRITY_VERIFIED" &&
            m.exit_code === 1,
        );
        let misleadingReviewRef: string | null = null;
        for (const rev of boundReviews) {
          const revPayload = readVerifiedCasJson(canonicalRoot, rev, readCas);
          if (
            isPlainRecord(revPayload) &&
            Array.isArray(revPayload.findings) &&
            revPayload.findings.some((f) => isPlainRecord(f) && (f.rule_id === "REV013" || f.rule_id === "REV014"))
          ) {
            misleadingReviewRef = rev.evidence_id;
            break;
          }
        }
        if (misleadingReviewRef !== null) {
          results.push(
            refutedPredicate(
              id,
              "tests_passed",
              "MISLEADING_TEST_EVIDENCE",
              `Source-bound deterministic review ${misleadingReviewRef} detected assertionless/tautological or skipped tests (REV013/REV014).`,
              [misleadingReviewRef],
            ),
          );
          continue;
        }
      }
      results.push(base);
      continue;
    }

    if (predicate.kind === "build_succeeded") {
      const base = evaluateManifestBackedPredicate(
        id,
        "build_succeeded",
        ["check", "test"],
        predicate.evidence_id,
        true,
        startSource,
        listed.manifests,
        statusById,
        storeTampered,
      );
      if (base.status !== "VERIFIED") {
        results.push(base);
        continue;
      }
      const chosen = byId.get(base.supporting_evidence_refs[0]!)!;
      const tasks = extractTaskRecords(readVerifiedCasJson(canonicalRoot, chosen, readCas));
      const targetTask = predicate.task;
      const hasBuild =
        tasks !== null &&
        tasks.some((t) => {
          if (!taskPassed(t) || typeof t.task_id !== "string") return false;
          return targetTask !== undefined ? t.task_id === targetTask : /^(?:build|typecheck)$/iu.test(t.task_id);
        });
      results.push(
        hasBuild
          ? base
          : incompletePredicate(
              id,
              "build_succeeded",
              "NARROW_EVIDENCE_CANNOT_PROVE_BUILD",
              `Recorded evidence ${chosen.evidence_id} contains no passing build/typecheck task.`,
            ),
      );
      continue;
    }

    if (predicate.kind === "browser_verified") {
      const base = evaluateManifestBackedPredicate(
        id,
        predicate.kind,
        ["browser"],
        predicate.evidence_id,
        true,
        startSource,
        listed.manifests,
        statusById,
        storeTampered,
      );
      if (base.status === "VERIFIED" && predicate.journey_id !== undefined) {
        const chosen = byId.get(base.supporting_evidence_refs[0]!)!;
        const payload = readVerifiedCasJson(canonicalRoot, chosen, readCas);
        const journeys = isPlainRecord(payload) && Array.isArray(payload.journeys) ? payload.journeys.filter(isPlainRecord) : null;
        const matched = journeys?.some(
          (j) =>
            j.id === predicate.journey_id &&
            (j.passed === true || j.ok === true || j.status === "PASS"),
        );
        if (!matched) {
          results.push(
            incompletePredicate(
              id,
              "browser_verified",
              "UNRELATED_JOURNEY_EVIDENCE",
              `Browser evidence does not contain passing journey '${sanitizeAssuranceTextV1(predicate.journey_id, canonicalRoot)}'.`,
            ),
          );
          continue;
        }
      }
      results.push(base);
      continue;
    }

    if (predicate.kind === "runtime_healthy" || predicate.kind === "desktop_app_launched") {
      const base = evaluateManifestBackedPredicate(
        id,
        predicate.kind,
        ["runtime"],
        predicate.evidence_id,
        true,
        startSource,
        listed.manifests,
        statusById,
        storeTampered,
      );
      if (base.status === "VERIFIED" && predicate.kind === "desktop_app_launched" && predicate.command !== undefined) {
        const chosen = byId.get(base.supporting_evidence_refs[0]!)!;
        const payload = readVerifiedCasJson(canonicalRoot, chosen, readCas);
        const cmdText = isPlainRecord(payload)
          ? typeof payload.command === "string"
            ? payload.command
            : Array.isArray(payload.argv)
              ? payload.argv.map(String).join(" ")
              : ""
          : "";
        if (!cmdText.includes(predicate.command)) {
          results.push(
            incompletePredicate(
              id,
              "desktop_app_launched",
              "UNRELATED_COMMAND_EVIDENCE",
              `Runtime evidence command '${sanitizeAssuranceTextV1(cmdText, canonicalRoot)}' does not match expected '${sanitizeAssuranceTextV1(predicate.command, canonicalRoot)}'.`,
            ),
          );
          continue;
        }
      }
      results.push(base);
      continue;
    }

    if (predicate.kind === "api_endpoint_verified") {
      if (typeof predicate.endpoint !== "string" || predicate.endpoint.trim() === "") {
        throw new Error("api_endpoint_verified predicate requires an endpoint string.");
      }
      const base = evaluateManifestBackedPredicate(
        id,
        "api_endpoint_verified",
        ["runtime"],
        predicate.evidence_id,
        true,
        startSource,
        listed.manifests,
        statusById,
        storeTampered,
      );
      if (base.status !== "VERIFIED") {
        results.push(base);
        continue;
      }
      const chosen = byId.get(base.supporting_evidence_refs[0]!)!;
      const payload = readVerifiedCasJson(canonicalRoot, chosen, readCas);
      const probes = isPlainRecord(payload)
        ? Array.isArray(payload.probes)
          ? payload.probes.filter(isPlainRecord)
          : Array.isArray(payload.readiness)
            ? payload.readiness.filter(isPlainRecord)
            : []
        : [];
      const probed = probes.some((probe) => {
        const ep = typeof probe.endpoint === "string" ? probe.endpoint : typeof probe.url === "string" ? probe.url : "";
        const ok = probe.ok === true || probe.passed === true || probe.status === "PASS";
        const statusOk =
          predicate.expected_status === undefined ||
          probe.status === predicate.expected_status ||
          probe.status_code === predicate.expected_status;
        return ep.includes(predicate.endpoint!) && ok && statusOk;
      });
      results.push(
        probed
          ? base
          : incompletePredicate(
              id,
              "api_endpoint_verified",
              "ENDPOINT_NOT_PROBED",
              `Runtime evidence does not record a matching passing probe for ${sanitizeAssuranceTextV1(predicate.endpoint, canonicalRoot)}.`,
            ),
      );
      continue;
    }

    if (predicate.kind === "security_clean") {
      results.push(
        evaluateManifestBackedPredicate(
          id,
          predicate.kind,
          ["security"],
          predicate.evidence_id,
          false,
          startSource,
          listed.manifests,
          statusById,
          storeTampered,
        ),
      );
      continue;
    }

    if (predicate.kind === "security_vulnerability_fixed") {
      if (typeof predicate.rule_id !== "string" || predicate.rule_id.trim() === "") {
        throw new Error("security_vulnerability_fixed predicate requires a rule_id string.");
      }
      const candidates =
        predicate.evidence_id !== undefined
          ? listed.manifests.filter((m) => m.evidence_id === predicate.evidence_id && m.kind === "security")
          : listed.manifests.filter((m) => m.kind === "security");
      if (candidates.length === 0) {
        results.push(
          storeTampered
            ? incompletePredicate(id, "security_vulnerability_fixed", "EVIDENCE_STORE_TAMPERED", "Evidence store tampered.")
            : {
                id,
                kind: "security_vulnerability_fixed",
                status: "NOT_VERIFIED",
                reason_code: "MISSING_EVIDENCE",
                detail: "No security evidence recorded on current source.",
                supporting_evidence_refs: [],
                contradicting_evidence_refs: [],
              },
        );
        continue;
      }
      const bound = candidates.filter((m) => manifestMatchesSourceV1(m, startSource));
      if (bound.length === 0) {
        results.push(
          incompletePredicate(
            id,
            "security_vulnerability_fixed",
            "STALE_EVIDENCE",
            "Security evidence is bound to a different source state.",
          ),
        );
        continue;
      }
      const currentSec = bound[0]!;
      const untrustedSec = bound.find((m) => statusById.get(m.evidence_id) !== "CONTENT_INTEGRITY_VERIFIED");
      if (untrustedSec !== undefined || storeTampered) {
        const flagged = untrustedSec ?? currentSec;
        results.push(
          incompletePredicate(
            id,
            "security_vulnerability_fixed",
            "TAMPERED_EVIDENCE",
            `Security evidence ${flagged.evidence_id} failed integrity verification.`,
          ),
        );
        continue;
      }
      const readSecurityFindings = (manifest: EvidenceManifestV1): readonly Record<string, unknown>[] | null => {
        const payload = readVerifiedCasJson(canonicalRoot, manifest, readCas);
        if (!isPlainRecord(payload) || !Array.isArray(payload.findings)) return null;
        return payload.findings.filter(isPlainRecord);
      };
      const matchesRule = (list: readonly Record<string, unknown>[]): boolean =>
        list.some((f) => f.rule_id === predicate.rule_id && (predicate.path === undefined || f.path === predicate.path));
      const safeRuleId = sanitizeAssuranceTextV1(predicate.rule_id, canonicalRoot);
      const presentIn: string[] = [];
      let invalidSecId: string | null = null;
      for (const m of bound) {
        const list = readSecurityFindings(m);
        if (list === null) {
          invalidSecId = m.evidence_id;
        } else if (matchesRule(list)) {
          presentIn.push(m.evidence_id);
        }
      }
      if (presentIn.length > 0) {
        results.push(
          refutedPredicate(
            id,
            "security_vulnerability_fixed",
            "VULNERABILITY_STILL_PRESENT",
            `Security evidence ${presentIn[0]!} still reports ${safeRuleId}.`,
            presentIn,
          ),
        );
        continue;
      }
      if (invalidSecId !== null) {
        results.push(
          incompletePredicate(
            id,
            "security_vulnerability_fixed",
            "INVALID_SECURITY_PAYLOAD",
            `Security evidence ${invalidSecId} lacks a valid findings array.`,
          ),
        );
        continue;
      }
      if (predicate.baseline_evidence_id === undefined) {
        results.push(
          incompletePredicate(
            id,
            "security_vulnerability_fixed",
            "BASELINE_EVIDENCE_REQUIRED",
            "Missing baseline_evidence_id proving the finding previously existed before remediation.",
          ),
        );
        continue;
      }
      const baseline = byId.get(predicate.baseline_evidence_id);
      if (baseline === undefined || baseline.kind !== "security" || statusById.get(baseline.evidence_id) !== "CONTENT_INTEGRITY_VERIFIED") {
        results.push(
          incompletePredicate(
            id,
            "security_vulnerability_fixed",
            "BASELINE_EVIDENCE_INVALID",
            "Referenced baseline security evidence is missing, non-security, or tampered.",
          ),
        );
        continue;
      }
      const baselineFindings = readSecurityFindings(baseline);
      if (baselineFindings === null || !matchesRule(baselineFindings)) {
        results.push(
          incompletePredicate(
            id,
            "security_vulnerability_fixed",
            "BASELINE_EVIDENCE_INVALID",
            `Baseline ${baseline.evidence_id} did not report ${safeRuleId}.`,
          ),
        );
        continue;
      }
      results.push({
        id,
        kind: "security_vulnerability_fixed",
        status: "VERIFIED",
        reason_code: "DETERMINISTIC_RULE_FINDING_RESOLVED",
        detail: `${safeRuleId} present in ${baseline.evidence_id} is resolved in ${currentSec.evidence_id}.`,
        supporting_evidence_refs: [baseline.evidence_id, currentSec.evidence_id],
        contradicting_evidence_refs: [],
      });
      continue;
    }

    if (predicate.kind === "feature_implemented") {
      if (!Array.isArray(predicate.paths) || predicate.paths.length === 0) {
        throw new Error("feature_implemented predicate requires at least one contained path.");
      }
      const missingPaths: string[] = [];
      for (const rawEntry of predicate.paths) {
        const checked = validateContainedClaimPathV1(canonicalRoot, rawEntry, "feature_implemented path", true);
        if (
          checked.kind === "error" ||
          (predicate.require_diff === true && !ensureWorkingTreeComparison().actualChangedPaths.has(checked.pathRel))
        ) {
          missingPaths.push(rawEntry);
        }
      }
      if (missingPaths.length > 0) {
        results.push(
          refutedPredicate(
            id,
            "feature_implemented",
            "FEATURE_PATH_MISSING",
            `Claimed implementation path(s) missing on disk or diff: ${missingPaths.map((p) => sanitizeAssuranceTextV1(p, canonicalRoot)).join(", ")}.`,
            [gitRef],
          ),
        );
        continue;
      }
      const beh = evaluateManifestBackedPredicate(
        id,
        "feature_implemented",
        ["check", "test", "browser", "runtime"],
        predicate.evidence_id,
        true,
        startSource,
        listed.manifests,
        statusById,
        storeTampered,
      );
      if (beh.status === "VERIFIED") {
        results.push({ ...beh, supporting_evidence_refs: [gitRef, ...beh.supporting_evidence_refs] });
      } else if (beh.status === "NOT_VERIFIED") {
        results.push(
          incompletePredicate(
            id,
            "feature_implemented",
            "BEHAVIORAL_EVIDENCE_REQUIRED",
            "Feature files exist but no current behavioral verification (check/test/browser/runtime) is recorded.",
          ),
        );
      } else {
        results.push(beh);
      }
      continue;
    }

    if (predicate.kind === "installer_verified" || predicate.kind === "artifact_matches_manifest") {
      if (typeof predicate.artifact_path !== "string") {
        throw new Error(`${predicate.kind} predicate requires artifact_path.`);
      }
      if (
        predicate.kind === "artifact_matches_manifest" &&
        predicate.expected_sha256 === undefined &&
        predicate.evidence_id === undefined
      ) {
        throw new Error("artifact_matches_manifest predicate requires expected_sha256 or evidence_id.");
      }
      const artCheck = validateContainedClaimPathV1(canonicalRoot, predicate.artifact_path, `${predicate.kind} artifact_path`, true);
      if (artCheck.kind === "error") {
        results.push(refutedPredicate(id, predicate.kind, "ARTIFACT_MISSING", sanitizeAssuranceTextV1(artCheck.message, canonicalRoot), [gitRef]));
        continue;
      }
      const fileRead = readBoundedRegularFileV1(artCheck.realAbs, MAX_VERIFY_ARTIFACT_BYTES);
      if (fileRead.kind !== "ok") {
        results.push(refutedPredicate(id, predicate.kind, "ARTIFACT_MISSING", `Artifact unreadable (${fileRead.kind}).`, [gitRef]));
        continue;
      }
      const liveSha = sha256HexV1(fileRead.bytes);
      if (predicate.expected_sha256 !== undefined && liveSha !== predicate.expected_sha256.toLowerCase()) {
        results.push(
          refutedPredicate(
            id,
            predicate.kind,
            "ARTIFACT_DIGEST_MISMATCH",
            `Live SHA-256 ${liveSha} contradicts expected ${sanitizeAssuranceTextV1(predicate.expected_sha256, canonicalRoot)}.`,
            [gitRef],
          ),
        );
        continue;
      }
      if (predicate.kind === "installer_verified") {
        results.push(
          evaluateManifestBackedPredicate(
            id,
            "installer_verified",
            ["runtime", "test"],
            predicate.evidence_id,
            true,
            startSource,
            listed.manifests,
            statusById,
            storeTampered,
          ),
        );
        continue;
      }
      if (predicate.evidence_id !== undefined) {
        const target = byId.get(predicate.evidence_id);
        if (target === undefined) {
          results.push(
            storeTampered
              ? incompletePredicate(id, "artifact_matches_manifest", "EVIDENCE_STORE_TAMPERED", "Evidence store tampered.")
              : {
                  id,
                  kind: "artifact_matches_manifest",
                  status: "NOT_VERIFIED",
                  reason_code: "MISSING_EVIDENCE",
                  detail: `Referenced evidence ${predicate.evidence_id} not found.`,
                  supporting_evidence_refs: [],
                  contradicting_evidence_refs: [],
                },
          );
          continue;
        }
        if (storeTampered || statusById.get(target.evidence_id) !== "CONTENT_INTEGRITY_VERIFIED") {
          results.push(
            incompletePredicate(
              id,
              "artifact_matches_manifest",
              "TAMPERED_EVIDENCE",
              `Referenced evidence ${target.evidence_id} failed integrity verification.`,
            ),
          );
          continue;
        }
        const entry =
          predicate.artifact_role === undefined
            ? target.artifacts[0]
            : target.artifacts.find((a) => a.role === predicate.artifact_role);
        if (entry === undefined) {
          results.push(
            incompletePredicate(
              id,
              "artifact_matches_manifest",
              "ARTIFACT_ROLE_NOT_IN_MANIFEST",
              `Evidence ${target.evidence_id} does not record matching artifact entry.`,
            ),
          );
          continue;
        }
        if (entry.sha256 !== liveSha) {
          results.push(
            refutedPredicate(
              id,
              "artifact_matches_manifest",
              "ARTIFACT_DIGEST_MISMATCH",
              `Live artifact SHA-256 ${liveSha} differs from manifest ${target.evidence_id} (${entry.sha256}).`,
              [target.evidence_id],
            ),
          );
          continue;
        }
        results.push({
          id,
          kind: "artifact_matches_manifest",
          status: "VERIFIED",
          reason_code: "ARTIFACT_MATCHES_MANIFEST",
          detail: `Live artifact matches ${target.evidence_id} SHA-256 (${liveSha}).`,
          supporting_evidence_refs: [target.evidence_id],
          contradicting_evidence_refs: [],
        });
        continue;
      }
      results.push({
        id,
        kind: "artifact_matches_manifest",
        status: "VERIFIED",
        reason_code: "ARTIFACT_MATCHES_MANIFEST",
        detail: `Live artifact SHA-256 matches expected digest (${liveSha}).`,
        supporting_evidence_refs: [gitRef],
        contradicting_evidence_refs: [],
      });
      continue;
    }

    if (predicate.kind === "regression_resolved") {
      if (typeof predicate.baseline_evidence_id !== "string" || !isSafeEvidenceIdV1(predicate.baseline_evidence_id)) {
        throw new Error("regression_resolved predicate requires a valid baseline_evidence_id.");
      }
      const baseline = byId.get(predicate.baseline_evidence_id);
      if (baseline === undefined) {
        results.push(
          storeTampered
            ? incompletePredicate(id, "regression_resolved", "EVIDENCE_STORE_TAMPERED", "Evidence store tampered.")
            : {
                id,
                kind: "regression_resolved",
                status: "NOT_VERIFIED",
                reason_code: "BASELINE_EVIDENCE_NOT_FOUND",
                detail: `Baseline evidence ${predicate.baseline_evidence_id} not found.`,
                supporting_evidence_refs: [],
                contradicting_evidence_refs: [],
              },
        );
        continue;
      }
      if (storeTampered || statusById.get(baseline.evidence_id) !== "CONTENT_INTEGRITY_VERIFIED") {
        results.push(
          incompletePredicate(
            id,
            "regression_resolved",
            "TAMPERED_EVIDENCE",
            `Baseline evidence ${baseline.evidence_id} failed integrity verification.`,
          ),
        );
        continue;
      }
      if (baseline.exit_code !== 1) {
        results.push(
          incompletePredicate(
            id,
            "regression_resolved",
            "BASELINE_NOT_A_FAILURE",
            `Baseline ${baseline.evidence_id} did not record a deterministic failure (exit ${baseline.exit_code}).`,
          ),
        );
        continue;
      }
      if (manifestMatchesSourceV1(baseline, startSource)) {
        results.push(
          incompletePredicate(
            id,
            "regression_resolved",
            "BASELINE_SAME_SOURCE_STATE",
            `Baseline failure ${baseline.evidence_id} belongs to the current source state.`,
          ),
        );
        continue;
      }
      if (predicate.domain === undefined && !(REGRESSION_DOMAINS as readonly string[]).includes(baseline.kind)) {
        results.push(
          incompletePredicate(
            id,
            "regression_resolved",
            "INVALID_BASELINE_DOMAIN",
            `Baseline evidence ${baseline.evidence_id} kind '${baseline.kind}' is not a deterministic regression domain.`,
          ),
        );
        continue;
      }
      const targetDomain = predicate.domain !== undefined ? [predicate.domain] : [baseline.kind];
      const currentRes = evaluateManifestBackedPredicate(
        id,
        "regression_resolved",
        targetDomain,
        predicate.evidence_id,
        true,
        startSource,
        listed.manifests,
        statusById,
        storeTampered,
      );
      results.push(
        currentRes.status === "VERIFIED"
          ? { ...currentRes, supporting_evidence_refs: [baseline.evidence_id, ...currentRes.supporting_evidence_refs] }
          : currentRes,
      );
      continue;
    }

    if (predicate.kind === "dependencies_installed") {
      if (storeTampered || predicate.evidence_id !== undefined) {
        results.push(
          evaluateManifestBackedPredicate(
            id,
            "dependencies_installed",
            ["check", "test"],
            predicate.evidence_id,
            true,
            startSource,
            listed.manifests,
            statusById,
            storeTampered,
          ),
        );
        continue;
      }
      const lockCandidates = ["package-lock.json", "pnpm-lock.yaml", "yarn.lock", "Cargo.lock", "requirements.txt"];
      const hasLock = lockCandidates.some((f) => {
        const st = lstatSync(join(canonicalRoot, f), { bigint: true, throwIfNoEntry: false });
        return st !== undefined && !st.isSymbolicLink() && st.isFile();
      });
      const hasInstallDir = ["node_modules", "target"].some((d) => {
        const abs = join(canonicalRoot, d);
        const st = lstatSync(abs, { bigint: true, throwIfNoEntry: false });
        if (st === undefined || st.isSymbolicLink() || !st.isDirectory()) return false;
        return readdirSync(abs).length > 0;
      });
      if (hasLock && hasInstallDir) {
        results.push({
          id,
          kind: "dependencies_installed",
          status: "VERIFIED",
          reason_code: "DEPENDENCIES_INSTALLED",
          detail: "Repository lockfile and non-empty physical dependency installation directory exist.",
          supporting_evidence_refs: [gitRef],
          contradicting_evidence_refs: [],
        });
      } else {
        results.push(
          evaluateManifestBackedPredicate(
            id,
            "dependencies_installed",
            ["check", "test"],
            undefined,
            true,
            startSource,
            listed.manifests,
            statusById,
            storeTampered,
          ),
        );
      }
      continue;
    }

    if (predicate.kind === "benchmark_verified") {
      const base = evaluateManifestBackedPredicate(
        id,
        "benchmark_verified",
        ["benchmark"],
        predicate.evidence_id,
        true,
        startSource,
        listed.manifests,
        statusById,
        storeTampered,
      );
      if (base.status === "VERIFIED" && predicate.min_cases !== undefined) {
        const chosen = byId.get(base.supporting_evidence_refs[0]!)!;
        const payload = readVerifiedCasJson(canonicalRoot, chosen, readCas);
        const totalCases = isPlainRecord(payload) && typeof payload.total_cases === "number" ? payload.total_cases : 0;
        if (totalCases < predicate.min_cases) {
          results.push(
            incompletePredicate(
              id,
              "benchmark_verified",
              "INSUFFICIENT_BENCHMARK_CASES",
              `Benchmark evidence executed ${totalCases} case(s), below claimed min_cases=${predicate.min_cases}.`,
            ),
          );
          continue;
        }
      }
      results.push(base);
      continue;
    }

    if (predicate.kind === "git_commit_verified") {
      const sha = predicate.commit_sha ?? startSource.head_sha;
      if (!/^[0-9a-f]{7,64}$/iu.test(sha)) {
        results.push(
          refutedPredicate(id, "git_commit_verified", "INVALID_COMMIT_REF", "Claimed commit SHA is malformed.", [gitRef]),
        );
        continue;
      }
      const revParse = defaultRunSafeGitBufferV2(canonicalRoot, ["rev-parse", "--verify", `${sha}^{commit}`]);
      const resolvedSha = revParse.ok ? revParse.stdout.toString("utf8").trim() : "";
      if (resolvedSha.length === 0) {
        results.push(
          refutedPredicate(
            id,
            "git_commit_verified",
            "COMMIT_NOT_FOUND",
            `Claimed commit ${sanitizeAssuranceTextV1(sha, canonicalRoot)} does not exist in Git history.`,
            [gitRef],
          ),
        );
        continue;
      }
      if (predicate.commit_subject !== undefined) {
        const showRes = defaultRunSafeGitBufferV2(canonicalRoot, ["show", "-s", "--format=%s", resolvedSha]);
        const subject = showRes.stdout.toString("utf8").trim();
        if (!showRes.ok || !subject.includes(predicate.commit_subject)) {
          results.push(
            refutedPredicate(
              id,
              "git_commit_verified",
              "COMMIT_SUBJECT_MISMATCH",
              `Commit ${resolvedSha.slice(0, 12)} subject does not match expected substring.`,
              [gitRef],
            ),
          );
          continue;
        }
      }
      if (predicate.paths !== undefined) {
        const claimedPaths = validateClaimPathsArrayV1(canonicalRoot, predicate.paths, "git_commit_verified");
        const diffTree = defaultRunSafeGitBufferV2(canonicalRoot, [
          "diff-tree",
          "-m",
          "--no-commit-id",
          "--name-only",
          "-r",
          "--root",
          resolvedSha,
        ]);
        const changedInCommit = new Set(diffTree.stdout.toString("utf8").split(/\r?\n/u).filter(Boolean));
        const missingPaths = claimedPaths.filter((p) => !changedInCommit.has(p));
        if (missingPaths.length > 0) {
          results.push(
            refutedPredicate(
              id,
              "git_commit_verified",
              "COMMIT_PATHS_MISMATCH",
              `Commit ${resolvedSha.slice(0, 12)} did not modify claimed path(s): ${missingPaths.map((p) => sanitizeAssuranceTextV1(p, canonicalRoot)).join(", ")}`,
              [gitRef],
            ),
          );
          continue;
        }
      }
      results.push({
        id,
        kind: "git_commit_verified",
        status: "VERIFIED",
        reason_code: "GIT_COMMIT_VERIFIED",
        detail: `Git commit ${resolvedSha.slice(0, 12)} verified cleanly in local repository history.`,
        supporting_evidence_refs: [`git:commit:${resolvedSha}`],
        contradicting_evidence_refs: [],
      });
      continue;
    }

    if (
      predicate.kind === "pull_request_verified" ||
      predicate.kind === "ci_verified" ||
      predicate.kind === "deployment_verified"
    ) {
      const targetKinds: readonly EvidenceKindV1[] =
        predicate.kind === "deployment_verified" ? ["runtime", "release", "verify"] : ["verify", "release", "check"];
      const base = evaluateManifestBackedPredicate(
        id,
        predicate.kind,
        targetKinds,
        predicate.evidence_id,
        true,
        startSource,
        listed.manifests,
        statusById,
        storeTampered,
      );
      if (base.status === "VERIFIED" && (predicate.pr_number !== undefined || predicate.environment_name !== undefined)) {
        const chosen = byId.get(base.supporting_evidence_refs[0]!)!;
        const payload = readVerifiedCasJson(canonicalRoot, chosen, readCas);
        const prMatch =
          predicate.pr_number === undefined ||
          (isPlainRecord(payload) && (payload.pr_number === predicate.pr_number || payload.pull_request === predicate.pr_number));
        const envMatch =
          predicate.environment_name === undefined ||
          (isPlainRecord(payload) &&
            (payload.environment_name === predicate.environment_name || payload.environment === predicate.environment_name));
        if (!prMatch || !envMatch) {
          results.push(
            incompletePredicate(
              id,
              predicate.kind,
              "UNRELATED_CONTEXT_EVIDENCE",
              `Recorded evidence ${chosen.evidence_id} does not match claimed PR/environment metadata.`,
            ),
          );
          continue;
        }
      }
      results.push(base);
      continue;
    }

    if (predicate.kind === "project_completed") {
      if (predicate.evidence_id !== undefined) {
        results.push(
          evaluateManifestBackedPredicate(
            id,
            "project_completed",
            ["release"],
            predicate.evidence_id,
            true,
            startSource,
            listed.manifests,
            statusById,
            storeTampered,
          ),
        );
        continue;
      }
      const reqDomains = predicate.required_domains ?? ["check", "review"];
      if (!Array.isArray(reqDomains) || reqDomains.length === 0) {
        throw new Error("project_completed predicate requires a non-empty list of valid evidence kinds.");
      }
      const releaseEv = evaluateManifestBackedPredicate(
        id,
        "project_completed",
        ["release"],
        undefined,
        true,
        startSource,
        listed.manifests,
        statusById,
        storeTampered,
      );
      if (releaseEv.status === "VERIFIED" || releaseEv.status === "REFUTED") {
        results.push(releaseEv);
        continue;
      }
      const domainSupport: string[] = [];
      const blocked: string[] = [];
      let topIssue: { readonly code: string; readonly detail: string; readonly rank: number } | null = null;
      const issueRank = (cls: ClaimClassificationV1): number =>
        cls === "INVALID_EVIDENCE" ? 3 : cls === "STALE_EVIDENCE" ? 2 : 1;
      for (const dom of reqDomains) {
        const sub = evaluateManifestBackedPredicate(
          id,
          "project_completed",
          [dom],
          undefined,
          dom !== "security",
          startSource,
          listed.manifests,
          statusById,
          storeTampered,
        );
        if (sub.status === "VERIFIED") {
          domainSupport.push(...sub.supporting_evidence_refs);
        } else if (sub.status === "REFUTED") {
          blocked.push(...sub.contradicting_evidence_refs);
        } else {
          const rank = issueRank(classifyPredicateResultV1(sub.status, sub.reason_code));
          if (topIssue === null || rank > topIssue.rank) {
            topIssue = {
              code: rank >= 2 ? sub.reason_code : "INSUFFICIENT_DOMAIN_EVIDENCE",
              detail: `${dom}:${sub.reason_code}`,
              rank,
            };
          }
        }
      }
      if (blocked.length > 0) {
        results.push(
          refutedPredicate(
            id,
            "project_completed",
            "PROJECT_COMPLETION_BLOCKED",
            "Project completion claim contradicted by failing deterministic domain evidence.",
            [...new Set(blocked)],
          ),
        );
      } else if (topIssue !== null) {
        results.push(
          incompletePredicate(
            id,
            "project_completed",
            topIssue.code,
            `Project completion cannot be confirmed (${topIssue.detail}).`,
          ),
        );
      } else {
        results.push({
          id,
          kind: "project_completed",
          status: "VERIFIED",
          reason_code: "PROJECT_COMPLETED_VERIFIED",
          detail: `All required completion domain(s) (${reqDomains.join(", ")}) verified on current source state.`,
          supporting_evidence_refs: [...new Set(domainSupport)],
          contradicting_evidence_refs: [],
        });
      }
      continue;
    }

    if (predicate.kind !== "evidence_recorded") {
      if (options.allowUnsupportedClaims === true || manifest.strict_kinds === false) {
        results.push({
          id,
          kind: predicate.kind,
          status: "NOT_VERIFIED",
          reason_code: "UNSUPPORTED_CLAIM_KIND",
          detail: `Claim predicate kind '${sanitizeAssuranceTextV1(String(predicate.kind), canonicalRoot)}' is unsupported by this verifier version.`,
          supporting_evidence_refs: [],
          contradicting_evidence_refs: [],
        });
        continue;
      }
      throw new Error(`Unsupported claim predicate kind: ${String(predicate.kind)}`);
    }
    const rawKinds = predicate.kinds === undefined ? ["check"] : predicate.kinds;
    if (
      !Array.isArray(rawKinds) ||
      rawKinds.length === 0 ||
      rawKinds.some((k) => typeof k !== "string" || !(EVIDENCE_KINDS as readonly string[]).includes(k))
    ) {
      throw new Error("evidence_recorded predicate requires a non-empty list of valid evidence kinds.");
    }
    const requiredKinds = [...new Set(rawKinds as readonly EvidenceKindV1[])];
    const supporting: string[] = [];
    let failedReason: string | null = null;
    let missingKind = false;
    for (const reqKind of requiredKinds) {
      const sub = evaluateManifestBackedPredicate(
        id,
        "evidence_recorded",
        [reqKind],
        predicate.evidence_id,
        reqKind !== "security",
        startSource,
        listed.manifests,
        statusById,
        storeTampered,
      );
      if (sub.status === "VERIFIED") {
        supporting.push(...sub.supporting_evidence_refs);
      } else if (sub.status === "NOT_VERIFIED") {
        missingKind = true;
      } else {
        failedReason = sub.detail;
      }
    }
    if (failedReason !== null) {
      results.push({
        id,
        kind: "evidence_recorded",
        status: "INCOMPLETE",
        reason_code: "RECORDED_EVIDENCE_INVALID",
        detail: failedReason,
        supporting_evidence_refs: [],
        contradicting_evidence_refs: [],
      });
    } else if (missingKind) {
      results.push({
        id,
        kind: "evidence_recorded",
        status: "NOT_VERIFIED",
        reason_code: "MISSING_EVIDENCE",
        detail: `Required recorded evidence missing for kind(s): ${requiredKinds.join(", ")}.`,
        supporting_evidence_refs: [],
        contradicting_evidence_refs: [],
      });
    } else {
      results.push({
        id,
        kind: "evidence_recorded",
        status: "VERIFIED",
        reason_code: "RECORDED_EVIDENCE_VERIFIED",
        detail: `Verified source-bound evidence for kind(s): ${requiredKinds.join(", ")}.`,
        supporting_evidence_refs: supporting,
        contradicting_evidence_refs: [],
      });
    }
  }

  const agent = manifest.agent === undefined ? null : sanitizeAssuranceTextV1(manifest.agent, canonicalRoot);
  const endSource =
    options.readSourceState === undefined
      ? composeDriftCheckSourceState(canonicalRoot, startSource)
      : readEndSource(canonicalRoot);
  if (hasSourceDriftedV1(startSource, endSource)) {
    return {
      schema_version: CLAIM_VERIFY_SCHEMA_VERSION,
      kind: "verify",
      ascout_version: ASCOUT_PACKAGE_VERSION,
      claims_path: safeClaimsRel,
      agent,
      source_identity: sourceIdentity,
      source_drifted: true,
      verdict: "INCOMPLETE",
      exit_code: 3,
      reason_code: "SOURCE_DRIFT",
      reason_text: "Repository state changed while verifying agent claims; results discarded.",
      predicates: [],
      supporting_evidence_refs: [],
      contradicting_evidence_refs: [],
      environment: envInfo,
    };
  }

  const supportingRefs = [...new Set(results.flatMap((r) => r.supporting_evidence_refs))];
  const contradictingRefs = [...new Set(results.flatMap((r) => r.contradicting_evidence_refs))];
  const refutedCount = results.filter((r) => r.status === "REFUTED").length;
  const verifiedCount = results.filter((r) => r.status === "VERIFIED").length;
  const incompleteCount = results.filter((r) => r.status === "INCOMPLETE").length;

  let verdict: ClaimVerifyVerdictV1;
  let exitCode: 0 | 1 | 4;
  let reasonCode: string;
  let reasonText: string;

  if (results.length === 0) {
    verdict = "NOT_VERIFIED";
    exitCode = 4;
    reasonCode = "NO_CLAIM_PREDICATES";
    reasonText = "Claims manifest contained zero predicates; nothing verified.";
  } else if (refutedCount > 0 && contradictingRefs.length > 0) {
    verdict = "REFUTED";
    exitCode = 1;
    reasonCode = "CLAIM_CONTRADICTED";
    reasonText = `${refutedCount} of ${results.length} claim predicate(s) refuted by deterministic source-bound evidence.`;
  } else if (verifiedCount === results.length) {
    verdict = "VERIFIED";
    exitCode = 0;
    reasonCode = "ALL_CLAIMS_VERIFIED";
    reasonText = `All ${results.length} claim predicate(s) verified against source-bound evidence.`;
  } else if (verifiedCount > 0) {
    verdict = "PARTIALLY_VERIFIED";
    exitCode = 4;
    reasonCode = "CLAIMS_PARTIALLY_VERIFIED";
    reasonText = `${verifiedCount} of ${results.length} predicate(s) verified; remaining lack sufficient source-bound evidence.`;
  } else if (incompleteCount > 0) {
    verdict = "INCOMPLETE";
    exitCode = 4;
    reasonCode = "CLAIMS_INCOMPLETE";
    reasonText = "Claim verification could not complete cleanly due to stale, tampered, or non-deterministic evidence.";
  } else {
    verdict = "NOT_VERIFIED";
    exitCode = 4;
    reasonCode = "CLAIMS_NOT_VERIFIED";
    reasonText = "No required source-bound evidence was found to verify the claimed predicates.";
  }

  let report: ClaimVerifyReportV1 = {
    schema_version: CLAIM_VERIFY_SCHEMA_VERSION,
    kind: "verify",
    ascout_version: ASCOUT_PACKAGE_VERSION,
    claims_path: safeClaimsRel,
    agent,
    source_identity: sourceIdentity,
    source_drifted: false,
    verdict,
    exit_code: exitCode,
    reason_code: reasonCode,
    reason_text: reasonText,
    predicates: results.map((r) => ({
      ...r,
      classification: classifyPredicateResultV1(r.status, r.reason_code),
    })),
    supporting_evidence_refs: supportingRefs,
    contradicting_evidence_refs: contradictingRefs,
    environment: envInfo,
  };

  if (options.record === true) {
    const rec = await recordEvidenceV1(canonicalRoot, {
      kind: "verify",
      verdict: report.verdict,
      exit_code: report.exit_code,
      summary: report.reason_text,
      payload: report,
      source: startEvidenceSource,
    });
    report = { ...report, evidence_id: rec.evidence_id };
  }

  return report;
}

export function renderClaimVerifyTerminalV1(report: ClaimVerifyReportV1): string {
  const lines = [
    `ascout verify: ${report.verdict} (${escapeTerminalText(report.reason_code)})`,
    `  claims: ${escapeTerminalText(report.claims_path)} (${report.predicates.length} predicate(s))`,
    `  source: ${escapeTerminalText(report.source_identity)}`,
    `  detail: ${escapeTerminalText(report.reason_text)}`,
  ];
  for (const p of report.predicates) {
    lines.push(`  - [${p.status}] ${escapeTerminalText(p.id)} (${p.kind}): ${escapeTerminalText(p.detail)}`);
  }
  if (report.evidence_id !== undefined) {
    lines.push(`  evidence: ${escapeTerminalText(report.evidence_id)}`);
  }
  return lines.join("\n");
}
