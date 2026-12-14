import { createHash } from "node:crypto";

export const EVIDENCE_SIDECAR_SCHEMA_VERSION = 2 as const;

export const EVIDENCE_OBJECT_KINDS_V2 = [
  "observation",
  "hypothesis",
  "finding",
  "claim",
  "evidence",
  "counterevidence",
  "verification",
  "acceptance",
] as const;

export type EvidenceObjectKindV2 = (typeof EVIDENCE_OBJECT_KINDS_V2)[number];

export const EVIDENCE_ENTITY_KINDS_V2 = [
  "repository",
  "scope",
  "policy",
  "environment",
  "tool",
  "execution",
  "observation",
  "artifact",
  "finding",
  "claim",
  "coverage",
  "verification",
  "receiptLink",
  "release",
] as const;

export type EvidenceEntityKindV2 = (typeof EVIDENCE_ENTITY_KINDS_V2)[number];

export const DERIVATION_EDGE_KINDS_V2 = [
  "produced-by",
  "copied-from",
  "projected-from",
  "selected-by",
  "computed-from",
  "fixture-derived-from",
  "judged-by",
] as const;

export type DerivationEdgeKindV2 = (typeof DERIVATION_EDGE_KINDS_V2)[number];

export interface EncodedSidecarKeyV2 {
  readonly schema_version: typeof EVIDENCE_SIDECAR_SCHEMA_VERSION;
  readonly entity_kind: EvidenceEntityKindV2;
  readonly canonical_key: string;
  readonly digest_sha256: string;
}

export interface ReceiptLinkRecordV2 {
  readonly schema_version: typeof EVIDENCE_SIDECAR_SCHEMA_VERSION;
  readonly receipt_bytes_digest: string;
  readonly assessment_bytes_digest: string;
  readonly sidecar_digest: string;
  readonly back_references_frozen: 0;
}

export interface SidecarNodeV2 {
  readonly id: string;
  readonly entity_kind: EvidenceEntityKindV2;
  readonly object_kind: EvidenceObjectKindV2;
  readonly payload_digest: string;
  readonly producer_family: string;
  readonly opinion_only: boolean;
  readonly head_sha?: string;
  readonly tree_digest?: string;
  readonly config_digest?: string;
  readonly policy_digest?: string;
  readonly domain?: string;
  readonly timestamp_ms?: number;
  readonly unknown_lineage?: boolean;
}

export interface SidecarEdgeV2 {
  readonly from: string;
  readonly to: string;
  readonly relation: DerivationEdgeKindV2;
  readonly failure_mode?: string;
}

export interface SidecarLineageOptionsV2 {
  readonly max_nodes?: number;
  readonly max_edges?: number;
}

export interface ValidatedSidecarGraphV2 {
  readonly schema_version: typeof EVIDENCE_SIDECAR_SCHEMA_VERSION;
  readonly nodes: ReadonlyMap<string, SidecarNodeV2>;
  readonly outgoing_by_node: ReadonlyMap<string, readonly SidecarEdgeV2[]>;
  readonly truncated: boolean;
  readonly truncation_reason: string | null;
}

export interface ExpectedApplicabilityContextV2 {
  readonly head_sha: string;
  readonly tree_digest: string;
  readonly config_digest: string;
  readonly policy_digest: string;
  readonly domain: string;
  readonly min_timestamp_ms?: number;
  readonly max_timestamp_ms?: number;
}

export interface ApplicabilityResultV2 {
  readonly observation_id: string;
  readonly status: "applicable" | "excluded_stale" | "excluded_domain" | "unresolved";
  readonly reason_code: string;
  readonly reason: string;
}

export type RootIndependenceClassV2 =
  | "independent_for_predicate"
  | "dependent"
  | "unknown";

export interface RootIndependenceGroupV2 {
  readonly root_id: string;
  readonly producer_family: string;
  readonly member_observation_ids: readonly string[];
  readonly opinion_only: boolean;
}

export interface RootIndependenceReportV2 {
  readonly failure_mode: string;
  readonly classification: RootIndependenceClassV2;
  readonly independent_root_ids: readonly string[];
  readonly independent_non_opinion_roots: readonly string[];
  readonly collapsed_groups: readonly RootIndependenceGroupV2[];
  readonly unknown_lineage_ids: readonly string[];
  readonly truncated: boolean;
}

const VALID_ENTITY_SET = new Set<string>(EVIDENCE_ENTITY_KINDS_V2);
const VALID_OBJECT_SET = new Set<string>(EVIDENCE_OBJECT_KINDS_V2);
const VALID_RELATION_SET = new Set<string>(DERIVATION_EDGE_KINDS_V2);

/**
 * Encodes a domain-separated, versioned, length-prefixed sidecar key and computes its SHA-256
 * digest while rejecting empty entity names or non-string fields.
 */
export function encodeTypedSidecarKeyV2(
  entityKind: EvidenceEntityKindV2,
  fields: readonly string[],
): EncodedSidecarKeyV2 {
  if (!VALID_ENTITY_SET.has(entityKind)) {
    throw new Error(`UNKNOWN_SIDECAR_ENTITY:${String(entityKind)}`);
  }
  const encodedFields: string[] = [];
  for (const field of fields) {
    encodedFields.push(`${Buffer.byteLength(field, "utf8")}:${field}`);
  }
  const canonicalKey = `ascout:sidecar:v2|${entityKind}|${encodedFields.length}|${encodedFields.join("|")}`;
  const digest = createHash("sha256").update(canonicalKey, "utf8").digest("hex");
  return {
    schema_version: EVIDENCE_SIDECAR_SCHEMA_VERSION,
    entity_kind: entityKind,
    canonical_key: canonicalKey,
    digest_sha256: digest,
  };
}

/**
 * Creates a digest-only external link to frozen `ReceiptV1` and `ClaimAssessmentV1` payloads
 * without mutating frozen bytes or inserting back-references.
 */
export function linkFrozenReceiptsByDigestV2(input: {
  readonly frozen_receipt_bytes: Uint8Array | string;
  readonly frozen_assessment_bytes: Uint8Array | string;
  readonly sidecar_digest: string;
}): ReceiptLinkRecordV2 {
  const receiptDigest = createHash("sha256").update(input.frozen_receipt_bytes).digest("hex");
  const assessmentDigest = createHash("sha256").update(input.frozen_assessment_bytes).digest("hex");
  return {
    schema_version: EVIDENCE_SIDECAR_SCHEMA_VERSION,
    receipt_bytes_digest: receiptDigest,
    assessment_bytes_digest: assessmentDigest,
    sidecar_digest: input.sidecar_digest,
    back_references_frozen: 0,
  };
}

function detectCycleFromNode(
  startId: string,
  adjacency: ReadonlyMap<string, readonly SidecarEdgeV2[]>,
  state: Map<string, 1 | 2>,
): boolean {
  state.set(startId, 1);
  const edges = adjacency.get(startId) ?? [];
  for (const edge of edges) {
    const nextState = state.get(edge.to);
    if (nextState === 1) {
      return true;
    }
    if (nextState === undefined && detectCycleFromNode(edge.to, adjacency, state)) {
      return true;
    }
  }
  state.set(startId, 2);
  return false;
}

/**
 * Builds and validates a bounded sidecar lineage DAG, enforcing uniqueness, parent resolution,
 * valid timestamps, acyclic derivation, and deterministic caps.
 */
export function buildSidecarLineageGraphV2(
  rawNodes: readonly SidecarNodeV2[],
  rawEdges: readonly SidecarEdgeV2[],
  options: SidecarLineageOptionsV2 = {},
): ValidatedSidecarGraphV2 {
  const maxNodes = options.max_nodes ?? 2000;
  const maxEdges = options.max_edges ?? 4000;
  let truncated = false;
  let truncationReason: string | null = null;

  const nodes = new Map<string, SidecarNodeV2>();
  for (const node of rawNodes) {
    if (!VALID_ENTITY_SET.has(node.entity_kind) || !VALID_OBJECT_SET.has(node.object_kind)) {
      throw new Error(`INVALID_NODE_KIND:${node.id}`);
    }
    if (
      node.timestamp_ms !== undefined &&
      (!Number.isFinite(node.timestamp_ms) || node.timestamp_ms < 0)
    ) {
      throw new Error(`IMPOSSIBLE_TIMESTAMP:${node.id}`);
    }
    const existing = nodes.get(node.id);
    if (existing !== undefined) {
      if (existing.payload_digest !== node.payload_digest) {
        throw new Error(`DUPLICATE_ID_PAYLOAD_MISMATCH:${node.id}`);
      }
      continue;
    }
    if (nodes.size >= maxNodes) {
      truncated = true;
      truncationReason = `node_cap_exceeded:${maxNodes}`;
      break;
    }
    nodes.set(node.id, node);
  }

  const outgoing = new Map<string, SidecarEdgeV2[]>();
  const seenEdges = new Set<string>();
  let edgeCount = 0;
  for (const edge of rawEdges) {
    if (!VALID_RELATION_SET.has(edge.relation)) {
      throw new Error(`INVALID_DERIVATION_RELATION:${String(edge.relation)}`);
    }
    if (!nodes.has(edge.from) || !nodes.has(edge.to)) {
      if (truncated) {
        continue;
      }
      throw new Error(`UNRESOLVED_PARENT:${edge.from}->${edge.to}`);
    }
    const edgeKey = `${edge.from}|${edge.relation}|${edge.to}|${edge.failure_mode ?? ""}`;
    if (seenEdges.has(edgeKey)) {
      continue;
    }
    if (edgeCount >= maxEdges) {
      truncated = true;
      truncationReason = truncationReason ?? `edge_cap_exceeded:${maxEdges}`;
      break;
    }
    seenEdges.add(edgeKey);
    edgeCount += 1;
    const list = outgoing.get(edge.from) ?? [];
    list.push(edge);
    outgoing.set(edge.from, list);
  }

  const state = new Map<string, 1 | 2>();
  for (const nodeId of nodes.keys()) {
    if (state.get(nodeId) === undefined && detectCycleFromNode(nodeId, outgoing, state)) {
      throw new Error(`CYCLE_DETECTED:${nodeId}`);
    }
  }

  return {
    schema_version: EVIDENCE_SIDECAR_SCHEMA_VERSION,
    nodes,
    outgoing_by_node: outgoing,
    truncated,
    truncation_reason: truncationReason,
  };
}

/**
 * Classifies whether a single observation applies to the exact candidate scope, is stale due to
 * source/tree/config/time drift, falls outside the claim domain, or has unresolved preconditions.
 */
export function classifyObservationApplicabilityV2(
  observation: SidecarNodeV2,
  expected: ExpectedApplicabilityContextV2,
): ApplicabilityResultV2 {
  if (
    observation.head_sha === undefined ||
    observation.tree_digest === undefined ||
    observation.config_digest === undefined
  ) {
    return {
      observation_id: observation.id,
      status: "unresolved",
      reason_code: "MISSING_SOURCE_IDENTITY",
      reason: "Observation omits head_sha, tree_digest, or config_digest.",
    };
  }
  if (
    observation.head_sha !== expected.head_sha ||
    observation.tree_digest !== expected.tree_digest ||
    observation.config_digest !== expected.config_digest
  ) {
    return {
      observation_id: observation.id,
      status: "excluded_stale",
      reason_code: "STALE_SOURCE_OR_CONFIG",
      reason: "Observation binds a different head_sha, tree_digest, or config_digest.",
    };
  }
  if (
    observation.timestamp_ms !== undefined &&
    ((expected.min_timestamp_ms !== undefined && observation.timestamp_ms < expected.min_timestamp_ms) ||
      (expected.max_timestamp_ms !== undefined && observation.timestamp_ms > expected.max_timestamp_ms))
  ) {
    return {
      observation_id: observation.id,
      status: "excluded_stale",
      reason_code: "OUTSIDE_TIME_WINDOW",
      reason: "Observation timestamp falls outside the frozen evaluation window.",
    };
  }
  if (observation.policy_digest === undefined || observation.domain === undefined) {
    return {
      observation_id: observation.id,
      status: "unresolved",
      reason_code: "MISSING_POLICY_OR_DOMAIN",
      reason: "Observation omits policy_digest or domain.",
    };
  }
  if (observation.policy_digest !== expected.policy_digest || observation.domain !== expected.domain) {
    return {
      observation_id: observation.id,
      status: "excluded_domain",
      reason_code: "DOMAIN_OR_POLICY_MISMATCH",
      reason: "Observation belongs to a different domain or policy digest.",
    };
  }
  return {
    observation_id: observation.id,
    status: "applicable",
    reason_code: "APPLICABLE",
    reason: "Observation matches candidate source, tree, config, policy, domain, and time window.",
  };
}

function resolveTraceRootsForNode(
  startId: string,
  graph: ValidatedSidecarGraphV2,
  failureMode: string,
): { readonly roots: readonly string[]; readonly hasUnknown: boolean } {
  const queue: string[] = [startId];
  const visited = new Set<string>();
  const roots: string[] = [];
  let hasUnknown = false;

  while (queue.length > 0) {
    const currentId = queue.shift()!;
    if (visited.has(currentId)) {
      continue;
    }
    visited.add(currentId);
    const node = graph.nodes.get(currentId);
    if (node === undefined || node.unknown_lineage === true) {
      hasUnknown = true;
      continue;
    }
    const allEdges = graph.outgoing_by_node.get(currentId) ?? [];
    const relevantEdges = allEdges.filter(
      (edge) => edge.failure_mode === undefined || edge.failure_mode === failureMode,
    );
    if (relevantEdges.length === 0) {
      roots.push(currentId);
      continue;
    }
    for (const edge of relevantEdges) {
      queue.push(edge.to);
    }
  }

  return {
    roots: Array.from(new Set(roots)).sort(),
    hasUnknown,
  };
}

/**
 * Computes failure-mode-specific root independence over derivation ancestry so copied advisories,
 * shared fallback indices, and missing lineage cannot manufacture independent support.
 */
export function evaluateRootIndependenceV2(
  graph: ValidatedSidecarGraphV2,
  observationIds: readonly string[],
  failureMode: string,
): RootIndependenceReportV2 {
  const opinionGroups = new Map<string, { producer_family: string; members: string[] }>();
  const nonOpinionEntries: {
    readonly obsId: string;
    readonly producer_family: string;
    readonly roots: readonly string[];
  }[] = [];
  const unknownLineageIds: string[] = [];

  for (const obsId of observationIds) {
    const node = graph.nodes.get(obsId);
    if (node === undefined || node.unknown_lineage === true) {
      unknownLineageIds.push(obsId);
      continue;
    }
    const traced = resolveTraceRootsForNode(obsId, graph, failureMode);
    if (traced.hasUnknown || traced.roots.length === 0) {
      unknownLineageIds.push(obsId);
      continue;
    }
    const nonOpinionRootIds: string[] = [];
    let allRootsOpinion = true;
    let family = node.producer_family;
    for (const rootId of traced.roots) {
      const rootNode = graph.nodes.get(rootId)!;
      if (!rootNode.opinion_only) {
        allRootsOpinion = false;
        nonOpinionRootIds.push(rootId);
      }
      family = rootNode.producer_family;
    }
    if (allRootsOpinion) {
      const opinionKey = `opinion:${family}:${traced.roots[0]!}`;
      const existing = opinionGroups.get(opinionKey);
      if (existing !== undefined) {
        existing.members.push(obsId);
      } else {
        opinionGroups.set(opinionKey, {
          producer_family: family,
          members: [obsId],
        });
      }
    } else {
      nonOpinionEntries.push({
        obsId,
        producer_family: family,
        roots: Array.from(new Set(nonOpinionRootIds)).sort(),
      });
    }
  }

  // Merge non-opinion observations whose non-opinion root sets intersect so subset overlap
  // (e.g. {det-1} vs {det-1, det-2}) never counts as two independent witnesses.
  const mergedNonOpinion: {
    roots: Set<string>;
    families: Set<string>;
    members: string[];
  }[] = [];
  for (const entry of nonOpinionEntries) {
    const overlappingIndices: number[] = [];
    for (let i = 0; i < mergedNonOpinion.length; i += 1) {
      const cluster = mergedNonOpinion[i]!;
      if (entry.roots.some((r) => cluster.roots.has(r))) {
        overlappingIndices.push(i);
      }
    }
    if (overlappingIndices.length === 0) {
      mergedNonOpinion.push({
        roots: new Set(entry.roots),
        families: new Set([entry.producer_family]),
        members: [entry.obsId],
      });
    } else {
      const targetIdx = overlappingIndices[0]!;
      const target = mergedNonOpinion[targetIdx]!;
      for (const r of entry.roots) target.roots.add(r);
      target.families.add(entry.producer_family);
      target.members.push(entry.obsId);
      for (let j = overlappingIndices.length - 1; j >= 1; j -= 1) {
        const mergeIdx = overlappingIndices[j]!;
        const extra = mergedNonOpinion[mergeIdx]!;
        for (const r of extra.roots) target.roots.add(r);
        for (const fam of extra.families) target.families.add(fam);
        target.members.push(...extra.members);
        mergedNonOpinion.splice(mergeIdx, 1);
      }
    }
  }

  const collapsedGroups: RootIndependenceGroupV2[] = [];
  const independentRootIds: string[] = [];
  const independentNonOpinionRoots: string[] = [];

  for (const cluster of mergedNonOpinion) {
    const rootKey = `root:${Array.from(cluster.roots).sort().join("+")}`;
    const sortedMembers = Array.from(new Set(cluster.members)).sort();
    collapsedGroups.push({
      root_id: rootKey,
      producer_family: Array.from(cluster.families).sort()[0]!,
      member_observation_ids: sortedMembers,
      opinion_only: false,
    });
    independentRootIds.push(rootKey);
    independentNonOpinionRoots.push(rootKey);
  }

  for (const [opinionKey, group] of opinionGroups.entries()) {
    const sortedMembers = Array.from(new Set(group.members)).sort();
    collapsedGroups.push({
      root_id: opinionKey,
      producer_family: group.producer_family,
      member_observation_ids: sortedMembers,
      opinion_only: true,
    });
    independentRootIds.push(opinionKey);
  }

  let classification: RootIndependenceClassV2 = "dependent";
  if (graph.truncated || (unknownLineageIds.length > 0 && independentRootIds.length === 0)) {
    classification = "unknown";
  } else if (independentNonOpinionRoots.length >= 2) {
    classification = "independent_for_predicate";
  }

  return {
    failure_mode: failureMode,
    classification,
    independent_root_ids: independentRootIds.sort(),
    independent_non_opinion_roots: independentNonOpinionRoots.sort(),
    collapsed_groups: collapsedGroups,
    unknown_lineage_ids: Array.from(new Set(unknownLineageIds)).sort(),
    truncated: graph.truncated,
  };
}
