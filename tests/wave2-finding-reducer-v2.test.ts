import { describe, expect, it } from "vitest";

import { buildSidecarLineageGraphV2, type SidecarNodeV2 } from "../src/evidence/lineage-sidecar.js";
import { reduceFindingStateV2, type FindingCandidateSpecV2, type FindingEvidenceRecordV2 } from "../src/assurance/review/finding-reducer-v2.js";

function obs(id: string, overrides: Partial<SidecarNodeV2> = {}): SidecarNodeV2 {
  return {
    id,
    entity_kind: "observation",
    object_kind: "observation",
    payload_digest: `sha256-${id}`,
    producer_family: `fam-${id}`,
    opinion_only: false,
    head_sha: "h1",
    tree_digest: "t1",
    config_digest: "c1",
    policy_digest: "p1",
    domain: "review",
    timestamp_ms: 1000,
    ...overrides,
  };
}

const CTX = {
  head_sha: "h1",
  tree_digest: "t1",
  config_digest: "c1",
  policy_digest: "p1",
  domain: "review",
  min_timestamp_ms: 500,
  max_timestamp_ms: 2000,
};

const BASE_CAND: FindingCandidateSpecV2 = {
  rule_id: "SEC001",
  subject_path: "src/app.ts",
  start_line: 10,
  max_line: 50,
  symbol: "handleAuth",
  condition: "missing-token-check",
  failure_mode: "semantic_defect",
  required_obligation_ids: ["obl-1"],
};

describe("wave2 Order V finding-state reducer and non-destructive instances", () => {
  it("resolves all 4 historical finding-probe cases across permutations and enforces priority rules", () => {
    const aiRoot = obs("ai-root", { producer_family: "llm", opinion_only: true });
    const ai1 = obs("ai-1", { producer_family: "eng-a", opinion_only: true });
    const ai2 = obs("ai-2", { producer_family: "eng-b", opinion_only: true });
    const detA = obs("det-a", { producer_family: "static-a", opinion_only: false });
    const detB = obs("det-b", { producer_family: "runtime-b", opinion_only: false });
    const counterSame = obs("ctr-same", { producer_family: "test-c", opinion_only: false });
    const counterStale = obs("ctr-stale", { head_sha: "h0", producer_family: "old-test", opinion_only: false });
    const disproof = obs("disproof", { producer_family: "ast-pred", opinion_only: false });
    const unresolvedObs = obs("unres", { policy_digest: undefined });

    const graph = buildSidecarLineageGraphV2(
      [aiRoot, ai1, ai2, detA, detB, counterSame, counterStale, disproof, unresolvedObs],
      [
        { from: "ai-1", to: "ai-root", relation: "copied-from", failure_mode: "semantic_defect" },
        { from: "ai-2", to: "ai-root", relation: "judged-by", failure_mode: "semantic_defect" },
      ],
    );

    // Probe 1 & 2: 1 advisory OR duplicate advisory under another engine ID -> UNCONFIRMED + probability suppressed
    const dupAdv = reduceFindingStateV2(
      BASE_CAND,
      [
        { observation: ai1, role: "opinion_advisory" },
        { observation: ai2, role: "opinion_advisory" },
      ],
      graph,
      CTX,
    );
    expect(dupAdv.state).toBe("UNCONFIRMED");
    expect(dupAdv.display_confidence_suppressed).toBe(true);
    expect(dupAdv.probability).toBeNull();

    // Probe 3: VERIFIED hint + applicable counterevidence -> DISPUTED regardless of input order
    const conflictA: FindingEvidenceRecordV2[] = [
      { observation: detA, role: "obligation_witness", obligation_id: "obl-1", verified_hint: true },
      { observation: counterSame, role: "counterevidence" },
    ];
    const rA = reduceFindingStateV2(BASE_CAND, conflictA, graph, CTX);
    const rB = reduceFindingStateV2(BASE_CAND, [...conflictA].reverse(), graph, CTX);
    expect(rA.state).toBe("DISPUTED");
    expect(rB.state).toBe("DISPUTED");
    expect(rA.conflict_observation_ids).toEqual(["ctr-same"]);

    // Stale counterevidence on prior head h0 is excluded by applicability -> CONFIRMED once obl-1 met
    const withStaleCounter = reduceFindingStateV2(
      { ...BASE_CAND, prior_revision_state: "DISPUTED" },
      [
        { observation: detA, role: "obligation_witness", obligation_id: "obl-1" },
        { observation: counterStale, role: "counterevidence" },
      ],
      graph,
      CTX,
    );
    expect(withStaleCounter.state).toBe("CONFIRMED");
    expect(withStaleCounter.transition_from_prior).toBe("recomputed_from:DISPUTED");
    expect(withStaleCounter.loss_accounting.some((l) => l.kind === "observation_excluded")).toBe(true);

    // Probe 4: invalid line -> REJECTED with loss record
    const invalidLine = reduceFindingStateV2({ ...BASE_CAND, start_line: 999 }, [], graph, CTX);
    expect(invalidLine.state).toBe("REJECTED");
    expect(invalidLine.loss_accounting[0]?.kind).toBe("candidate_rejected");

    // Step 2: applicable deterministic disproof + competing factual support -> DISPUTED (never CONFIRMED)
    const disproofConflict = reduceFindingStateV2(
      BASE_CAND,
      [
        { observation: detA, role: "obligation_witness", obligation_id: "obl-1" },
        { observation: disproof, role: "deterministic_disproof" },
      ],
      graph,
      CTX,
    );
    expect(disproofConflict.state).toBe("DISPUTED");
    expect(disproofConflict.conflict_observation_ids).toEqual(["disproof"]);

    // Step 3: deterministic disproof without factual support -> REJECTED
    const disproved = reduceFindingStateV2(
      BASE_CAND,
      [{ observation: disproof, role: "deterministic_disproof" }],
      graph,
      CTX,
    );
    expect(disproved.state).toBe("REJECTED");
    expect(disproved.state_reason).toContain("DETERMINISTIC_DISPROOF");

    // Step 4 blocked on truncated lineage graph
    const truncGraph = buildSidecarLineageGraphV2([detA, detB], [], { max_nodes: 1 });
    const blockedTrunc = reduceFindingStateV2(
      BASE_CAND,
      [{ observation: detA, role: "obligation_witness", obligation_id: "obl-1" }],
      truncGraph,
      CTX,
    );
    expect(blockedTrunc.state).toBe("UNCONFIRMED");

    // Step 1 rejects non-integer max_line
    expect(
      reduceFindingStateV2({ ...BASE_CAND, max_line: Number.NaN }, [], graph, CTX).state,
    ).toBe("REJECTED");

    // Step 5: EXTERNALLY_UNTESTABLE
    const extUntestable = reduceFindingStateV2(
      { ...BASE_CAND, required_obligation_ids: ["obl-1", "obl-2"], external_prerequisite_untestable: "kms-hsm" },
      [{ observation: detA, role: "obligation_witness", obligation_id: "obl-1" }],
      graph,
      CTX,
    );
    expect(extUntestable.state).toBe("EXTERNALLY_UNTESTABLE");
    expect(extUntestable.missing_external_prerequisite).toBe("kms-hsm");

    // Step 6: STRONGLY_SUPPORTED (>= 2 independent non-opinion roots, missing full obl-2)
    const strongly = reduceFindingStateV2(
      { ...BASE_CAND, required_obligation_ids: ["obl-1", "obl-2"] },
      [
        { observation: detA, role: "factual_support" },
        { observation: detB, role: "factual_support" },
      ],
      graph,
      CTX,
    );
    expect(strongly.state).toBe("STRONGLY_SUPPORTED");
    expect(strongly.independent_non_opinion_roots).toEqual(["root:det-a", "root:det-b"]);

    // Unresolved applicability blocks CONFIRMED and keeps UNCONFIRMED
    const unresBlocked = reduceFindingStateV2(
      BASE_CAND,
      [
        { observation: detA, role: "obligation_witness", obligation_id: "obl-1" },
        { observation: unresolvedObs, role: "factual_support" },
      ],
      graph,
      CTX,
    );
    expect(unresBlocked.state).toBe("UNCONFIRMED");

    // Distinct defects on adjacent lines keep distinct instance IDs while sharing continuity when same condition/line moved
    const line11 = reduceFindingStateV2({ ...BASE_CAND, start_line: 11, symbol: undefined }, [], graph, CTX);
    const line12 = reduceFindingStateV2({ ...BASE_CAND, start_line: 12, symbol: undefined }, [], graph, CTX);
    expect(line11.instance_id).not.toBe(line12.instance_id);
    expect(line11.continuity_key).toBe(line12.continuity_key);
  });
});
