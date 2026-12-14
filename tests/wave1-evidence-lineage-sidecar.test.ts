import { createHash } from "node:crypto";

import { describe, expect, it } from "vitest";

import {
  buildSidecarLineageGraphV2,
  classifyObservationApplicabilityV2,
  DERIVATION_EDGE_KINDS_V2,
  encodeTypedSidecarKeyV2,
  evaluateRootIndependenceV2,
  EVIDENCE_ENTITY_KINDS_V2,
  EVIDENCE_OBJECT_KINDS_V2,
  linkFrozenReceiptsByDigestV2,
  type SidecarNodeV2,
} from "../src/evidence/lineage-sidecar.js";

function makeObs(id: string, overrides: Partial<SidecarNodeV2> = {}): SidecarNodeV2 {
  return {
    id,
    entity_kind: "observation",
    object_kind: "observation",
    payload_digest: `sha256-${id}`,
    producer_family: `family-${id}`,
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

describe("wave1 evidence lineage sidecar (Order E)", () => {
  it("encodes domain-separated sidecar keys for all 14 entities and preserves frozen receipt bytes", () => {
    expect(EVIDENCE_OBJECT_KINDS_V2).toHaveLength(8);
    expect(EVIDENCE_ENTITY_KINDS_V2).toHaveLength(14);
    expect(DERIVATION_EDGE_KINDS_V2).toHaveLength(7);

    const encoded = encodeTypedSidecarKeyV2("observation", ["obs-1", "sha256:abc"]);
    expect(encoded.schema_version).toBe(2);
    expect(encoded.canonical_key).toBe("ascout:sidecar:v2|observation|2|5:obs-1|10:sha256:abc");
    expect(encoded.digest_sha256).toHaveLength(64);
    expect(() => encodeTypedSidecarKeyV2("bad" as "observation", ["x"])).toThrow(/UNKNOWN_SIDECAR_ENTITY/);

    const receiptBytes = Buffer.from("{\"frozen\":1}\n", "utf8");
    const assessmentBytes = "{\"assessed\":1}\n";
    const snapshotBefore = Buffer.from(receiptBytes);
    const link = linkFrozenReceiptsByDigestV2({
      frozen_receipt_bytes: receiptBytes,
      frozen_assessment_bytes: assessmentBytes,
      sidecar_digest: encoded.digest_sha256,
    });
    expect(Buffer.compare(receiptBytes, snapshotBefore)).toBe(0);
    expect(link.receipt_bytes_digest).toBe(createHash("sha256").update(receiptBytes).digest("hex"));
    expect(link.assessment_bytes_digest).toBe(createHash("sha256").update(assessmentBytes).digest("hex"));
    expect(link.back_references_frozen).toBe(0);
  });

  it("enforces DAG acyclicity, payload uniqueness, unresolved parents, timestamps, and caps", () => {
    const n1 = makeObs("n1");
    const n2 = makeObs("n2");
    const g = buildSidecarLineageGraphV2(
      [n1, { ...n1 }, n2],
      [
        { from: "n1", to: "n2", relation: "produced-by" },
        { from: "n1", to: "n2", relation: "produced-by" },
      ],
    );
    expect(g.nodes.size).toBe(2);
    expect(g.truncated).toBe(false);

    expect(() =>
      buildSidecarLineageGraphV2([n1, { ...n1, payload_digest: "different" }], []),
    ).toThrow(/DUPLICATE_ID_PAYLOAD_MISMATCH/);
    expect(() =>
      buildSidecarLineageGraphV2([{ ...n1, timestamp_ms: -5 }], []),
    ).toThrow(/IMPOSSIBLE_TIMESTAMP/);
    expect(() =>
      buildSidecarLineageGraphV2([{ ...n1, object_kind: "bad" as "observation" }], []),
    ).toThrow(/INVALID_NODE_KIND/);
    expect(() =>
      buildSidecarLineageGraphV2([n1], [{ from: "n1", to: "n2", relation: "bad" as "produced-by" }]),
    ).toThrow(/INVALID_DERIVATION_RELATION/);
    expect(() =>
      buildSidecarLineageGraphV2([n1], [{ from: "n1", to: "missing", relation: "copied-from" }]),
    ).toThrow(/UNRESOLVED_PARENT/);
    expect(() =>
      buildSidecarLineageGraphV2(
        [n1, n2],
        [
          { from: "n1", to: "n2", relation: "copied-from" },
          { from: "n2", to: "n1", relation: "projected-from" },
        ],
      ),
    ).toThrow(/CYCLE_DETECTED/);

    const truncNodes = buildSidecarLineageGraphV2(
      [n1, n2],
      [{ from: "n1", to: "n2", relation: "selected-by" }],
      { max_nodes: 1 },
    );
    expect(truncNodes.truncated).toBe(true);
    expect(truncNodes.truncation_reason).toBe("node_cap_exceeded:1");

    const truncEdges = buildSidecarLineageGraphV2(
      [n1, n2, makeObs("n3")],
      [
        { from: "n1", to: "n2", relation: "computed-from" },
        { from: "n2", to: "n3", relation: "fixture-derived-from" },
      ],
      { max_edges: 1 },
    );
    expect(truncEdges.truncated).toBe(true);
    expect(truncEdges.truncation_reason).toBe("edge_cap_exceeded:1");
  });

  it("classifies observation applicability and collapses shared ancestry per failure mode", () => {
    const ctx = {
      head_sha: "h1",
      tree_digest: "t1",
      config_digest: "c1",
      policy_digest: "p1",
      domain: "review",
      min_timestamp_ms: 500,
      max_timestamp_ms: 2000,
    };

    expect(classifyObservationApplicabilityV2(makeObs("a"), ctx).status).toBe("applicable");
    expect(
      classifyObservationApplicabilityV2(makeObs("b", { head_sha: undefined }), ctx).status,
    ).toBe("unresolved");
    expect(
      classifyObservationApplicabilityV2(makeObs("c", { head_sha: "old" }), ctx).status,
    ).toBe("excluded_stale");
    expect(
      classifyObservationApplicabilityV2(makeObs("d", { timestamp_ms: 100 }), ctx).status,
    ).toBe("excluded_stale");
    expect(
      classifyObservationApplicabilityV2(makeObs("e", { timestamp_ms: 9999 }), ctx).status,
    ).toBe("excluded_stale");
    expect(
      classifyObservationApplicabilityV2(makeObs("f", { policy_digest: undefined }), ctx).status,
    ).toBe("unresolved");
    expect(
      classifyObservationApplicabilityV2(makeObs("g", { domain: "security" }), ctx).status,
    ).toBe("excluded_domain");

    // Case 1: two advisories copied from same opinion root collapse to 1 opinion root -> dependent
    const rootOpinion = makeObs("root-ai", { producer_family: "llm", opinion_only: true });
    const adv1 = makeObs("adv-1", { producer_family: "engine-a", opinion_only: true });
    const adv2 = makeObs("adv-2", { producer_family: "engine-b", opinion_only: true });
    // Case 2: two independent non-opinion roots -> independent_for_predicate
    const det1 = makeObs("det-1", { producer_family: "ts-compiler", opinion_only: false });
    const det2 = makeObs("det-2", { producer_family: "runtime-probe", opinion_only: false });
    // Case 3: shared graph index root -> dependent for "alias_resolution"
    const idxRoot = makeObs("idx-root", { producer_family: "syag-index", opinion_only: false });
    const proj1 = makeObs("proj-1", { producer_family: "exporter-a", opinion_only: false });
    const proj2 = makeObs("proj-2", { producer_family: "exporter-b", opinion_only: false });
    const unk = makeObs("unk", { unknown_lineage: true });
    const midA = makeObs("mid-a", { producer_family: "compiler-mid-a", opinion_only: false });
    const midB = makeObs("mid-b", { producer_family: "compiler-mid-b", opinion_only: false });
    const diamond = makeObs("diamond", { producer_family: "diamond-obs", opinion_only: false });
    const childOfUnk = makeObs("child-unk", { producer_family: "wrapper", opinion_only: false });

    const graph = buildSidecarLineageGraphV2(
      [rootOpinion, adv1, adv2, det1, det2, idxRoot, proj1, proj2, unk, midA, midB, diamond, childOfUnk],
      [
        { from: "adv-1", to: "root-ai", relation: "copied-from", failure_mode: "semantic_defect" },
        { from: "adv-2", to: "root-ai", relation: "judged-by", failure_mode: "semantic_defect" },
        { from: "proj-1", to: "idx-root", relation: "projected-from", failure_mode: "alias_resolution" },
        { from: "proj-2", to: "idx-root", relation: "projected-from", failure_mode: "alias_resolution" },
        { from: "diamond", to: "mid-a", relation: "computed-from", failure_mode: "semantic_defect" },
        { from: "diamond", to: "mid-b", relation: "computed-from", failure_mode: "semantic_defect" },
        { from: "mid-a", to: "det-1", relation: "produced-by", failure_mode: "semantic_defect" },
        { from: "mid-b", to: "det-1", relation: "produced-by", failure_mode: "semantic_defect" },
        { from: "child-unk", to: "unk", relation: "computed-from", failure_mode: "semantic_defect" },
      ],
    );

    const diamondRep = evaluateRootIndependenceV2(graph, ["diamond"], "semantic_defect");
    expect(diamondRep.independent_non_opinion_roots).toEqual(["root:det-1"]);

    const childUnkRep = evaluateRootIndependenceV2(graph, ["child-unk"], "semantic_defect");
    expect(childUnkRep.classification).toBe("unknown");
    expect(childUnkRep.unknown_lineage_ids).toEqual(["child-unk"]);

    const opinionOnlyRep = evaluateRootIndependenceV2(graph, ["adv-1", "adv-2"], "semantic_defect");
    expect(opinionOnlyRep.classification).toBe("dependent");
    expect(opinionOnlyRep.independent_root_ids).toEqual(["opinion:llm:root-ai"]);
    expect(opinionOnlyRep.independent_non_opinion_roots).toEqual([]);

    const sharedIndexRep = evaluateRootIndependenceV2(graph, ["proj-1", "proj-2"], "alias_resolution");
    expect(sharedIndexRep.classification).toBe("dependent");
    expect(sharedIndexRep.independent_non_opinion_roots).toEqual(["root:idx-root"]);

    const indepRep = evaluateRootIndependenceV2(graph, ["det-1", "det-2"], "semantic_defect");
    expect(indepRep.classification).toBe("independent_for_predicate");
    expect(indepRep.independent_non_opinion_roots).toEqual(["root:det-1", "root:det-2"]);

    // Subset/overlapping non-opinion roots (e.g. {det-1} vs {det-1, det-2}) collapse to 1 group -> dependent
    const overlapA = makeObs("overlap-a", { producer_family: "tool-a", opinion_only: false });
    const overlapB = makeObs("overlap-b", { producer_family: "tool-b", opinion_only: false });
    const overlapC = makeObs("overlap-c", { producer_family: "tool-c", opinion_only: false });
    const overlapGraph = buildSidecarLineageGraphV2(
      [det1, det2, overlapA, overlapB, overlapC],
      [
        { from: "overlap-a", to: "det-1", relation: "computed-from", failure_mode: "semantic_defect" },
        { from: "overlap-b", to: "det-1", relation: "computed-from", failure_mode: "semantic_defect" },
        { from: "overlap-b", to: "det-2", relation: "computed-from", failure_mode: "semantic_defect" },
        { from: "overlap-c", to: "det-2", relation: "computed-from", failure_mode: "semantic_defect" },
      ],
    );
    const overlapRep = evaluateRootIndependenceV2(
      overlapGraph,
      ["overlap-a", "overlap-c", "overlap-b"],
      "semantic_defect",
    );
    expect(overlapRep.classification).toBe("dependent");
    expect(overlapRep.independent_non_opinion_roots).toEqual(["root:det-1+det-2"]);

    // Truncated graph with >=2 apparent roots cannot return independent_for_predicate
    const truncIndepGraph = buildSidecarLineageGraphV2(
      [det1, det2, makeObs("extra-truncated")],
      [],
      { max_nodes: 2 },
    );
    const truncIndepRep = evaluateRootIndependenceV2(truncIndepGraph, ["det-1", "det-2"], "semantic_defect");
    expect(truncIndepRep.truncated).toBe(true);
    expect(truncIndepRep.classification).toBe("unknown");

    const unknownRep = evaluateRootIndependenceV2(graph, ["unk", "missing-id"], "semantic_defect");
    expect(unknownRep.classification).toBe("unknown");
    expect(unknownRep.unknown_lineage_ids).toEqual(["missing-id", "unk"]);
  });
});
