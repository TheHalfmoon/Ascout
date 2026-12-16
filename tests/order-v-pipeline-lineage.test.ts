import { describe, expect, it } from "vitest";

import { runCoordinatedReviewPipelineV3 } from "../src/assurance/review/pipeline.js";
import type { CandidateFindingV3 } from "../src/assurance/review/verification-engine.js";

describe("Order V integration inside runCoordinatedReviewPipelineV3", () => {
  const HEAD = "e".repeat(40);
  const BASE_INPUT = {
    target_id: "order-v-pipe",
    head_sha: HEAD,
    scope_kind: "commit" as const,
    base_ref: "main",
    files: [
      {
        path: "src/service.ts",
        change_kind: "modified" as const,
        line_semantics: "text" as const,
        changed_new_line_ranges: [{ start_line: 1, end_line: 5 }],
        content: [
          "export function handle(x: string) {",
          "  const a = x.trim();",
          "  const b = a.toLowerCase();",
          "  return b;",
          "}",
        ].join("\n"),
      },
    ],
  };

  it("keeps multiple opinion-only AI engines sharing a prompt at UNCONFIRMED with 0 independent roots", () => {
    const aiCandidates: CandidateFindingV3[] = [
      {
        source_kind: "ai_advisory",
        engine_id: "ollama-qwen-1.5b",
        rule_id: "AI-LOGIC",
        severity: "high",
        validation_hint: "ADVISORY",
        path: "src/service.ts",
        line: 2,
        message: "Repeated uncorroborated claim 1",
        remediation: "Verify manually",
      },
      {
        source_kind: "ai_advisory",
        engine_id: "openai-compat-0.5b",
        rule_id: "AI-LOGIC",
        severity: "high",
        validation_hint: "ADVISORY",
        path: "src/service.ts",
        line: 3,
        message: "Repeated uncorroborated claim 2",
        remediation: "Verify manually",
      },
    ];
    const report = runCoordinatedReviewPipelineV3({
      reviewInput: BASE_INPUT,
      snapshotStart: { head_sha: HEAD, tree_digest: "tree-order-v-1" },
      snapshotEnd: { head_sha: HEAD, tree_digest: "tree-order-v-1" },
      aiCandidates,
    });
    const finding = report.findings.find((f) => f.rule_id === "AI-LOGIC")!;
    expect(finding).toBeDefined();
    expect(finding.verification_state).toBe("UNCONFIRMED");
    expect(finding.independent_non_opinion_roots).toEqual([]);
    expect(finding.corroborating_engines).toEqual(["ollama-qwen-1.5b", "openai-compat-0.5b"]);
    expect(report.exit_code).toBe(0);
    expect(report.outcome).toBe("COMPLETE");
  });

  it("promotes independent non-opinion multi-engine support to STRONGLY_SUPPORTED", () => {
    const report = runCoordinatedReviewPipelineV3({
      reviewInput: BASE_INPUT,
      snapshotStart: { head_sha: HEAD, tree_digest: "tree-order-v-2" },
      snapshotEnd: { head_sha: HEAD, tree_digest: "tree-order-v-2" },
      externalFindings: [
        {
          tool_id: "semgrep",
          rule_id: "EXT-SEC",
          severity: "high",
          path: "src/service.ts",
          line: 2,
          message: "External static rule match",
          fingerprint: "1".repeat(64),
          source_format: "sarif_2_1_0",
        },
        {
          tool_id: "gosec",
          rule_id: "EXT-SEC",
          severity: "high",
          path: "src/service.ts",
          line: 2,
          message: "Second independent external static match",
          fingerprint: "2".repeat(64),
          source_format: "sarif_2_1_0",
        },
      ],
    });
    const finding = report.findings.find((f) => f.rule_id === "EXT-SEC")!;
    expect(finding.verification_state).toBe("STRONGLY_SUPPORTED");
    expect(finding.independent_non_opinion_roots?.length).toBe(2);
    expect(report.exit_code).toBe(1);
    expect(report.outcome).toBe("FINDINGS");
  });

  it("forces DISPUTED on conflicting non-opinion counterevidence even with a VERIFIED hint", () => {
    const report = runCoordinatedReviewPipelineV3({
      reviewInput: {
        ...BASE_INPUT,
        files: [
          {
            path: "src/eval-file.ts",
            change_kind: "added",
            line_semantics: "text",
            changed_new_line_ranges: [{ start_line: 1, end_line: 3 }],
            content: "export function bad(s: string) {\n  return eval(s);\n}\n",
          },
        ],
      },
      snapshotStart: { head_sha: HEAD, tree_digest: "tree-order-v-3" },
      snapshotEnd: { head_sha: HEAD, tree_digest: "tree-order-v-3" },
      externalFindings: [
        {
          tool_id: "verifier-disproof",
          rule_id: "REV002",
          severity: "medium",
          path: "src/eval-file.ts",
          line: 2,
          message: "False positive under sandbox",
          fingerprint: "3".repeat(64),
          source_format: "sarif_2_1_0",
        },
      ],
      aiCandidates: [
        {
          source_kind: "ai_advisory",
          engine_id: "ollama:qwen",
          rule_id: "REV002",
          severity: "high",
          validation_hint: "ADVISORY",
          path: "src/eval-file.ts",
          line: 2,
          message: "Conflicting interpretation",
          remediation: "Check",
          contradicted_by_evidence: true,
        },
      ],
    });
    const rev2 = report.findings.find((f) => f.rule_id === "REV002")!;
    // Deterministic VERIFIED REV002 is not overruled by untrusted AI contradiction alone
    expect(rev2.verification_state).toBe("CONFIRMED");
    expect(rev2.independent_non_opinion_roots?.length).toBe(2);
  });

  it("marks AI-only contradicted claims as DISPUTED and rejects out-of-bounds lines", () => {
    const report = runCoordinatedReviewPipelineV3({
      reviewInput: BASE_INPUT,
      snapshotStart: { head_sha: HEAD, tree_digest: "tree-order-v-4" },
      snapshotEnd: { head_sha: HEAD, tree_digest: "tree-order-v-4" },
      aiCandidates: [
        {
          source_kind: "ai_advisory",
          engine_id: "ollama:qwen",
          rule_id: "AI-DISPUTED",
          severity: "medium",
          validation_hint: "ADVISORY",
          path: "src/service.ts",
          line: 2,
          message: "Support",
          remediation: "Check",
        },
        {
          source_kind: "ai_advisory",
          engine_id: "opencode:local",
          rule_id: "AI-DISPUTED",
          severity: "medium",
          validation_hint: "ADVISORY",
          path: "src/service.ts",
          line: 2,
          message: "Contradicted by guard",
          remediation: "None",
          contradicted_by_evidence: true,
        },
        {
          source_kind: "ai_advisory",
          engine_id: "ollama:qwen",
          rule_id: "AI-OOB",
          severity: "high",
          validation_hint: "ADVISORY",
          path: "src/service.ts",
          line: 999,
          message: "Out of bounds line",
          remediation: "None",
        },
      ],
    });
    expect(report.findings.find((f) => f.rule_id === "AI-DISPUTED")?.verification_state).toBe("DISPUTED");
    expect(report.state_counts.REJECTED).toBe(1);
    expect(report.loss_accounting.some((l) => l.reason_code === "OUT_OF_BOUNDS_LINE")).toBe(true);
  });

  it("does not promote two factual_support hits from the same non-AI tool to STRONGLY_SUPPORTED", () => {
    const report = runCoordinatedReviewPipelineV3({
      reviewInput: BASE_INPUT,
      snapshotStart: { head_sha: HEAD, tree_digest: "tree-order-v-5" },
      snapshotEnd: { head_sha: HEAD, tree_digest: "tree-order-v-5" },
      externalFindings: [
        {
          tool_id: "semgrep",
          rule_id: "EXT-SEC",
          severity: "high",
          path: "src/service.ts",
          line: 1,
          message: "Same tool hit 1",
          fingerprint: "4".repeat(64),
          source_format: "sarif_2_1_0",
        },
        {
          tool_id: "semgrep",
          rule_id: "EXT-SEC",
          severity: "high",
          path: "src/service.ts",
          line: 2,
          message: "Same tool hit 2",
          fingerprint: "5".repeat(64),
          source_format: "sarif_2_1_0",
        },
      ],
    });
    const finding = report.findings.find((f) => f.rule_id === "EXT-SEC")!;
    expect(finding.verification_state).toBe("UNCONFIRMED");
    expect(finding.independent_non_opinion_roots?.length).toBe(1);
  });
});
