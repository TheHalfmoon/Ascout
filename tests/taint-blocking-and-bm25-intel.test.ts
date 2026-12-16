import { describe, expect, it } from "vitest";

import { runCoordinatedReviewPipelineV3 } from "../src/assurance/review/pipeline.js";
import { parseFileIntelV1 } from "../src/intelligence/parsers.js";
import {
  buildRepoIntelligenceGraphV1,
  computeModuleClustersV1,
  retrieveReviewContextV1,
  scoreFileRelevanceBm25V1,
} from "../src/intelligence/graph-engine.js";

function reviewSingleFile(path: string, content: string) {
  const lines = content.split("\n");
  const head = "a".repeat(40);
  const digest = "d".repeat(64);
  return runCoordinatedReviewPipelineV3({
    reviewInput: {
      target_id: "taint-bm25-test",
      head_sha: head,
      scope_kind: "commit",
      base_ref: "main",
      files: [
        {
          path,
          change_kind: "added",
          line_semantics: "text",
          changed_new_line_ranges: [{ start_line: 1, end_line: lines.length }],
          content,
        },
      ],
    },
    snapshotStart: { head_sha: head, tree_digest: digest },
    snapshotEnd: { head_sha: head, tree_digest: digest },
  });
}

describe("Blocking taint/multi-lang rules and Orcel/Syag-inspired graph intelligence", () => {
  it("classifies unambiguous XSS, path traversal, SSRF, SQL002, Go TLS, Java exec/deser as blocking while keeping clean counterexamples FP-free", () => {
    const xssBad = reviewSingleFile(
      "src/ui/render.ts",
      "export function mount(target: HTMLElement, rawHtml: string) {\n  target.innerHTML = rawHtml;\n}\n",
    );
    expect(xssBad.exit_code).toBe(1);
    expect(xssBad.findings.some((f) => f.rule_id === "TAINT004" && f.blocking)).toBe(true);

    const xssSafe = reviewSingleFile(
      "src/ui/safe_render.ts",
      "export function mount(target: HTMLElement, rawHtml: string) {\n  target.innerHTML = escapeHtml(rawHtml);\n}\n",
    );
    expect(xssSafe.exit_code).toBe(0);
    expect(xssSafe.findings).toHaveLength(0);

    const pathBad = reviewSingleFile(
      "src/files/read.ts",
      'import { readFileSync } from "node:fs";\nexport function load(relPath: string): string {\n  return readFileSync(`/var/uploads/${relPath}`, "utf8");\n}\n',
    );
    expect(pathBad.exit_code).toBe(1);
    expect(pathBad.findings.some((f) => f.rule_id === "TAINT005" && f.blocking)).toBe(true);

    const pathSafe = reviewSingleFile(
      "src/files/safe_read.ts",
      'import { readFileSync } from "node:fs";\nimport { basename, join } from "node:path";\nexport function load(root: string, name: string): string {\n  return readFileSync(join(root, basename(name)), "utf8");\n}\n',
    );
    expect(pathSafe.exit_code).toBe(0);
    expect(pathSafe.findings).toHaveLength(0);

    const ssrfBad = reviewSingleFile(
      "src/net/fetch.ts",
      "export async function proxy(targetUrl: string) {\n  return fetch(targetUrl);\n}\n",
    );
    expect(ssrfBad.exit_code).toBe(1);
    expect(ssrfBad.findings.some((f) => f.rule_id === "TAINT006" && f.blocking)).toBe(true);

    const ssrfSafe = reviewSingleFile(
      "src/net/safe_fetch.ts",
      'const ALLOW = new Set(["api.example.com"]);\nexport async function proxy(targetUrl: string) {\n  const u = new URL(targetUrl);\n  if (!ALLOW.has(u.hostname)) throw new Error("blocked");\n  return fetch(u.toString());\n}\n',
    );
    expect(ssrfSafe.exit_code).toBe(0);
    expect(ssrfSafe.findings).toHaveLength(0);

    const sqlBad = reviewSingleFile("migrations/01_drop.sql", "DROP TABLE sessions;\n");
    expect(sqlBad.exit_code).toBe(1);
    expect(sqlBad.findings.some((f) => f.rule_id === "SQL002" && f.blocking)).toBe(true);

    const goBad = reviewSingleFile(
      "pkg/net/tls.go",
      'package netutil\nimport "crypto/tls"\nfunc Cfg() *tls.Config {\n\treturn &tls.Config{InsecureSkipVerify: true}\n}\n',
    );
    expect(goBad.exit_code).toBe(1);
    expect(goBad.findings.some((f) => f.rule_id === "GO005" && f.blocking)).toBe(true);

    const javaBad = reviewSingleFile(
      "src/Runner.java",
      'import java.io.ObjectInputStream;\npublic class Runner {\n  public Process go(String cmd) throws Exception {\n    return Runtime.getRuntime().exec("sh -c " + cmd);\n  }\n  public Object load(ObjectInputStream ois) throws Exception {\n    return ois.readObject();\n  }\n}\n',
    );
    expect(javaBad.exit_code).toBe(1);
    expect(javaBad.findings.some((f) => f.rule_id === "JAVA002" && f.blocking)).toBe(true);
    expect(javaBad.findings.some((f) => f.rule_id === "JAVA005" && f.blocking)).toBe(true);
  });

  it("scores BM25 file relevance and topological module clusters deterministically within byte budgets", () => {
    const records = [
      parseFileIntelV1(
        "src/auth/session_token.ts",
        'import { verifyJwt } from "./crypto_helper";\nexport function verifySessionToken(tok: string) { return verifyJwt(tok); }\n',
      ),
      parseFileIntelV1(
        "src/auth/crypto_helper.ts",
        "export function verifyJwt(raw: string) { return raw.length > 0; }\n",
      ),
      parseFileIntelV1(
        "src/ui/button.tsx",
        "export function Button() { return null; }\n",
      ),
    ];
    const graph = buildRepoIntelligenceGraphV1(records);

    const ranked = scoreFileRelevanceBm25V1(graph, ["verifySessionToken", "verifyJwt", "crypto"], {
      excludeFiles: new Set(["src/auth/session_token.ts"]),
    });
    expect(ranked.length).toBeGreaterThan(0);
    expect(ranked[0]!.path).toBe("src/auth/crypto_helper.ts");
    expect(ranked[0]!.matched_terms).toContain("verify");

    const clusters = computeModuleClustersV1(graph);
    expect(clusters.length).toBe(2);
    expect(clusters.some((c) => c.files.includes("src/auth/session_token.ts") && c.files.includes("src/auth/crypto_helper.ts"))).toBe(true);

    const fullSlice = retrieveReviewContextV1(graph, ["src/auth/session_token.ts"]);
    expect(fullSlice.bm25_related_files?.[0]?.path).toBe("src/auth/crypto_helper.ts");
    expect(fullSlice.module_clusters?.length).toBe(1);

    const tightSlice = retrieveReviewContextV1(graph, ["src/auth/session_token.ts"], { maxBytes: 256 });
    expect(tightSlice.truncated).toBe(true);
    expect(tightSlice.estimated_bytes).toBeGreaterThan(0);
  });

  it("detects destructured XSS props, VERIFIED eval(param) TAINT003, and explicit untrusted TAINT005 paths without self-dogfooding FPs", () => {
    const destrXss = reviewSingleFile(
      "src/ui/banner.tsx",
      "export function Banner({ markup }: { markup: string }) {\n  return <div dangerouslySetInnerHTML={{ __html: markup }} />;\n}\n",
    );
    expect(destrXss.findings.some((f) => f.rule_id === "TAINT004" && f.blocking)).toBe(true);

    const dynEval = reviewSingleFile(
      "src/eval/run.ts",
      "export function runExpr(exprText: string): unknown {\n  return eval(exprText);\n}\n",
    );
    expect(dynEval.exit_code).toBe(1);
    expect(dynEval.findings.some((f) => f.rule_id === "TAINT003" && f.verification_state === "CONFIRMED" && f.blocking)).toBe(true);

    const badUploadRead = reviewSingleFile(
      "src/files/read_upload.ts",
      'import { readFileSync } from "node:fs";\nexport function readUpload(userPath: string): string {\n  return readFileSync(userPath, "utf8");\n}\n',
    );
    expect(badUploadRead.exit_code).toBe(1);
    expect(badUploadRead.findings.some((f) => f.rule_id === "TAINT005" && f.verification_state === "CONFIRMED" && f.blocking)).toBe(true);

    const safeInternalLock = reviewSingleFile(
      "src/internal/lock_helper.ts",
      'import { readFileSync } from "node:fs";\nexport function readLock(lockPath: string): string {\n  return readFileSync(lockPath, "utf8");\n}\n',
    );
    expect(safeInternalLock.exit_code).toBe(0);
    expect(safeInternalLock.findings).toHaveLength(0);
  });
});
