import { mkdtempSync, mkdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { describe, expect, it } from "vitest";

import { buildRepoIntelligenceGraphV1 } from "../src/intelligence/graph-engine.js";
import { parseFileIntelV1 } from "../src/intelligence/parsers.js";
import { validateAdvisoryFixProposalV1 } from "../src/assurance/review/fix-validator.js";
import {
  generateDiffMutationsV1,
  runIsolatedDiffMutationProbeV1,
  selectImpactedTestsV1,
} from "../src/assurance/testing/test-intelligence.js";

describe("Wave G: Test Intelligence, Isolated Diff Mutation & 4-Gate Fix Validation", () => {
  it("selects impacted tests and emits REV019 for untested changed logic files", () => {
    const authSrc = parseFileIntelV1("src/auth.ts", "export function login() { return true; }\n")!;
    const orphanSrc = parseFileIntelV1("src/orphan.ts", "export function standalone() { return 1; }\n")!;
    const authTest = parseFileIntelV1(
      "tests/auth.test.ts",
      "import { login } from '../src/auth.js';\nexport const ok = login();\n",
    )!;
    const graph = buildRepoIntelligenceGraphV1([authSrc, orphanSrc, authTest]);

    const resUntested = selectImpactedTestsV1(graph, ["src/orphan.ts"]);
    expect(resUntested.untested_changed_files).toEqual(["src/orphan.ts"]);
    expect(resUntested.findings).toHaveLength(1);
    expect(resUntested.findings[0]?.rule_id).toBe("REV019");

    const resTestedByGraph = selectImpactedTestsV1(graph, ["src\\auth.ts"]);
    expect(resTestedByGraph.impacted_tests).toEqual(["tests/auth.test.ts"]);
    expect(resTestedByGraph.untested_changed_files).toEqual([]);
    expect(resTestedByGraph.findings).toEqual([]);

    const resWithTestChange = selectImpactedTestsV1(graph, ["src/orphan.ts", "tests/auth.test.ts"]);
    expect(resWithTestChange.changed_test_files).toEqual(["tests/auth.test.ts"]);
    expect(resWithTestChange.untested_changed_files).toEqual([]);
  });

  it("generates diff-scoped mutations and executes probes safely inside isolated temp dirs", async () => {
    const src = [
      "// return true",
      "/* a === b */",
      "export function check(a: number, b: number, ok: boolean, err: boolean): boolean {",
      "  if (a <= b && a >= 0 && a === b && (ok || err)) {",
      "    if (a < 10 && b > 0 && a !== -1) {",
      "      return true;",
      "    }",
      "  }",
      "  return false;",
      "}",
    ].join("\n");

    const scoped = generateDiffMutationsV1("src/check.ts", src, [{ start_line: 1, end_line: 9 }], 20);
    expect(scoped.map((m) => m.operator)).toEqual([
      "strict_equality",
      "logical_op",
      "relational_bound",
      "strict_equality",
      "logical_op",
      "relational_bound",
      "return_bool",
      "return_bool",
    ]);
    expect(scoped.some((m) => m.line === 1 || m.line === 2)).toBe(false);

    const capped = generateDiffMutationsV1("src/check.ts", src, [], 2);
    expect(capped).toHaveLength(2);

    // Covers both >= and > mutation branches explicitly
    const gtMut = generateDiffMutationsV1("src/gt.ts", "export const x = a >= 1;\nexport const y = b > 2;\n", [], 10);
    expect(gtMut.map((m) => m.mutated_line.trim())).toEqual([
      "export const x = a > 1;",
      "export const y = b >= 2;",
    ]);
    const ltMut = generateDiffMutationsV1("src/lt.ts", "export const x = a <= 1;\nexport const y = b < 2;\n", [], 10);
    expect(ltMut.map((m) => m.mutated_line.trim())).toEqual([
      "export const x = a < 1;",
      "export const y = b <= 2;",
    ]);
    const eqMut = generateDiffMutationsV1(
      "src/eq.ts",
      "export const x = a !== b;\nexport const y = p && q;\nexport const z = r || s;\n",
      [],
      10,
    );
    expect(eqMut.map((m) => m.mutated_line.trim())).toEqual([
      "export const x = a === b;",
      "export const y = p || q;",
      "export const z = r && s;",
    ]);

    await expect(
      runIsolatedDiffMutationProbeV1({
        files: new Map([["../escape.ts", "x"]]),
        mutants: [],
      }),
    ).rejects.toThrow(TypeError);
    await expect(
      runIsolatedDiffMutationProbeV1({
        files: new Map([["", "x"]]),
        mutants: [],
      }),
    ).rejects.toThrow(TypeError);
    await expect(
      runIsolatedDiffMutationProbeV1({
        files: new Map([["/abs.ts", "x"]]),
        mutants: [],
      }),
    ).rejects.toThrow(TypeError);

    // Exercise status classification (KILLED, SURVIVED, TIMED_OUT, ERROR) & missing target using in-memory files
    const statusSeq = [
      { exitCode: 1 },
      { exitCode: 0 },
      { exitCode: null, timedOut: true },
      { exitCode: null },
    ];
    const missingMut = {
      mutant_id: "mut_missing",
      path: "src/does-not-exist.ts",
      line: 1,
      operator: "return_bool" as const,
      original_line: "return true;",
      mutated_line: "return false;",
      mutated_source: "return false;\n",
    };
    const memProbe = await runIsolatedDiffMutationProbeV1({
      files: new Map([["src/check.ts", src]]),
      mutants: [...scoped.slice(0, 4), missingMut],
      testRunner: () => statusSeq.shift()!,
    });
    expect(memProbe.killed).toBe(1);
    expect(memProbe.survived).toBe(1);
    expect(memProbe.timed_out).toBe(1);
    expect(memProbe.errors).toBe(2);
    expect(memProbe.mutation_score).toBe(0.6667);

    // Empty mutants -> mutation_score = 1 (plus 2-file map sort check)
    const emptyProbe = await runIsolatedDiffMutationProbeV1({
      files: new Map([
        ["src/b.ts", src],
        ["src/a.ts", "export const a = 1;\n"],
      ]),
      mutants: [],
      testRunner: () => ({ exitCode: 0 }),
    });
    expect(emptyProbe.mutation_score).toBe(1);

    // Real temp repository walk: verify original workspace untouched, skip symlinks/junctions/.git/limits, and default runProcess runner
    const tempRepo = mkdtempSync(join(tmpdir(), "ascout-waveg-repo-"));
    try {
      mkdirSync(join(tempRepo, ".git"));
      writeFileSync(join(tempRepo, ".git", "HEAD"), "ref: refs/heads/main\n", "utf8");
      mkdirSync(join(tempRepo, "src"));
      writeFileSync(join(tempRepo, "src", "check.ts"), src, "utf8");
      writeFileSync(join(tempRepo, "src", "a_small.ts"), "export const a = 1;\n", "utf8");
      writeFileSync(join(tempRepo, "src", "z_large.ts"), "export const large = '" + "x".repeat(200) + "';\n", "utf8");
      symlinkSync(
        join(tempRepo, "src"),
        join(tempRepo, "link_src"),
        process.platform === "win32" ? "junction" : "dir",
      );

      const fileCapped = await runIsolatedDiffMutationProbeV1({
        repositoryRoot: tempRepo,
        mutants: scoped.slice(0, 1),
        maxCopyFiles: 2,
        maxCopyBytes: 1000,
        testCommand: process.execPath,
        testArgs: ["-e", "process.exit(1)"],
      });
      expect(fileCapped.results[0]?.status).toBe("KILLED");
      expect(readFileSync(join(tempRepo, "src", "check.ts"), "utf8")).toBe(src);

      const byteCapped = await runIsolatedDiffMutationProbeV1({
        repositoryRoot: tempRepo,
        mutants: [],
        maxCopyBytes: 20,
      });
      expect(byteCapped.mutation_score).toBe(1);

      const errDefault = await runIsolatedDiffMutationProbeV1({
        repositoryRoot: tempRepo,
        mutants: scoped.slice(0, 1),
        testCommand: join(tempRepo, "nonexistent-test-bin"),
        testArgs: [],
      });
      expect(errDefault.errors).toBe(1);
      expect(errDefault.mutation_score).toBe(0);

      const arrowMut = generateDiffMutationsV1("src/arr.ts", "export const f = (x: number) => x > 1;\n", [], 5);
      expect(arrowMut.map((m) => m.mutated_line)).toEqual(["export const f = (x: number) => x >= 1;"]);
    } finally {
      rmSync(tempRepo, { recursive: true, force: true });
    }
  });

  it("validates advisory fix proposals through all 4 mechanical gates cleanly", async () => {
    const dirtySource = [
      "export function parseUser(raw: string): unknown {",
      "  return eval(raw);",
      "}",
    ].join("\n");

    const emptyFail = await validateAdvisoryFixProposalV1({
      path: "src/p.ts",
      target_rule_id: "REV002",
      target_line: 2,
      head_sha: "e".repeat(40),
      source: dirtySource,
      original_snippet: "",
      replacement_snippet: "x",
    });
    expect(emptyFail.verdict).toBe("REJECTED_FIX");
    expect(emptyFail.gates[0]?.status).toBe("FAILED");

    const missingFail = await validateAdvisoryFixProposalV1({
      path: "src/p.ts",
      target_rule_id: "REV002",
      target_line: 2,
      head_sha: "e".repeat(40),
      source: dirtySource,
      original_snippet: "missing snippet",
      replacement_snippet: "JSON.parse(raw)",
    });
    expect(missingFail.verdict).toBe("REJECTED_FIX");

    const ambiguousFail = await validateAdvisoryFixProposalV1({
      path: "src/p.ts",
      target_rule_id: "REV002",
      target_line: 2,
      head_sha: "e".repeat(40),
      source: "eval(a);\neval(a);\n",
      original_snippet: "eval(a);",
      replacement_snippet: "JSON.parse(a);",
    });
    expect(ambiguousFail.gates[0]?.detail).toContain("ambiguously");

    const regressionFail = await validateAdvisoryFixProposalV1({
      path: "src/p.ts",
      target_rule_id: "REV002",
      target_line: 2,
      head_sha: "e".repeat(40),
      source: dirtySource,
      original_snippet: "return eval(raw);",
      replacement_snippet: "return new Function(raw)();",
    });
    expect(regressionFail.verdict).toBe("REJECTED_FIX");
    expect(regressionFail.gates[1]?.status).toBe("FAILED");

    const newRuleFail = await validateAdvisoryFixProposalV1({
      path: "src\\p.ts",
      target_rule_id: "CFG001",
      target_line: 1,
      head_sha: "e".repeat(40),
      source: "export function ok(raw: string): unknown {\n  return JSON.parse(raw);\n}\n",
      original_snippet: "return JSON.parse(raw);",
      replacement_snippet: "return eval(raw);",
    });
    expect(newRuleFail.verdict).toBe("REJECTED_FIX");
    expect(newRuleFail.gates[1]?.detail).toContain("introduced REV002");

    const partial = await validateAdvisoryFixProposalV1({
      path: "src/p.ts",
      target_rule_id: "REV002",
      target_line: 2,
      head_sha: "e".repeat(40),
      source: dirtySource,
      original_snippet: "return eval(raw);",
      replacement_snippet: "return JSON.parse(raw);",
    });
    expect(partial.verdict).toBe("PARTIALLY_VERIFIED");
    expect(partial.gates.map((g) => g.status)).toEqual(["PASSED", "PASSED", "SKIPPED", "SKIPPED"]);

    const typeFail = await validateAdvisoryFixProposalV1({
      path: "src/p.ts",
      target_rule_id: "REV002",
      target_line: 2,
      head_sha: "e".repeat(40),
      source: dirtySource,
      original_snippet: "return eval(raw);",
      replacement_snippet: "return JSON.parse(raw);",
      verifyTypecheck: () => ({ ok: false }),
      verifyTests: () => ({ ok: false }),
    });
    expect(typeFail.verdict).toBe("REJECTED_FIX");
    expect(typeFail.gates.map((g) => g.status)).toEqual(["PASSED", "PASSED", "FAILED", "FAILED"]);

    const fullPass = await validateAdvisoryFixProposalV1({
      path: "src/p.ts",
      target_rule_id: "REV002",
      target_line: 2,
      head_sha: "e".repeat(40),
      source: dirtySource,
      original_snippet: "return eval(raw);",
      replacement_snippet: "return JSON.parse(raw);",
      verifyTypecheck: () => ({ ok: true, detail: "typecheck ok" }),
      verifyTests: () => ({ ok: true }),
    });
    expect(fullPass.verdict).toBe("VERIFIED_FIX");
    expect(fullPass.gates[2]?.detail).toBe("typecheck ok");
    expect(fullPass.advisory_only).toBe(true);
    expect(fullPass.unified_diff).toContain("-return eval(raw);");
    expect(fullPass.unified_diff).toContain("+return JSON.parse(raw);");
    expect(fullPass.gates.map((g) => g.status)).toEqual(["PASSED", "PASSED", "PASSED", "PASSED"]);

    const unsupportedFail = await validateAdvisoryFixProposalV1({
      path: "notes/readme.txt",
      target_rule_id: "REV002",
      target_line: 1,
      head_sha: "e".repeat(40),
      source: "return eval(raw);\n",
      original_snippet: "return eval(raw);",
      replacement_snippet: "return JSON.parse(raw);",
    });
    expect(unsupportedFail.verdict).toBe("REJECTED_FIX");
    expect(unsupportedFail.gates[1]?.detail).toContain("skipped");

    const shiftedFail = await validateAdvisoryFixProposalV1({
      path: "src/p.ts",
      target_rule_id: "REV002",
      target_line: 2,
      head_sha: "e".repeat(40),
      source: dirtySource,
      original_snippet: "return eval(raw);",
      replacement_snippet: "// step 1\n  // step 2\n  // step 3\n  return eval(raw);",
    });
    expect(shiftedFail.verdict).toBe("REJECTED_FIX");
    expect(shiftedFail.gates[1]?.detail).toContain("target REV002 still present");

    const emptyDelete = await validateAdvisoryFixProposalV1({
      path: "src/p.ts",
      target_rule_id: "REV002",
      target_line: 2,
      head_sha: "e".repeat(40),
      source: dirtySource,
      original_snippet: "  return eval(raw);\n",
      replacement_snippet: "",
    });
    expect(emptyDelete.verdict).toBe("PARTIALLY_VERIFIED");
    expect(emptyDelete.unified_diff).toContain("+2,0");

    // Order G callback-and-status qualification matrix: thrown callbacks fail closed (no uncaught rejection)
    const threwObj = await validateAdvisoryFixProposalV1({
      path: "src/p.ts",
      target_rule_id: "REV002",
      target_line: 2,
      head_sha: "e".repeat(40),
      source: dirtySource,
      original_snippet: "return eval(raw);",
      replacement_snippet: "return JSON.parse(raw);",
      verifyTypecheck: () => {
        throw new Error("tsc crashed");
      },
      verifyTests: async () => Promise.reject("test runner aborted"),
    });
    expect(threwObj.verdict).toBe("REJECTED_FIX");
    expect(threwObj.advisory_only).toBe(true);
    expect(threwObj.gates[2]?.status).toBe("FAILED");
    expect(threwObj.gates[2]?.detail).toContain("tsc crashed");
    expect(threwObj.gates[3]?.status).toBe("FAILED");
    expect(threwObj.gates[3]?.detail).toContain("test runner aborted");

    // Partial callback (Gate 3 pass, Gate 4 omitted) stays PARTIALLY_VERIFIED, never VERIFIED_FIX
    const halfSkipped = await validateAdvisoryFixProposalV1({
      path: "src/p.ts",
      target_rule_id: "REV002",
      target_line: 2,
      head_sha: "e".repeat(40),
      source: dirtySource,
      original_snippet: "return eval(raw);",
      replacement_snippet: "return JSON.parse(raw);",
      verifyTypecheck: () => ({ ok: true }),
    });
    expect(halfSkipped.verdict).toBe("PARTIALLY_VERIFIED");
    expect(halfSkipped.gates.map((g) => g.status)).toEqual(["PASSED", "PASSED", "PASSED", "SKIPPED"]);

    const malformedCb = await validateAdvisoryFixProposalV1({
      path: "src/p.ts",
      target_rule_id: "REV002",
      target_line: 2,
      head_sha: "e".repeat(40),
      source: dirtySource,
      original_snippet: "return eval(raw);",
      replacement_snippet: "return JSON.parse(raw);",
      verifyTypecheck: () => null as unknown as { ok: boolean },
    });
    expect(malformedCb.verdict).toBe("REJECTED_FIX");
    expect(malformedCb.gates[2]?.status).toBe("FAILED");
    expect(readFileSync).toBeDefined();
  });
});
