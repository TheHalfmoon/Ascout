import { mkdirSync, mkdtempSync, renameSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { execFileSync } from "node:child_process";

import { describe, expect, it } from "vitest";

import {
  collectConfigWitnessDigestsV2,
  compareIncrementalVsCleanFactsV2,
  computePartitionedCacheKeyV2,
  getHardwareBudgetEnvelopeV2,
  planIncrementalInvalidationV2,
  canonicalSortedFactsDigestV2,
} from "../src/intelligence/cache-invalidation.js";

function initTempGitRepo(): string {
  const dir = mkdtempSync(join(tmpdir(), "ascout-order-p-"));
  execFileSync("git", ["init"], { cwd: dir, stdio: "ignore" });
  mkdirSync(join(dir, "src"), { recursive: true });
  writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "p-fixture", version: "1.0.0" }), "utf8");
  writeFileSync(join(dir, "package-lock.json"), JSON.stringify({ lockfileVersion: 3 }), "utf8");
  writeFileSync(join(dir, "tsconfig.json"), JSON.stringify({ compilerOptions: { paths: { "@app/*": ["src/*"] } } }), "utf8");
  writeFileSync(
    join(dir, "src", "a.ts"),
    [
      "class Base {}",
      "export class Alpha extends Base {}",
      "export class Beta extends Base {}",
      "export const a = 1, a2 = 2;",
      "export function helper(app: { get: (p: string, fn: () => void) => void; post: (p: string, fn: () => void) => void }) {",
      "  app.get('/z', () => {});",
      "  app.post('/a', () => {});",
      "  const envA = process.env.ASCOUT_Z;",
      "  const envB = process.env.ASCOUT_A;",
      "  return `${foo()}-${bar()}-${envA}-${envB}`;",
      "}",
      "function foo() { return 1; }",
      "function bar() { return 2; }",
    ].join("\n") + "\n",
    "utf8",
  );
  writeFileSync(
    join(dir, "src", "schema.sql"),
    "CREATE TABLE z_items (id INT);\nCREATE TABLE a_items (id INT);\n",
    "utf8",
  );
  writeFileSync(
    join(dir, "src", "b.ts"),
    "import { a } from './a.js'; import { a2 } from './a.js';\nexport const b = a + a2;\n",
    "utf8",
  );
  return dir;
}

describe("wave2 Order P incremental cache invalidation and partitioning", () => {
  it("enforces partitioned keys, hardware budgets, negative lookup misses, and config witnesses", () => {
    expect(getHardwareBudgetEnvelopeV2("4-8GB").resident_model_allowed).toBe(false);
    expect(getHardwareBudgetEnvelopeV2("16GB").analysis_target_mib).toBe(1536);
    expect(getHardwareBudgetEnvelopeV2("32GB").max_workers).toBe(4);

    const k1 = computePartitionedCacheKeyV2({
      repository_identity: "repo-1",
      trust_partition: "trusted-local",
      policy_digest: "pol-1",
      compiler_config_digest: "cfg-1",
      environment_digest: "env-1",
      provider_version: "5.9",
    });
    const k2 = computePartitionedCacheKeyV2({
      repository_identity: "repo-1",
      trust_partition: "untrusted-fork",
      policy_digest: "pol-1",
      compiler_config_digest: "cfg-1",
      environment_digest: "env-1",
      provider_version: "5.9",
    });
    expect(k1).not.toBe(k2);
    expect(() =>
      computePartitionedCacheKeyV2({
        repository_identity: " ",
        trust_partition: "t",
        policy_digest: "p",
        compiler_config_digest: "c",
        environment_digest: "e",
        provider_version: "1",
      }),
    ).toThrow(/EMPTY_CACHE_PARTITION_FIELD/);

    const repo = initTempGitRepo();
    try {
      mkdirSync(join(repo, "sub"), { recursive: true });
      symlinkSync(
        join(repo, "sub"),
        join(repo, "sub-link"),
        process.platform === "win32" ? "junction" : "dir",
      );
      expect(() => collectConfigWitnessDigestsV2(repo, ["../escape.json"])).toThrow(/INVALID_WITNESS_PATH/);

      const witnesses = collectConfigWitnessDigestsV2(repo, ["sub-link", "generated/schema.ts"]);
      expect(witnesses["tsconfig.json"]).toHaveLength(64);
      expect(witnesses["pnpm-lock.yaml"]).toBe("ABSENT");
      expect(witnesses["sub-link"]).toBe("NON_REGULAR");
      expect(collectConfigWitnessDigestsV2(repo, [], 5)["tsconfig.json"]).toBe("NON_REGULAR");

      const baseSnap = {
        partition_key: k1,
        config_digests: { "tsconfig.json": "cfg-a", "package-lock.json": "lock-a" },
        negative_lookups: [
          { from_file: "src/b.ts", specifier: "./missing", probed_paths: ["src/missing.ts"] },
        ],
        file_digests: { "src/a.ts": "sha-a", "src/b.ts": "sha-b", "src/old.ts": "sha-old" },
      };

      const partMismatch = planIncrementalInvalidationV2(baseSnap, k2, {}, {});
      expect(partMismatch.full_rebuild_required).toBe(true);
      expect(partMismatch.reasons).toEqual(["partition_mismatch"]);

      const plan = planIncrementalInvalidationV2(
        baseSnap,
        k1,
        { "tsconfig.json": "cfg-b", "package-lock.json": "lock-a" },
        { "src/a.ts": "sha-a", "src/b.ts": "sha-b-2", "src/missing.ts": "sha-new" },
      );
      expect(plan.full_rebuild_required).toBe(true);
      expect(plan.changed_config_files).toEqual(["tsconfig.json"]);
      expect(plan.resolved_negative_lookups).toHaveLength(1);
      expect(plan.dirty_files).toEqual(["src/b.ts", "src/missing.ts", "src/old.ts"]);
      expect(plan.reasons).toEqual([
        "config_or_lock_changed",
        "file_modified",
        "file_removed",
        "missing_file_created",
      ]);

      const cleanNoop = planIncrementalInvalidationV2(
        { ...baseSnap, negative_lookups: [] },
        k1,
        baseSnap.config_digests,
        baseSnap.file_digests,
      );
      expect(cleanNoop.full_rebuild_required).toBe(false);
      expect(cleanNoop.dirty_files).toEqual([]);
    } finally {
      rmSync(repo, { recursive: true, force: true });
    }
  }, 30_000);

  it("maintains byte-equivalent sorted facts across rename, config, generator, and lockfile edits", () => {
    const repo = initTempGitRepo();
    try {
      const coldRun = compareIncrementalVsCleanFactsV2(repo, ["codegen.out.ts"]);
      expect(coldRun.byte_equivalent_facts).toBe(true);

      // Rename + config + generator + lockfile edits
      renameSync(join(repo, "src", "a.ts"), join(repo, "src", "a-renamed.ts"));
      writeFileSync(
        join(repo, "tsconfig.json"),
        JSON.stringify({ compilerOptions: { paths: { "@app/*": ["src/*"], "@lib/*": ["lib/*"] } } }),
        "utf8",
      );
      writeFileSync(join(repo, "package-lock.json"), JSON.stringify({ lockfileVersion: 3, rev: 2 }), "utf8");
      writeFileSync(join(repo, "src", "codegen.out.ts"), "export const generatedFlag = true;\n", "utf8");

      const afterEdits = compareIncrementalVsCleanFactsV2(repo, ["src/codegen.out.ts"]);
      expect(afterEdits.byte_equivalent_facts).toBe(true);
      expect(afterEdits.reparsed_count).toBe(4);
      expect(afterEdits.reused_count).toBeGreaterThanOrEqual(2);
    } finally {
      rmSync(repo, { recursive: true, force: true });
    }
  }, 30_000);

  it("canonicalizes same-line ties across type_relations, env_refs, routes, and schemas deterministically", () => {
    const d1 = canonicalSortedFactsDigestV2([
      {
        path: "src/z.ts",
        language: "typescript",
        sha256: "aaa",
        byte_size: 10,
        is_test: false,
        exports: ["b", "a"],
        imports: [
          { line: 2, specifier: "./b", names: ["b"] },
          { line: 2, specifier: "./a", names: ["a"] },
        ],
        symbols: [
          { line: 3, name: "Z", kind: "class", exported: true },
          { line: 3, name: "A", kind: "class", exported: true },
        ],
        calls: [
          { line: 4, caller: "f", callee: "zb" },
          { line: 4, caller: "f", callee: "za" },
        ],
        type_relations: [
          { line: 5, source: "X", target: "IB", relation: "implements" },
          { line: 5, source: "X", target: "IA", relation: "implements" },
        ],
        env_refs: [
          { line: 6, name: "ENV_Z", kind: "read" },
          { line: 6, name: "ENV_A", kind: "read" },
        ],
        routes: [
          { line: 7, method: "GET", path: "/z" },
          { line: 7, method: "POST", path: "/a" },
        ],
        schemas: [
          { line: 8, name: "SchemaZ", kind: "zod" },
          { line: 8, name: "SchemaA", kind: "zod" },
        ],
      },
    ]);
    const d2 = canonicalSortedFactsDigestV2([
      {
        path: "src/z.ts",
        language: "typescript",
        sha256: "aaa",
        byte_size: 10,
        is_test: false,
        exports: ["a", "b"],
        imports: [
          { line: 2, specifier: "./a", names: ["a"] },
          { line: 2, specifier: "./b", names: ["b"] },
        ],
        symbols: [
          { line: 3, name: "A", kind: "class", exported: true },
          { line: 3, name: "Z", kind: "class", exported: true },
        ],
        calls: [
          { line: 4, caller: "f", callee: "za" },
          { line: 4, caller: "f", callee: "zb" },
        ],
        type_relations: [
          { line: 5, source: "X", target: "IA", relation: "implements" },
          { line: 5, source: "X", target: "IB", relation: "implements" },
        ],
        env_refs: [
          { line: 6, name: "ENV_A", kind: "read" },
          { line: 6, name: "ENV_Z", kind: "read" },
        ],
        routes: [
          { line: 7, method: "POST", path: "/a" },
          { line: 7, method: "GET", path: "/z" },
        ],
        schemas: [
          { line: 8, name: "SchemaA", kind: "zod" },
          { line: 8, name: "SchemaZ", kind: "zod" },
        ],
      },
    ]);
    expect(d1.sha256).toBe(d2.sha256);
    expect(d1.canonical_json).toBe(d2.canonical_json);
  });
});
