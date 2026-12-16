import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

import { afterEach, describe, expect, it, vi } from "vitest";

import { runCli, usageText } from "../src/cli.js";
import type { ValidatedFixProposalV1 } from "../src/assurance/review/fix-validator.js";
import {
  renderCoordinatedReviewJsonV3,
  renderCoordinatedReviewJunitV3,
  renderCoordinatedReviewMarkdownV3,
  renderCoordinatedReviewSarifV3,
} from "../src/assurance/review/formatters-v3.js";
import type { CoordinatedReviewReportV3 } from "../src/assurance/review/pipeline.js";
import { parseSbomCliArgsV1, runSbomCommandV1, sameCanonicalPath } from "../src/assurance/security/sbom-command.js";

const roots: string[] = [];
const originalCwd = process.cwd();

afterEach(() => {
  process.chdir(originalCwd);
  vi.restoreAllMocks();
  for (const r of roots.splice(0)) {
    rmSync(r, { recursive: true, force: true });
  }
});

function makeEnrichedReport(): CoordinatedReviewReportV3 {
  return {
    schema_version: 3,
    kind: "coordinated_review",
    target_id: "repo:wave-h",
    head_sha: "a".repeat(40),
    tree_digest: "b".repeat(64),
    drift_detected: true,
    classification: {
      primary_category: "security_sensitive",
      categories: ["security_sensitive"],
      risk_level: "high",
      risk_reasons: ["auth path"],
      recommended_depth: "deep",
    },
    blast_radius: {
      changed_files: ["src/api.ts"],
      blast_radius: "HIGH",
      impacted_files: ["src/caller.ts"],
      impacted_tests: ["tests/api.test.ts"],
      impacted_public_exports: [],
      unmodified_cochange_warnings: [],
      boundary_violations: [],
    },
    context_slice: null,
    stages: [{ stage: 0, name: "snapshot_start", outcome: "ok", detail: "Anchored" }],
    findings: [
      {
        finding_id: "f_low",
        semantic_fingerprint: "1".repeat(64),
        rule_id: "AI-STYLE",
        severity: "low",
        calibrated_severity: "low",
        confidence: 0.5,
        verification_state: "UNCONFIRMED",
        blast_radius_tier: "LOW",
        path: "src/z.ts",
        line: 10,
        message: "Advisory <tag> & `pipe` | test\u0007",
        evidence_excerpt: "x",
        remediation: "Consider \"cleanup\" 'here'",
        corroborating_engines: ["ollama:qwen"],
      },
      {
        finding_id: "f_taint",
        semantic_fingerprint: "2".repeat(64),
        rule_id: "TAINT001",
        severity: "high",
        calibrated_severity: "critical",
        confidence: 0.97,
        verification_state: "CONFIRMED",
        blast_radius_tier: "HIGH",
        path: "src/api.ts",
        line: 4,
        message: "SQL injection flow",
        evidence_excerpt: "db.query(sql);",
        remediation: 'Use "parameterized" \'query\'',
        corroborating_engines: ["engine:ascout-review-core"],
        taint_steps: [
          { kind: "source", line: 2, symbol: "id", snippet: "const id = req.query.id;" },
          { kind: "sink", line: 4, snippet: "db.query(sql);" },
        ],
      },
      {
        finding_id: "f_med",
        semantic_fingerprint: "3".repeat(64),
        rule_id: "TAINT001",
        severity: "medium",
        calibrated_severity: "medium",
        confidence: 0.75,
        verification_state: "STRONGLY_SUPPORTED",
        blast_radius_tier: "LOW",
        path: "src/a.ts",
        line: 3,
        message: "Second TAINT001 occurrence",
        evidence_excerpt: "db.query(s);",
        remediation: "Bind query",
        corroborating_engines: ["adapter:semgrep"],
        taint_steps: [],
      },
    ],
    loss_accounting: [
      {
        rule_id: "AI001",
        engine_id: "ollama:qwen",
        path: "src/missing.ts",
        line: 1,
        reason_code: "MISSING_FILE",
        detail: "Path absent",
      },
    ],
    state_counts: {
      CONFIRMED: 1,
      STRONGLY_SUPPORTED: 1,
      UNCONFIRMED: 1,
      DISPUTED: 0,
      REJECTED: 1,
      EXTERNALLY_UNTESTABLE: 0,
    },
    outcome: "SOURCE_DRIFT",
    exit_code: 3,
    limitations: [],
  };
}

describe("Wave H: Review Formatters v3, CLI ascout sbom & GitHub Actions Template", () => {
  it("renders deterministic JSON v3, SARIF 2.1.0 with codeFlows+fixes, Markdown, and JUnit XML", () => {
    const report = makeEnrichedReport();
    const fixes: ValidatedFixProposalV1[] = [
      {
        schema_version: 1,
        kind: "validated_advisory_fix",
        advisory_only: true,
        path: "src/a.ts",
        target_rule_id: "TAINT001",
        target_line: 3,
        verdict: "VERIFIED_FIX",
        gates: [{ gate: 1, name: "hunk_applicability", status: "PASSED", detail: "ok" }],
        unified_diff: "--- a/src/a.ts\n+++ b/src/a.ts\n@@ -3,1 +3,1 @@\n-db.query(s);\n+db.query('SELECT 1');",
        patched_source: "patched-a",
      },
      {
        schema_version: 1,
        kind: "validated_advisory_fix",
        advisory_only: true,
        path: "src/api.ts",
        target_rule_id: "TAINT001",
        target_line: 4,
        verdict: "VERIFIED_FIX",
        gates: [{ gate: 1, name: "hunk_applicability", status: "PASSED", detail: "ok" }],
        unified_diff: "--- a/src/api.ts\n+++ b/src/api.ts\n@@ -4,1 +4,1 @@\n-db.query(sql);\n+```note\n+db.query('SELECT ?', [id]);",
        patched_source: "patched",
      },
      {
        schema_version: 1,
        kind: "validated_advisory_fix",
        advisory_only: true,
        path: "src/a.ts",
        target_rule_id: "TAINT001",
        target_line: 3,
        verdict: "VERIFIED_FIX",
        gates: [{ gate: 1, name: "hunk_applicability", status: "PASSED", detail: "ok" }],
        unified_diff: "--- a/src/a.ts\n+++ b/src/a.ts\n@@ -3,1 +3,1 @@\n-db.query(s);\n+db.query('SELECT 1');",
        patched_source: "patched-a",
      },
      {
        schema_version: 1,
        kind: "validated_advisory_fix",
        advisory_only: true,
        path: "src/api.ts",
        target_rule_id: "TAINT001",
        target_line: 4,
        verdict: "REJECTED_FIX",
        gates: [],
        unified_diff: null,
        patched_source: null,
      },
    ];

    const jsonText = renderCoordinatedReviewJsonV3(report);
    expect(JSON.parse(jsonText).schema_version).toBe(3);

    const sarif = JSON.parse(renderCoordinatedReviewSarifV3(report, fixes)) as {
      version: string;
      runs: {
        tool: { driver: { rules: { id: string; defaultConfiguration: { level: string } }[] } };
        results: { ruleId: string; level: string; codeFlows?: unknown[]; fixes?: unknown[]; partialFingerprints: { semanticFingerprint: string } }[];
        properties: { ascout_sarif_is_canonical_truth: boolean };
      }[];
    };
    expect(sarif.version).toBe("2.1.0");
    expect(sarif.runs[0]?.properties.ascout_sarif_is_canonical_truth).toBe(false);
    expect(sarif.runs[0]?.tool.driver.rules.map((r) => r.id)).toEqual(["AI-STYLE", "TAINT001"]);
    expect(sarif.runs[0]?.tool.driver.rules.find((r) => r.id === "TAINT001")?.defaultConfiguration.level).toBe("error");
    const apiRes = sarif.runs[0]!.results.find((r) => r.ruleId === "TAINT001" && r.level === "error")!;
    expect(apiRes.codeFlows).toHaveLength(1);
    expect(apiRes.fixes).toHaveLength(1);
    expect(apiRes.partialFingerprints.semanticFingerprint).toBe("2".repeat(64));

    const md = renderCoordinatedReviewMarkdownV3(report, fixes);
    expect(md).toContain("## Ascout Coordinated Review v3");
    expect(md).toContain("Advisory <tag> & 'pipe' \\| test");
    expect(md).toContain("````diff");
    expect(md).toContain("### Advisory Fix Proposals");
    expect(md).toContain("### Loss Accounting");
    expect(md.indexOf("src/a.ts")).toBeLessThan(md.indexOf("src/api.ts"));

    const junitDirty = renderCoordinatedReviewJunitV3(report);
    expect(junitDirty).toContain('failures="3" skipped="1"');
    expect(junitDirty).toContain("Advisory &lt;tag&gt; &amp; `pipe` | test");
    expect(junitDirty).not.toContain("\u0007");
    expect(junitDirty).toContain("&quot;parameterized&quot; &apos;query&apos;");
    expect(junitDirty.indexOf("src/a.ts")).toBeLessThan(junitDirty.indexOf("src/api.ts"));

    const cleanReport: CoordinatedReviewReportV3 = {
      ...report,
      drift_detected: false,
      blast_radius: null,
      findings: [],
      loss_accounting: [],
      outcome: "COMPLETE",
      exit_code: 0,
    };
    const junitClean = renderCoordinatedReviewJunitV3(cleanReport);
    expect(junitClean).toContain('tests="1" failures="0" skipped="0"');
    const mdClean = renderCoordinatedReviewMarkdownV3(cleanReport);
    expect(mdClean).not.toContain("### Findings");
    expect(renderCoordinatedReviewSarifV3(cleanReport)).toContain('"results": []');
  });

  it("parses and executes ascout sbom CLI cleanly across stdout, --out, and errors", async () => {
    expect(parseSbomCliArgsV1([])).toEqual({ format: "cyclonedx" });
    expect(parseSbomCliArgsV1(["--format", "json", "--out", "out/sbom.json"])).toEqual({
      format: "json",
      outPath: "out/sbom.json",
    });
    expect(() => parseSbomCliArgsV1(["--format", "cyclonedx", "--format", "json"])).toThrow();
    expect(() => parseSbomCliArgsV1(["--format", "spdx"])).toThrow();
    expect(() => parseSbomCliArgsV1(["--out", "a.json", "--out", "b.json"])).toThrow();
    expect(() => parseSbomCliArgsV1(["--out"])).toThrow();
    expect(() => parseSbomCliArgsV1(["--unknown"])).toThrow();

    const repo = realpathSync(mkdtempSync(join(tmpdir(), "ascout-waveh-sbom-")));
    roots.push(repo);
    execFileSync("git", ["init", "-q"], { cwd: repo, windowsHide: true });
    writeFileSync(
      join(repo, "package-lock.json"),
      JSON.stringify({ lockfileVersion: 3, packages: { "node_modules/cross-spawn": { version: "7.0.6" } } }),
      "utf8",
    );

    const chunks: string[] = [];
    const errs: string[] = [];
    const codeStdout = runSbomCommandV1(
      repo,
      { format: "cyclonedx" },
      { writeStdout: (t) => chunks.push(t), writeStderr: (t) => errs.push(t) },
      { timestamp: "2026-12-08T00:00:00Z" },
    );
    expect(codeStdout).toBe(0);
    expect(errs).toEqual([]);
    const parsed = JSON.parse(chunks.join("")) as { bomFormat: string; components: { name: string }[] };
    expect(parsed.bomFormat).toBe("CycloneDX");
    expect(parsed.components.some((c) => c.name === "cross-spawn")).toBe(true);

    const outPath = join(repo, "sbom.cdx.json");
    const codeFile = runSbomCommandV1(
      repo,
      { format: "json", outPath },
      { writeStdout: (t) => chunks.push(t), writeStderr: (t) => errs.push(t) },
    );
    expect(codeFile).toBe(0);
    expect(existsSync(outPath)).toBe(true);
    expect(readFileSync(outPath, "utf8")).not.toContain("\n  ");

    const outside = realpathSync(mkdtempSync(join(tmpdir(), "ascout-waveh-outside-")));
    roots.push(outside);
    // Relative --out resolves against target `repo` even when process.cwd() differs
    process.chdir(outside);
    expect(
      runSbomCommandV1(
        repo,
        { format: "cyclonedx", outPath: "rel-out/sbom.cdx.json" },
        { writeStdout: () => undefined, writeStderr: (t) => errs.push(t) },
      ),
    ).toBe(0);
    expect(existsSync(join(repo, "rel-out", "sbom.cdx.json"))).toBe(true);
    expect(existsSync(join(outside, "rel-out", "sbom.cdx.json"))).toBe(false);

    // Reject empty, directory, restricted .git, outside-root, non-dir parent, and symlink traversal
    mkdirSync(join(repo, "subdir"), { recursive: true });
    symlinkSync(join(repo, "subdir"), join(repo, "link-dir"), process.platform === "win32" ? "junction" : "dir");
    symlinkSync(repo, join(outside, "link-into-repo"), process.platform === "win32" ? "junction" : "dir");
    writeFileSync(join(repo, "regular.txt"), "x", "utf8");
    for (const badOut of [
      "",
      repo,
      "subdir",
      join(outside, "escape.json"),
      join(outside, "link-into-repo", "via-outside-link.json"),
      join(outside, "link-into-repo", "subdir", "via-outside-nested.json"),
      ".git/hooks.json",
      ".ascout/internal.json",
      "regular.txt/child.json",
      "link-dir/out.json",
    ]) {
      expect(
        runSbomCommandV1(
          repo,
          { format: "json", outPath: badOut },
          { writeStdout: () => undefined, writeStderr: (t) => errs.push(t) },
        ),
        badOut || "<empty>",
      ).toBe(2);
    }
    expect(errs.some((e) => e.includes("ascout sbom:"))).toBe(true);

    expect(sameCanonicalPath("C:\\Foo\\Bar", "c:\\foo\\bar", "win32")).toBe(true);
    expect(sameCanonicalPath("/Foo/Bar", "/foo/bar", "linux")).toBe(false);

    // Windows 8.3 short alias and case-altered in-root paths must resolve to canonicalRoot without falsely escaping
    if (process.platform === "win32") {
      const longRepo = mkdtempSync(join(tmpdir(), "ascout-long-directory-prefix-"));
      roots.push(longRepo);
      execFileSync("git", ["init", "-q"], { cwd: longRepo, windowsHide: true });
      writeFileSync(
        join(longRepo, "package-lock.json"),
        JSON.stringify({ lockfileVersion: 3, packages: { "node_modules/cross-spawn": { version: "7.0.6" } } }),
        "utf8",
      );
      mkdirSync(join(longRepo, ".ascout"), { recursive: true });
      const shortAscout = execFileSync(
        "cmd.exe",
        ["/d", "/c", "for", "%I", "in", `(${join(longRepo, ".ascout")})`, "do", "@echo", "%~sI"],
        { encoding: "utf8", windowsHide: true },
      ).trim();
      expect(
        runSbomCommandV1(
          longRepo,
          { format: "json", outPath: join(shortAscout, "bypass.json") },
          { writeStdout: () => undefined, writeStderr: () => undefined },
        ),
      ).toBe(2);
      const shortRepo = execFileSync("cmd.exe", ["/d", "/c", "for", "%I", "in", `(${longRepo})`, "do", "@echo", "%~sI"], {
        encoding: "utf8",
        windowsHide: true,
      }).trim();
      const shortOut = join(shortRepo, "short-sbom.cdx.json");
      expect(
        runSbomCommandV1(
          longRepo,
          { format: "json", outPath: shortOut },
          { writeStdout: () => undefined, writeStderr: () => undefined },
        ),
      ).toBe(0);
      expect(existsSync(join(longRepo, "short-sbom.cdx.json"))).toBe(true);
      const caseAlteredOut = join(realpathSync.native(longRepo).toUpperCase(), "upper-sbom.cdx.json");
      expect(
        runSbomCommandV1(
          longRepo,
          { format: "json", outPath: caseAlteredOut },
          { writeStdout: () => undefined, writeStderr: () => undefined },
        ),
      ).toBe(0);
    }

    process.chdir(repo);
    const cliStdout = vi.spyOn(process.stdout, "write").mockImplementation(() => true);
    const cliStderrWrite = vi.spyOn(process.stderr, "write").mockImplementation(() => true);
    const cliConsoleErr = vi.spyOn(console, "error").mockImplementation(() => undefined);
    expect(await runCli(["sbom", "--format", "cyclonedx"])).toBe(0);
    expect(cliStdout.mock.calls.map((c) => String(c[0])).join("")).toContain("CycloneDX");
    const cliOutPath = join(repo, "cli-sbom.json");
    expect(await runCli(["sbom", "--out", cliOutPath])).toBe(0);
    expect(existsSync(cliOutPath)).toBe(true);
    expect(await runCli(["sbom", "--out", join(outside, "escape.json")])).toBe(2);
    expect(cliStderrWrite.mock.calls.map((c) => String(c[0])).join("")).toContain("ascout sbom:");
    expect(await runCli(["sbom", "--bad-flag"])).toBe(2);
    expect(cliConsoleErr).toHaveBeenCalled();
    expect(usageText()).toContain("ascout sbom");
  });

  it("provides a pinned minimal-permission GitHub Actions v0.6 template", () => {
    const tplPath = resolve(__dirname, "..", "docs", "ci", "GITHUB_ACTIONS_V06_TEMPLATE.yml");
    const tpl = readFileSync(tplPath, "utf8");
    expect(tpl).toContain("contents: read");
    expect(tpl).toContain("npm ci --ignore-scripts --no-audit --no-fund");
    expect(tpl).toContain("actions/checkout@11d5960a326750d5838078e36cf38b85af677262");
    expect(tpl).toContain("actions/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020");
    expect(tpl).toContain('if [ "$rc" -ne 0 ] && [ "$rc" -ne 1 ] && [ "$rc" -ne 4 ]');
    expect(tpl).toContain("cli.js sbom");
    expect(tpl).not.toContain("ASCOUT_APP_");
  });
});
