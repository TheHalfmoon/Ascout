import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";

import { runCli } from "../src/cli.js";
import { composeSourceState } from "../src/check.js";
import { captureEvidenceSourceIdentityV1, recordEvidenceV1, verifyEvidenceV1 } from "../src/evidence/manifest.js";
import {
  loadClaimManifestV1,
  renderClaimVerifyTerminalV1,
  verifyClaimsV1,
} from "../src/assurance/verify/claim-verifier.js";
import {
  parseVerifyCliArgsV1,
  runVerifyCommandV1,
  VerifyCliUsageError,
} from "../src/assurance/verify/cli-command.js";
import {
  evaluateReleaseReadinessV1,
  parseReleaseCliArgsV1,
  ReleaseCliUsageError,
  renderReleaseTerminalV1,
  runReleaseCommandV1,
} from "../src/quality/release-command.js";

const createdDirs: string[] = [];

function makeTempDir(prefix: string): string {
  const dir = realpathSync.native(mkdtempSync(join(tmpdir(), prefix)));
  createdDirs.push(dir);
  return dir;
}

function git(cwd: string, args: readonly string[]): void {
  execFileSync("git", args, { cwd, stdio: "ignore" });
}

function makeGitRepo(prefix = "ascout-p9-"): string {
  const repo = makeTempDir(prefix);
  git(repo, ["init", "-q"]);
  writeFileSync(join(repo, "README.md"), "# verify release\n", "utf8");
  git(repo, ["add", "."]);
  git(repo, ["-c", "user.name=Ascout Test", "-c", "user.email=test@example.invalid", "-c", "commit.gpgsign=false", "commit", "-q", "-m", "init"]);
  return repo;
}

function capturedStreams() {
  const stdout: string[] = [];
  const stderr: string[] = [];
  return {
    stdout,
    stderr,
    streams: {
      writeStdout: (s: string) => stdout.push(s),
      writeStderr: (s: string) => stderr.push(s),
    },
  };
}

afterEach(() => {
  while (createdDirs.length > 0) {
    rmSync(createdDirs.pop()!, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
  }
});

describe("ascout verify & release qualification", { timeout: 180_000 }, () => {
  it("validates CLI arguments and rejects outside/invalid claim manifests", async () => {
    expect(parseVerifyCliArgsV1(["--claims", "claims.json", "--record", "--format", "json"])).toEqual({
      claimsPath: "claims.json",
      record: true,
      format: "json",
    });
    for (const bad of [
      [],
      ["--claims"],
      ["--claims", "--record"],
      ["--claims", "a.json", "--claims", "b.json"],
      ["--claims", "a.json", "--record", "--record"],
      ["--claims", "a.json", "--format"],
      ["--claims", "a.json", "--format", "xml"],
      ["--claims", "a.json", "--format", "json", "--format", "terminal"],
      ["--claims", "a.json", "--bogus"],
    ]) {
      expect(() => parseVerifyCliArgsV1(bad)).toThrow(VerifyCliUsageError);
    }

    expect(parseReleaseCliArgsV1(["--require", "test", "--require", "test", "--require", "browser", "--record", "--format", "json"])).toEqual({
      requireDomains: ["test", "browser"],
      record: true,
      format: "json",
    });
    for (const bad of [
      ["--require"],
      ["--require", "unknown"],
      ["--record", "--record"],
      ["--format"],
      ["--format", "yaml"],
      ["--format", "json", "--format", "terminal"],
      ["--bogus"],
    ]) {
      expect(() => parseReleaseCliArgsV1(bad)).toThrow(ReleaseCliUsageError);
    }

    const repo = makeGitRepo();
    const outside = makeTempDir("ascout-p9-out-");
    const outsideLinkDir = makeTempDir("ascout-p9-link-");
    writeFileSync(join(outside, "ext.json"), JSON.stringify({ version: 1, claims: [] }), "utf8");
    writeFileSync(join(outsideLinkDir, "ext.json"), JSON.stringify({ version: 1, claims: [] }), "utf8");

    expect(loadClaimManifestV1(repo, "").kind).toBe("error");
    expect(loadClaimManifestV1(repo, "C:claims.json").kind).toBe("error");
    expect(loadClaimManifestV1(repo, "./Z:claims.json").kind).toBe("error");
    expect(loadClaimManifestV1(repo, ".ASCOUT/claims.json").kind).toBe("error");
    expect(loadClaimManifestV1(repo, ".git/config").kind).toBe("error");
    expect(loadClaimManifestV1(repo, join(outside, "ext.json")).kind).toBe("error");
    expect(loadClaimManifestV1(repo, "../escape.json").kind).toBe("error");
    expect(loadClaimManifestV1(repo, "missing.json").kind).toBe("error");

    mkdirSync(join(repo, ".ascout"), { recursive: true });
    writeFileSync(join(repo, ".ascout", "secret-claims.json"), JSON.stringify({ version: 1, claims: [] }), "utf8");
    symlinkSync(join(repo, ".ascout"), join(repo, "junc-ascout"), "junction");
    expect(loadClaimManifestV1(repo, "junc-ascout/secret-claims.json").kind).toBe("error");
    rmSync(join(repo, "junc-ascout"), { recursive: true, force: true });

    symlinkSync(outside, join(repo, "out-dir"), "junction");
    expect(loadClaimManifestV1(repo, "out-dir/ext.json").kind).toBe("error");
    symlinkSync(outsideLinkDir, join(repo, "dead-dir"), "junction");
    rmSync(outsideLinkDir, { recursive: true, force: true });
    expect(loadClaimManifestV1(repo, "dead-dir").kind).toBe("error");

    mkdirSync(join(repo, "subdir"), { recursive: true });
    writeFileSync(join(repo, "subdir", "inside.json"), JSON.stringify({ version: 1, claims: [] }), "utf8");
    symlinkSync(join(repo, "subdir"), join(repo, "in-repo-junc"), "junction");
    expect(loadClaimManifestV1(repo, "in-repo-junc/inside.json").kind).toBe("error");
    expect(loadClaimManifestV1(repo, "README.md/nested.json").kind).toBe("error");
    expect(loadClaimManifestV1(repo, "bad\0claims.json").kind).toBe("error");
    expect(loadClaimManifestV1(repo, "subdir").kind).toBe("error");
    const subStreams = capturedStreams();
    expect(
      await runVerifyCommandV1(join(repo, "subdir"), parseVerifyCliArgsV1(["--claims", "claims.json"]), subStreams.streams),
    ).toBe(2);
    expect(subStreams.stderr.join("")).not.toContain(repo);

    const subRelStreams = capturedStreams();
    expect(await runReleaseCommandV1(`${repo}/subdir/.`, parseReleaseCliArgsV1([]), subRelStreams.streams)).toBe(2);
    expect(subRelStreams.stderr.join("")).not.toContain(repo);

    const missingRootStreams = capturedStreams();
    expect(
      await runVerifyCommandV1(join(repo, "no-such-dir"), parseVerifyCliArgsV1(["--claims", "claims.json"]), missingRootStreams.streams),
    ).toBe(2);

    const unbornRepo = makeTempDir("ascout-p9-unborn-");
    git(unbornRepo, ["init", "-q"]);
    writeFileSync(join(unbornRepo, "claims.json"), JSON.stringify({ version: 1, claims: [] }), "utf8");
    expect(
      await runVerifyCommandV1(`${unbornRepo}/.`, parseVerifyCliArgsV1(["--claims", "claims.json"]), capturedStreams().streams),
    ).toBe(2);
    expect(
      await runReleaseCommandV1(unbornRepo, parseReleaseCliArgsV1([]), capturedStreams().streams),
    ).toBe(2);

    const tooManyClaims = Array.from({ length: 65 }, () => ({ kind: "tests_passed" }));
    const tooManyPaths = Array.from({ length: 257 }, (_, idx) => `f-${idx}.ts`);
    const invalidClaims: readonly string[] = [
      "{broken",
      JSON.stringify({ version: 2, claims: [] }),
      JSON.stringify({ version: 1, agent: 123, claims: [] }),
      JSON.stringify({ version: 1, claims: "nope" }),
      JSON.stringify({ version: 1, claims: tooManyClaims }),
      JSON.stringify({ version: 1, claims: [123] }),
      JSON.stringify({ version: 1, claims: [{ kind: "unsupported" }] }),
      JSON.stringify({ version: 1, claims: [{ id: 123, kind: "tests_passed" }] }),
      JSON.stringify({ version: 1, claims: [{ id: "  ", kind: "tests_passed" }] }),
      JSON.stringify({ version: 1, claims: [{ statement: 123, kind: "tests_passed" }] }),
      JSON.stringify({ version: 1, claims: [{ kind: "files_changed", paths: [] }] }),
      JSON.stringify({ version: 1, claims: [{ kind: "files_changed", paths: tooManyPaths }] }),
      JSON.stringify({ version: 1, claims: [{ kind: "files_changed", paths: [123] }] }),
      JSON.stringify({ version: 1, claims: [{ kind: "files_changed", paths: ["../bad.ts"] }] }),
      JSON.stringify({ version: 1, claims: [{ kind: "files_changed", paths: [".git/config"] }] }),
      JSON.stringify({ version: 1, claims: [{ kind: "files_changed", paths: [".ASCOUT/secret.json"] }] }),
      JSON.stringify({ version: 1, claims: [{ kind: "files_changed", paths: ["out-dir/ext.json"] }] }),
      JSON.stringify({ version: 1, claims: [{ kind: "files_changed", paths: ["in-repo-junc/inside.json"] }] }),
      JSON.stringify({ version: 1, claims: [{ kind: "files_changed", paths: ["a.ts"], exact: "yes" }] }),
      JSON.stringify({ version: 1, claims: [{ kind: "tests_passed", evidence_id: "" }] }),
      JSON.stringify({ version: 1, claims: [{ kind: "tests_passed", evidence_id: "../secret" }] }),
      JSON.stringify({ version: 1, claims: [{ kind: "tests_passed", evidence_id: "all" }] }),
      JSON.stringify({ version: 1, claims: [{ kind: "evidence_recorded", kinds: [] }] }),
      JSON.stringify({ version: 1, claims: [{ kind: "evidence_recorded", kinds: ["bogus"] }] }),
    ];
    for (let i = 0; i < invalidClaims.length; i += 1) {
      writeFileSync(join(repo, `bad-c-${i}.json`), invalidClaims[i]!, "utf8");
      expect(loadClaimManifestV1(repo, `bad-c-${i}.json`).kind, `invalid claim ${i}`).toBe("error");
    }

    rmSync(join(repo, "out-dir"), { recursive: true, force: true });
    rmSync(join(repo, "dead-dir"), { recursive: true, force: true });
    rmSync(join(repo, "in-repo-junc"), { recursive: true, force: true });

    await expect(
      verifyClaimsV1(repo, ".ASCOUT/secret-claims.json", { version: 1, claims: [] }),
    ).rejects.toThrow("must not reside inside internal .ascout/");
    await expect(
      verifyClaimsV1(repo, "claims.json", {
        version: 1,
        claims: [{ kind: "tests_passed", evidence_id: "../bad" }],
      }),
    ).rejects.toThrow("Invalid predicate evidence_id");
    await expect(
      verifyClaimsV1(repo, "claims.json", {
        version: 1,
        claims: [{ kind: "files_changed", paths: [] }],
      }),
    ).rejects.toThrow("at least one contained path");
    await expect(
      verifyClaimsV1(repo, "claims.json", {
        version: 1,
        claims: [{ kind: "files_changed", paths: ["../escape.ts"] }],
      }),
    ).rejects.toThrow("must be a safe repository-relative file");
    await expect(
      verifyClaimsV1(repo, "claims.json", {
        version: 1,
        claims: [{ kind: "tests_passed", evidence_id: 123 as unknown as string }],
      }),
    ).rejects.toThrow("Invalid predicate evidence_id");
    await expect(
      verifyClaimsV1(repo, "claims.json", {
        version: 1,
        claims: [{ kind: "files_changed", paths: [123 as unknown as string] }],
      }),
    ).rejects.toThrow("files_changed path entries must be strings");
    await expect(
      verifyClaimsV1(repo, "claims.json", {
        version: 1,
        claims: [{ kind: "bogus" as unknown as "tests_passed" }],
      }),
    ).rejects.toThrow("Unsupported claim predicate kind");
    await expect(
      verifyClaimsV1(repo, "claims.json", {
        version: 1,
        claims: [{ kind: "evidence_recorded", kinds: [] }],
      }),
    ).rejects.toThrow("evidence_recorded predicate requires a non-empty list");
    await expect(
      verifyClaimsV1(repo, "claims.json", {
        version: 1,
        claims: [{ kind: "evidence_recorded", kinds: ["bogus" as unknown as "check"] }],
      }),
    ).rejects.toThrow("evidence_recorded predicate requires a non-empty list");

    const runCmdErr = capturedStreams();
    expect(await runVerifyCommandV1(repo, parseVerifyCliArgsV1(["--claims", "missing.json"]), runCmdErr.streams)).toBe(2);

    const origCwd = process.cwd();
    const errSpy = vi.spyOn(console, "error").mockImplementation(() => {});
    const outSpy = vi.spyOn(process.stdout, "write").mockImplementation(() => true);
    try {
      expect(await runCli(["verify", "--bogus"])).toBe(2);
      expect(await runCli(["release", "--bogus"])).toBe(2);
      process.chdir(outside);
      expect(await runCli(["verify", "--claims", "c.json"])).toBe(2);
      expect(await runCli(["release"])).toBe(2);
      expect(await runCli(["security", "--format", "json"])).toBe(4);
    } finally {
      process.chdir(origCwd);
      errSpy.mockRestore();
      outSpy.mockRestore();
    }
  });

  it("enforces Amendment A10 Clause 3 verified, refuted, partial, incomplete, stale, heuristic, and drift semantics", async () => {
    const repo = makeGitRepo("ascout-p9-ver-");
    writeFileSync(join(repo, "changed.ts"), "export const v = 1;\n", "utf8");
    writeFileSync(join(repo, "extra.ts"), "export const e = 2;\n", "utf8");

    // Empty predicates -> NOT_VERIFIED (exit 4), never REFUTED
    writeFileSync(join(repo, "empty.json"), JSON.stringify({ version: 1, agent: "ai-agent", claims: [] }), "utf8");
    const emptyOut = capturedStreams();
    expect(await runVerifyCommandV1(repo, parseVerifyCliArgsV1(["--claims", "empty.json", "--format", "json"]), emptyOut.streams)).toBe(4);
    expect(JSON.parse(emptyOut.stdout.join("")).verdict).toBe("NOT_VERIFIED");

    // Missing evidence -> NOT_VERIFIED (exit 4)
    const missingEvidenceClaims = {
      version: 1,
      claims: [
        { id: "c-test", kind: "tests_passed", statement: "all passed" },
        { id: "c-sec", kind: "security_clean" },
        { id: "c-ev", kind: "evidence_recorded", kinds: ["review"] },
      ],
    } as const;
    writeFileSync(join(repo, "missing-ev.json"), JSON.stringify(missingEvidenceClaims), "utf8");
    const missLoaded = loadClaimManifestV1(repo, "missing-ev.json");
    expect(missLoaded.kind).toBe("ok");
    if (missLoaded.kind === "ok") {
      const missReport = await verifyClaimsV1(repo, missLoaded.pathRel, missLoaded.manifest);
      expect(missReport.verdict).toBe("NOT_VERIFIED");
      expect(missReport.exit_code).toBe(4);
    }

    // Record older evidence on current commit, then edit repo so older evidence becomes STALE
    await recordEvidenceV1(repo, { kind: "check", verdict: "PASS", exit_code: 0, summary: "old check", payload: { ok: true } });
    writeFileSync(join(repo, "changed.ts"), "export const v = 2;\n", "utf8");

    const staleClaims = {
      version: 1,
      claims: [
        { id: "c-stale", kind: "tests_passed" },
        { id: "c-ev-stale", kind: "evidence_recorded", kinds: ["check"] },
      ],
    } as const;
    writeFileSync(join(repo, "stale-claims.json"), JSON.stringify(staleClaims), "utf8");
    const staleLoaded = loadClaimManifestV1(repo, "stale-claims.json");
    if (staleLoaded.kind === "ok") {
      const staleRep = await verifyClaimsV1(repo, staleLoaded.pathRel, staleLoaded.manifest);
      expect(staleRep.verdict).toBe("INCOMPLETE");
      expect(staleRep.exit_code).toBe(4);
    }

    // Files changed verified + partial mix (some verified + missing security) -> PARTIALLY_VERIFIED (exit 4)
    writeFileSync(
      join(repo, "partial.json"),
      JSON.stringify({
        version: 1,
        claims: [
          { id: "c-files", kind: "files_changed", paths: ["changed.ts"] },
          { id: "c-sec", kind: "security_clean" },
        ],
      }),
      "utf8",
    );
    const partialLoaded = loadClaimManifestV1(repo, "partial.json");
    if (partialLoaded.kind === "ok") {
      const partialRep = await verifyClaimsV1(repo, partialLoaded.pathRel, partialLoaded.manifest);
      expect(partialRep.verdict).toBe("PARTIALLY_VERIFIED");
      expect(partialRep.exit_code).toBe(4);
    }

    // Exact file count mismatch & absent file -> REFUTED (exit 1) with contradicting_evidence_refs
    writeFileSync(
      join(repo, "refute-files.json"),
      JSON.stringify({
        version: 1,
        claims: [
          { id: "c-absent", kind: "files_changed", paths: ["nonexistent.ts"] },
          { id: "c-exact", kind: "files_changed", paths: ["changed.ts"], exact: true },
        ],
      }),
      "utf8",
    );
    const refLoaded = loadClaimManifestV1(repo, "refute-files.json");
    if (refLoaded.kind === "ok") {
      const refRep = await verifyClaimsV1(repo, refLoaded.pathRel, refLoaded.manifest);
      expect(refRep.verdict).toBe("REFUTED");
      expect(refRep.exit_code).toBe(1);
      expect(refRep.predicates[0]?.status).toBe("REFUTED");
      expect(refRep.predicates[0]?.reason_code).toBe("FILES_CHANGED_CONTRADICTED");
      expect(refRep.predicates[1]?.status).toBe("REFUTED");
      expect(refRep.predicates[1]?.reason_code).toBe("FILES_CHANGED_CONTRADICTED");
      expect(refRep.contradicting_evidence_refs.length).toBe(1);
    }

    // Independent exact: true file-count mismatch when every listed path exists
    const exactOnlyRep = await verifyClaimsV1(repo, "refute-files.json", {
      version: 1,
      claims: [{ id: "c-exact-only", kind: "files_changed", paths: ["changed.ts"], exact: true }],
    });
    expect(exactOnlyRep.verdict).toBe("REFUTED");
    expect(exactOnlyRep.exit_code).toBe(1);
    expect(exactOnlyRep.predicates[0]?.reason_code).toBe("FILES_CHANGED_CONTRADICTED");

    // Heuristic security exit 1 MUST NOT emit REFUTED (maps to INCOMPLETE)!
    writeFileSync(
      join(repo, "sec-and-inc.json"),
      JSON.stringify({
        version: 1,
        claims: [{ id: "c-sec", kind: "security_clean" }, { id: "c-brw", kind: "browser_verified" }],
      }),
      "utf8",
    );

    await recordEvidenceV1(repo, { kind: "security", verdict: "FINDINGS", exit_code: 1, summary: "sec findings", payload: { n: 1 } });
    await recordEvidenceV1(repo, { kind: "browser", verdict: "INCOMPLETE", exit_code: 4, summary: "browser skip", payload: { n: 0 } });
    const secIncLoaded = loadClaimManifestV1(repo, "sec-and-inc.json");
    if (secIncLoaded.kind === "ok") {
      const secIncRep = await verifyClaimsV1(repo, secIncLoaded.pathRel, secIncLoaded.manifest);
      expect(secIncRep.verdict).toBe("INCOMPLETE");
      expect(secIncRep.predicates[0]?.reason_code).toBe("HEURISTIC_FINDINGS_CANNOT_REFUTE");
      expect(secIncRep.predicates[1]?.reason_code).toBe("EVIDENCE_INCOMPLETE");
    }

    writeFileSync(join(repo, "refute-test.json"), JSON.stringify({ version: 1, claims: [{ kind: "tests_passed", evidence_id: "ev_fail_check_ref_01" }] }), "utf8");
    // Deterministic check fail -> REFUTED (evidence_id written BEFORE worktree digest finalized)
    const failCheck = await recordEvidenceV1(repo, { evidence_id: "ev_fail_check_ref_01", kind: "check", verdict: "FAIL", exit_code: 1, summary: "unit fail", payload: { fail: true } });
    const refTestLoaded = loadClaimManifestV1(repo, "refute-test.json");
    if (refTestLoaded.kind === "ok") {
      const refTestRep = await verifyClaimsV1(repo, refTestLoaded.pathRel, refTestLoaded.manifest);
      expect(refTestRep.verdict).toBe("REFUTED");
      expect(refTestRep.contradicting_evidence_refs).toEqual([failCheck.evidence_id]);
    }

    // Also cover evidence_recorded failing exit 1 -> INCOMPLETE, and direct omitted id
    const checkFailRep = await verifyClaimsV1(repo, "stale-claims.json", {
      version: 1,
      claims: [{ kind: "evidence_recorded", kinds: ["check"] }],
    });
    expect(checkFailRep.exit_code).toBe(4);
    expect(checkFailRep.predicates[0]?.id).toBe("claim-1");

    await recordEvidenceV1(repo, { kind: "check", verdict: "FAIL", exit_code: 1, summary: "fail check", payload: { ok: false } });
    const evRecordedFailRep = await verifyClaimsV1(repo, "stale-claims.json", {
      version: 1,
      claims: [{ kind: "evidence_recorded", kinds: ["check"] }],
    });
    expect(evRecordedFailRep.verdict).toBe("INCOMPLETE");
    expect(evRecordedFailRep.predicates[0]?.reason_code).toBe("RECORDED_EVIDENCE_INVALID");

    await recordEvidenceV1(repo, { kind: "security", verdict: "FINDINGS", exit_code: 1, summary: "cur sec findings", payload: { n: 2 } });
    const evRecordedSecFailRep = await verifyClaimsV1(repo, "stale-claims.json", {
      version: 1,
      claims: [{ kind: "evidence_recorded", kinds: ["security"] }],
    });
    expect(evRecordedSecFailRep.verdict).toBe("INCOMPLETE");
    expect(evRecordedSecFailRep.predicates[0]?.reason_code).toBe("RECORDED_EVIDENCE_INVALID");
    expect(evRecordedSecFailRep.predicates[0]?.detail).not.toContain("deterministic");

    // Passing retry (test or check exit 0) on the SAME source tree MUST NOT mask earlier deterministic check exit 1 or security exit 1!
    const retrySrc = captureEvidenceSourceIdentityV1(repo);
    await recordEvidenceV1(repo, { kind: "test", verdict: "PASS", exit_code: 0, summary: "ok test", payload: { ok: true }, source: retrySrc });
    await recordEvidenceV1(repo, { kind: "check", verdict: "PASS", exit_code: 0, summary: "retry check", payload: { ok: true }, source: retrySrc });
    await recordEvidenceV1(repo, { kind: "security", verdict: "COMPLETE", exit_code: 0, summary: "retry sec", payload: { ok: true }, source: retrySrc });
    const nonMaskingRep = await verifyClaimsV1(repo, "stale-claims.json", {
      version: 1,
      claims: [
        { id: "tp-unmasked", kind: "tests_passed" },
        { id: "nr-unmasked", kind: "no_regressions" },
        { id: "sc-unmasked", kind: "security_clean" },
      ],
    });
    expect(nonMaskingRep.verdict).toBe("REFUTED");
    expect(nonMaskingRep.exit_code).toBe(1);
    expect(nonMaskingRep.predicates[0]?.status).toBe("REFUTED");
    expect(nonMaskingRep.predicates[1]?.status).toBe("REFUTED");
    expect(nonMaskingRep.predicates[2]?.status).toBe("INCOMPLETE");
    expect(nonMaskingRep.predicates[2]?.reason_code).toBe("HEURISTIC_FINDINGS_CANNOT_REFUTE");
    expect(nonMaskingRep.contradicting_evidence_refs).toContain(failCheck.evidence_id);

    // Corrupt non-target file in store turns MISSING and intact bound predicates into INCOMPLETE (storeTampered branch)
    writeFileSync(join(repo, ".ascout", "evidence", "corrupt.json"), "{bad", "utf8");
    const partialTamperLoaded = loadClaimManifestV1(repo, "partial.json");
    if (partialTamperLoaded.kind === "ok" && missLoaded.kind === "ok") {
      const tamperedBound = await verifyClaimsV1(repo, "partial.json", {
        version: 1,
        claims: [{ id: "c-t-chk", kind: "tests_passed" }],
      });
      expect(tamperedBound.exit_code).toBe(4);
      expect(tamperedBound.predicates[0]?.reason_code).toBe("TAMPERED_EVIDENCE");
      const tamperedMissing = await verifyClaimsV1(repo, missLoaded.pathRel, missLoaded.manifest);
      expect(tamperedMissing.verdict).toBe("INCOMPLETE");
    }
  });

  it("enforces Amendment A10 Clause 3 clean pass resolution, CLI verify, source drift, and bound manifest tamper semantics", async () => {
    // Fresh clean repository: test check INCOMPLETE(4) + test PASS(0) -> INCOMPLETE, then check PASS(0) resolves check(4) -> VERIFIED (exit 0)
    const passRepo = makeGitRepo("ascout-p9-verpass-");
    writeFileSync(join(passRepo, "changed.ts"), "export const clean = 1;\n", "utf8");
    writeFileSync(
      join(passRepo, "full.json"),
      JSON.stringify({
        version: 1,
        agent: "agent-alpha",
        claims: [
          { id: "f1", kind: "files_changed", paths: ["changed.ts", "full.json"] },
          { id: "t1", kind: "tests_passed" },
          { id: "n1", kind: "no_regressions" },
          { id: "s1", kind: "security_clean" },
          { id: "b1", kind: "browser_verified" },
          { id: "r1", kind: "runtime_healthy" },
          { id: "e1", kind: "evidence_recorded" },
        ],
      }),
      "utf8",
    );
    await recordEvidenceV1(passRepo, { kind: "check", verdict: "INCOMPLETE", exit_code: 4, summary: "inc check", payload: { ok: false } });
    await recordEvidenceV1(passRepo, { kind: "test", verdict: "PASS", exit_code: 0, summary: "ok test", payload: { ok: true } });
    const unresolvedCheckRep = await verifyClaimsV1(passRepo, "full.json", {
      version: 1,
      claims: [{ id: "tp-inc", kind: "tests_passed" }],
    });
    expect(unresolvedCheckRep.verdict).toBe("INCOMPLETE");
    expect(unresolvedCheckRep.predicates[0]?.reason_code).toBe("EVIDENCE_INCOMPLETE");

    const passEvSrc = captureEvidenceSourceIdentityV1(passRepo);
    const passCheckEv = await recordEvidenceV1(passRepo, { kind: "check", verdict: "PASS", exit_code: 0, summary: "ok check", payload: { ok: true }, source: passEvSrc });
    await recordEvidenceV1(passRepo, { kind: "security", verdict: "COMPLETE", exit_code: 0, summary: "ok sec", payload: { ok: true }, source: passEvSrc });
    await recordEvidenceV1(passRepo, { kind: "browser", verdict: "COMPLETE", exit_code: 0, summary: "ok brw", payload: { ok: true }, source: passEvSrc });
    await recordEvidenceV1(passRepo, { kind: "runtime", verdict: "COMPLETE", exit_code: 0, summary: "ok rt", payload: { ok: true }, source: passEvSrc });

    const origCwd = process.cwd();
    const outSpy = vi.spyOn(process.stdout, "write").mockImplementation(() => true);
    const errWriteSpy = vi.spyOn(process.stderr, "write").mockImplementation(() => true);
    try {
      process.chdir(passRepo);
      expect(await runCli(["verify", "--claims", "full.json", "--record"])).toBe(0);
      expect(await runCli(["verify", "--claims", "full.json", "--format", "json"])).toBe(0);
    } finally {
      process.chdir(origCwd);
      outSpy.mockRestore();
      errWriteSpy.mockRestore();
    }

    // Source drift (tree_digest and repository_id) during verify -> exit 3 with empty discarded predicates
    const fullLoaded = loadClaimManifestV1(passRepo, "full.json");
    const actualSource = composeSourceState(passRepo);
    let srcCalls = 0;
    if (fullLoaded.kind === "ok") {
      const drifted = await verifyClaimsV1(passRepo, fullLoaded.pathRel, fullLoaded.manifest, {
        readSourceState: () => {
          srcCalls += 1;
          return srcCalls === 1 ? actualSource : { ...actualSource, repository_id: "drifted-repo-id" };
        },
      });
      expect(drifted.exit_code).toBe(3);
      expect(drifted.predicates).toEqual([]);
      expect(renderClaimVerifyTerminalV1(drifted)).not.toContain("evidence:");
      expect(renderClaimVerifyTerminalV1({ ...drifted, evidence_id: "ev_1234567890abcdef" })).toContain("evidence: ev_1234567890abcdef");
    }

    // Mutated individual bound manifest -> TAMPERED_EVIDENCE (untrusted !== undefined branch)
    const passCheckPath = join(passRepo, ".ascout", "evidence", `${passCheckEv.evidence_id}.json`);
    const mutatedPassCheck = passCheckEv.manifest_sha256 === "0".repeat(64)
      ? { ...passCheckEv, manifest_sha256: "f".repeat(64) }
      : { ...passCheckEv, manifest_sha256: "0".repeat(64) };
    writeFileSync(passCheckPath, `${JSON.stringify(mutatedPassCheck, null, 2)}\n`, "utf8");
    if (fullLoaded.kind === "ok") {
      const mutatedRep = await verifyClaimsV1(passRepo, fullLoaded.pathRel, fullLoaded.manifest);
      expect(mutatedRep.exit_code).toBe(4);
      expect(mutatedRep.predicates[1]?.reason_code).toBe("TAMPERED_EVIDENCE");
    }
  });

  it("evaluates ascout release across READY, BLOCKED, INCOMPLETE, tamper, --require, and SOURCE_DRIFT via scoreless residual risk", async () => {
    const repo = makeGitRepo("ascout-p9-rel-");

    // 1. Fresh repo without evidence -> INCOMPLETE (exit 4) listing required missing domains in not_executed
    const emptyRel = await evaluateReleaseReadinessV1(repo);
    expect(emptyRel.verdict).toBe("INCOMPLETE");
    expect(emptyRel.exit_code).toBe(4);
    expect(emptyRel.not_executed).toContain("check");
    expect(emptyRel.decision.decision).toBe("blocked");
    expect(renderReleaseTerminalV1(emptyRel)).toContain("uncertain:");

    // 2. Old evidence followed by edit -> STALE -> UNCERTAIN (exit 4)
    await recordEvidenceV1(repo, { kind: "check", verdict: "PASS", exit_code: 0, summary: "old", payload: { ok: true } });
    writeFileSync(join(repo, "app.ts"), "export const a = 1;\n", "utf8");
    const staleRel = await evaluateReleaseReadinessV1(repo);
    expect(staleRel.verdict).toBe("INCOMPLETE");
    expect(staleRel.uncertain).toContain("check");

    // 3. Incomplete exit 4 evidence on current source -> UNCERTAIN (exit 4)
    await recordEvidenceV1(repo, { kind: "check", verdict: "INCOMPLETE", exit_code: 4, summary: "inc", payload: { ok: false } });
    const incRel = await evaluateReleaseReadinessV1(repo);
    expect(incRel.verdict).toBe("INCOMPLETE");
    expect(incRel.uncertain).toContain("check");

    // 4. All 3 core domains PASS on current source -> READY (exit 0), --record saves CAS manifest, --require browser -> INCOMPLETE (exit 4)
    const relPassSrc = captureEvidenceSourceIdentityV1(repo);
    await recordEvidenceV1(repo, { kind: "check", verdict: "PASS", exit_code: 0, summary: "pass check", payload: { ok: true }, source: relPassSrc });
    await recordEvidenceV1(repo, { kind: "review", verdict: "PASS", exit_code: 0, summary: "pass review", payload: { ok: true }, source: relPassSrc });
    await recordEvidenceV1(repo, { kind: "security", verdict: "PASS", exit_code: 0, summary: "pass security", payload: { ok: true }, source: relPassSrc });

    const origCwd = process.cwd();
    const outSpy = vi.spyOn(process.stdout, "write").mockImplementation(() => true);
    const errWriteSpy = vi.spyOn(process.stderr, "write").mockImplementation(() => true);
    try {
      process.chdir(repo);
      expect(await runCli(["release", "--record"])).toBe(0);
      expect(await runCli(["release", "--format", "json"])).toBe(0);
    } finally {
      process.chdir(origCwd);
      outSpy.mockRestore();
      errWriteSpy.mockRestore();
    }
    expect(verifyEvidenceV1(repo, "all").status).toBe("CONTENT_INTEGRITY_VERIFIED");

    const reqBrowser = await evaluateReleaseReadinessV1(repo, { requireDomains: ["browser"] });
    expect(reqBrowser.verdict).toBe("INCOMPLETE");
    expect(reqBrowser.not_executed).toContain("browser");
    await expect(
      evaluateReleaseReadinessV1(repo, { requireDomains: ["bogus" as unknown as "check"] }),
    ).rejects.toThrow("Unsupported required release domain");

    // Also test runReleaseCommandV1 json + terminal and all 7 domains READY
    const allSevenSrc = captureEvidenceSourceIdentityV1(repo);
    await recordEvidenceV1(repo, { kind: "test", verdict: "PASS", exit_code: 0, summary: "ok test", payload: { ok: true }, source: allSevenSrc });
    await recordEvidenceV1(repo, { kind: "browser", verdict: "PASS", exit_code: 0, summary: "ok brw", payload: { ok: true }, source: allSevenSrc });
    await recordEvidenceV1(repo, { kind: "runtime", verdict: "PASS", exit_code: 0, summary: "ok rt", payload: { ok: true }, source: allSevenSrc });
    await recordEvidenceV1(repo, { kind: "verify", verdict: "VERIFIED", exit_code: 0, summary: "ok ver", payload: { ok: true }, source: allSevenSrc });
    const allSevenStreams = capturedStreams();
    expect(await runReleaseCommandV1(repo, parseReleaseCliArgsV1(["--format", "json", "--record"]), allSevenStreams.streams)).toBe(0);
    const allSevenJson = JSON.parse(allSevenStreams.stdout.join(""));
    expect(allSevenJson.not_executed).toEqual([]);
    expect(allSevenJson.evidence_id).toBeTruthy();
    expect(renderReleaseTerminalV1(allSevenJson)).toContain("evidence:");

    // 5. Source drift from an otherwise READY state -> SOURCE_DRIFT (exit 3) with discarded decision (blocked)
    const readyActual = composeSourceState(repo);
    let readyCalls = 0;
    const readyDrifted = await evaluateReleaseReadinessV1(repo, {
      readSourceState: () => {
        readyCalls += 1;
        return readyCalls === 1 ? readyActual : { ...readyActual, repository_id: "drifted-repo-id" };
      },
    });
    expect(readyDrifted.verdict).toBe("SOURCE_DRIFT");
    expect(readyDrifted.exit_code).toBe(3);
    expect(readyDrifted.verified).toEqual([]);
    expect(readyDrifted.failed).toEqual([]);
    expect(readyDrifted.domains).toEqual([]);
    expect(readyDrifted.residual.blocks_release).toBe(true);
    expect(readyDrifted.decision.decision).toBe("blocked");

    // 6. Failing domain -> BLOCKED (exit 1), and passing retry on SAME source tree MUST NOT mask it!
    await recordEvidenceV1(repo, { kind: "test", verdict: "FAIL", exit_code: 1, summary: "fail test", payload: { ok: false } });
    const blockedRel = await evaluateReleaseReadinessV1(repo);
    expect(blockedRel.verdict).toBe("BLOCKED");
    expect(blockedRel.exit_code).toBe(1);
    expect(blockedRel.failed).toContain("test");
    await recordEvidenceV1(repo, { kind: "test", verdict: "PASS", exit_code: 0, summary: "retry pass test", payload: { ok: true } });
    const unmaskedRel = await evaluateReleaseReadinessV1(repo);
    expect(unmaskedRel.verdict).toBe("BLOCKED");
    expect(unmaskedRel.exit_code).toBe(1);
    expect(unmaskedRel.failed).toContain("test");

    // 7. Tampered manifest hash without corrupt.json (both non-core domain and core bound domain) -> BLOCKED (exit 1)
    const benchRepo = makeGitRepo("ascout-p9-tamper-");
    const benchCheckEv = await recordEvidenceV1(benchRepo, { kind: "check", verdict: "PASS", exit_code: 0, summary: "ok check", payload: { ok: true } });
    const benchManifest = await recordEvidenceV1(benchRepo, {
      kind: "benchmark",
      verdict: "COMPLETE",
      exit_code: 0,
      summary: "ok",
      payload: { ok: true },
    });
    const benchPath = join(benchRepo, ".ascout", "evidence", `${benchManifest.evidence_id}.json`);
    const mutatedManifest = benchManifest.manifest_sha256 === "0".repeat(64)
      ? { ...benchManifest, manifest_sha256: "f".repeat(64) }
      : { ...benchManifest, manifest_sha256: "0".repeat(64) };
    writeFileSync(benchPath, `${JSON.stringify(mutatedManifest, null, 2)}\n`, "utf8");
    const tamperedNonCoreRel = await evaluateReleaseReadinessV1(benchRepo);
    expect(tamperedNonCoreRel.verdict).toBe("BLOCKED");
    expect(tamperedNonCoreRel.exit_code).toBe(1);
    expect(tamperedNonCoreRel.failed).toContain("evidence-store");
    expect(tamperedNonCoreRel.failed).toContain("check");

    // Also test untrusted !== undefined branch directly on bound check manifest
    const checkTamperPath = join(benchRepo, ".ascout", "evidence", `${benchCheckEv.evidence_id}.json`);
    const mutatedCheck = benchCheckEv.manifest_sha256 === "0".repeat(64)
      ? { ...benchCheckEv, manifest_sha256: "f".repeat(64) }
      : { ...benchCheckEv, manifest_sha256: "0".repeat(64) };
    writeFileSync(checkTamperPath, `${JSON.stringify(mutatedCheck, null, 2)}\n`, "utf8");
    const tamperedBoundRel = await evaluateReleaseReadinessV1(benchRepo);
    expect(tamperedBoundRel.verdict).toBe("BLOCKED");
    expect(tamperedBoundRel.failed).toContain("check");

    // 8. Corrupt file in store -> BLOCKED (exit 1)
    writeFileSync(join(repo, ".ascout", "evidence", "corrupt.json"), "{tampered", "utf8");
    const tamperedRel = await evaluateReleaseReadinessV1(repo);
    expect(tamperedRel.verdict).toBe("BLOCKED");
    expect(tamperedRel.failed).toContain("evidence-store");
  });

  it("redacts local paths, secret markers, recognized env tokens, and terminal escapes across verify/release", async () => {
    const repo = makeGitRepo("ascout-p9-redact-");
    const nonGit = makeTempDir("ascout-p9-nongit-");
    const bearerTok = ["Bearer ", "secret_", "verify_987654"].join("");
    const ghSecret = ["ghp_", "p9VerifyReleaseToken", "_987654321"].join("");
    const prevGhToken = process.env.GH_TOKEN;
    process.env.GH_TOKEN = ghSecret;
    try {
      for (const badArgs of [[`--bogus-${ghSecret}\x1b[31m`], ["--claims", "claims.json", "--format", `yaml-${ghSecret}\x1b[31m`]]) {
        expect(() => parseVerifyCliArgsV1(badArgs)).toThrow(/ascout verify|Unsupported verify format/);
        expect(() => parseVerifyCliArgsV1(badArgs)).not.toThrow(new RegExp(`${ghSecret}|\\x1b`));
      }
      for (const badRelArgs of [[`--bogus-${ghSecret}\x1b[31m`], ["--format", `yaml-${ghSecret}\x1b[31m`], ["--require", `dom-${ghSecret}\x1b[31m`]]) {
        expect(() => parseReleaseCliArgsV1(badRelArgs)).toThrow(/ascout release|Unsupported release format|--require expects/);
        expect(() => parseReleaseCliArgsV1(badRelArgs)).not.toThrow(new RegExp(`${ghSecret}|\\x1b`));
      }

      writeFileSync(
        join(repo, "claims.json"),
        JSON.stringify({
          version: 1,
          agent: `agent-${ghSecret}-\x1b[31m`,
          claims: [
            { id: `id-${ghSecret}-\x1b[31m`, kind: "files_changed", paths: [`missing-${ghSecret}-\x1b[31m.ts`] },
          ],
        }),
        "utf8",
      );
      writeFileSync(
        join(nonGit, "claims.json"),
        JSON.stringify({ version: 1, claims: [{ id: "c1", kind: "tests_passed" }] }),
        "utf8",
      );

      const loadedRed = loadClaimManifestV1(repo, "claims.json");
      expect(loadedRed.kind).toBe("ok");
      if (loadedRed.kind === "ok") {
        const rep = await verifyClaimsV1(repo, loadedRed.pathRel, loadedRed.manifest);
        const repText = JSON.stringify(rep);
        expect(repText).not.toContain(ghSecret);
        expect(repText).not.toContain("987654321");
        expect(repText).not.toContain("\x1b");
      }

      const vErr = capturedStreams();
      expect(
        await runVerifyCommandV1(nonGit, parseVerifyCliArgsV1(["--claims", "claims.json"]), vErr.streams),
      ).toBe(2);
      expect(vErr.stderr.join("")).toContain("ascout verify:");
      expect(vErr.stderr.join("")).not.toContain(nonGit);

      const vSecretErr = capturedStreams();
      expect(
        await runVerifyCommandV1(
          repo,
          parseVerifyCliArgsV1(["--claims", `/abs/${bearerTok}/${ghSecret}/\x1b[31m/claims.json`]),
          vSecretErr.streams,
        ),
      ).toBe(2);
      expect(vSecretErr.stderr.join("")).toContain("ascout verify:");
      expect(vSecretErr.stderr.join("")).not.toContain("verify_987654");
      expect(vSecretErr.stderr.join("")).not.toContain(ghSecret);
      expect(vSecretErr.stderr.join("")).not.toContain("987654321");
      expect(vSecretErr.stderr.join("")).not.toContain("\x1b");

      const rErr = capturedStreams();
      expect(await runReleaseCommandV1(nonGit, parseReleaseCliArgsV1([]), rErr.streams)).toBe(2);
      expect(rErr.stderr.join("")).toContain("ascout release:");
      expect(rErr.stderr.join("")).not.toContain(nonGit);

      // Clean claims -> --record on verify & release persists valid CAS manifests
      writeFileSync(
        join(repo, "claims.json"),
        JSON.stringify({ version: 1, claims: [{ id: "c1", kind: "tests_passed" }] }),
        "utf8",
      );
      await recordEvidenceV1(repo, {
        kind: "check",
        verdict: "PASS",
        exit_code: 0,
        summary: "check pass",
        payload: { exit_code: 0 },
      });
      const vOk = capturedStreams();
      expect(
        await runVerifyCommandV1(
          repo,
          parseVerifyCliArgsV1(["--claims", "claims.json", "--record", "--format", "json"]),
          vOk.streams,
        ),
      ).toBe(0);
      const vParsed = JSON.parse(vOk.stdout.join("")) as { evidence_id?: string };
      expect(vParsed.evidence_id).toBeTruthy();

      await recordEvidenceV1(repo, { kind: "review", verdict: "COMPLETE", exit_code: 0, summary: "rev pass", payload: { ok: true } });
      await recordEvidenceV1(repo, { kind: "security", verdict: "PASS", exit_code: 0, summary: "sec pass", payload: { ok: true } });
      const rOk = capturedStreams();
      expect(
        await runReleaseCommandV1(
          repo,
          parseReleaseCliArgsV1(["--record", "--format", "json"]),
          rOk.streams,
        ),
      ).toBe(0);
      const rParsed = JSON.parse(rOk.stdout.join("")) as { evidence_id?: string };
      expect(rParsed.evidence_id).toBeTruthy();
      expect(verifyEvidenceV1(repo, "all").status).toBe("CONTENT_INTEGRITY_VERIFIED");
    } finally {
      if (prevGhToken === undefined) {
        delete process.env.GH_TOKEN;
      } else {
        process.env.GH_TOKEN = prevGhToken;
      }
    }
  });
});
