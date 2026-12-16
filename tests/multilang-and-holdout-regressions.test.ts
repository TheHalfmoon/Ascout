import { execFileSync } from "node:child_process";
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

import { afterEach, describe, expect, it } from "vitest";

import { findMultiLangIssuesV1, isSupportedMultiLangFileV1 } from "../src/assurance/ast/multi-lang-rules.js";
import { runDeterministicReviewV2 } from "../src/assurance/review/deterministic-review.js";
import { runCoordinatedReviewPipelineV3 } from "../src/assurance/review/pipeline.js";
import { runSecurityAuditV1 } from "../src/assurance/security/audit-engine.js";

const HEAD = "a".repeat(40);
const SNAP = { head_sha: HEAD, tree_digest: "b".repeat(64) } as const;
const TEMP_DIRS: string[] = [];

function createTempRepo(files: Record<string, string>): string {
  const root = mkdtempSync(join(tmpdir(), "ascout-w3-holdout-"));
  TEMP_DIRS.push(root);
  execFileSync("git", ["init", "-q"], { cwd: root });
  for (const [rel, content] of Object.entries(files)) {
    const abs = join(root, rel);
    mkdirSync(dirname(abs), { recursive: true });
    writeFileSync(abs, content, "utf8");
  }
  execFileSync("git", ["add", "."], { cwd: root });
  execFileSync(
    "git",
    ["-c", "user.name=Ascout Test", "-c", "user.email=test@example.invalid", "-c", "commit.gpgsign=false", "commit", "-q", "-m", "init"],
    { cwd: root },
  );
  return root;
}

afterEach(() => {
  while (TEMP_DIRS.length > 0) {
    rmSync(TEMP_DIRS.pop()!, { recursive: true, force: true });
  }
});

describe("Wave 3 holdout regressions (U19/U23/U11) and C/C++/C# analyzers", { timeout: 60_000 }, () => {
  it("detects Python f-string/.format/% SQLi (U19) while exempting parameterized queries", async () => {
    const fstringSrc = [
      "def fetch_orders(cur, status):",
      "    return cur.execute(f\"SELECT id, total FROM orders WHERE status = '{status}'\")",
      "",
    ].join("\n");
    const safeParamSrc = [
      "def fetch_orders_safe(cur, status):",
      '    return cur.execute("SELECT id, total FROM orders WHERE status = %s", (status,))',
      "",
    ].join("\n");

    const revBad = runDeterministicReviewV2({
      target_id: "u19-bad",
      head_sha: HEAD,
      scope_kind: "commit",
      base_ref: "base",
      head_ref: HEAD,
      files: [{ path: "app/orders.py", change_kind: "added", line_semantics: "text", changed_new_line_ranges: [{ start_line: 1, end_line: 2 }], content: fstringSrc }],
    });
    expect(revBad.findings.some((f) => f.rule_id === "TAINT001")).toBe(true);

    const repo = createTempRepo({
      "app/orders_bad.py": fstringSrc,
      "app/orders_fmt.py": 'def q(cur, uid):\n    return cur.execute("SELECT * FROM users WHERE id = {}".format(uid))\n',
      "app/orders_safe.py": safeParamSrc,
    });
    const sec = await runSecurityAuditV1(repo, {});
    expect(sec.kind).toBe("report");
    if (sec.kind === "report") {
      expect(sec.report.findings.some((f) => f.rule_id === "SEC003" && f.path === "app/orders_bad.py")).toBe(true);
      expect(sec.report.findings.some((f) => f.rule_id === "SEC003" && f.path === "app/orders_fmt.py")).toBe(true);
      expect(sec.report.findings.some((f) => f.path === "app/orders_safe.py")).toBe(false);
    }

    const revSafe = runDeterministicReviewV2({
      target_id: "u19-safe",
      head_sha: HEAD,
      scope_kind: "commit",
      base_ref: "base",
      head_ref: HEAD,
      files: [{ path: "app/orders_safe.py", change_kind: "added", line_semantics: "text", changed_new_line_ranges: [{ start_line: 1, end_line: 2 }], content: safeParamSrc }],
    });
    expect(revSafe.findings).toHaveLength(0);
  });

  it("detects non-literal Rust Command::new('sh') '-c' injection (U23) while exempting literals and direct argv binaries", async () => {
    const unsafeRs = [
      "use std::process::Command;",
      "pub fn run_user(cmd: &str) {",
      '    let _ = Command::new("sh")',
      '        .arg("-c")',
      "        .arg(cmd)",
      "        .status();",
      "}",
      "",
    ].join("\n");
    const safeLiteralRs = [
      "use std::process::Command;",
      "pub fn run_literal() {",
      '    let _ = Command::new("sh").arg("-c").arg("echo ok").status();',
      '    let _ = Command::new("git").arg("status").arg("-s").status();',
      "}",
      "",
    ].join("\n");
    const safeDirectBinaryRs = [
      "use std::process::Command;",
      "pub fn run_git(branch: &str) {",
      '    let _ = Command::new("git").arg("show").arg(branch).status();',
      "}",
      "",
    ].join("\n");

    const revBad = runDeterministicReviewV2({
      target_id: "u23-bad",
      head_sha: HEAD,
      scope_kind: "commit",
      base_ref: "base",
      head_ref: HEAD,
      files: [{ path: "src/run.rs", change_kind: "added", line_semantics: "text", changed_new_line_ranges: [{ start_line: 1, end_line: 7 }], content: unsafeRs }],
    });
    expect(revBad.findings.some((f) => f.rule_id === "REV003")).toBe(true);

    const revSafe = runDeterministicReviewV2({
      target_id: "u23-safe",
      head_sha: HEAD,
      scope_kind: "commit",
      base_ref: "base",
      head_ref: HEAD,
      files: [
        { path: "src/safe_lit.rs", change_kind: "added", line_semantics: "text", changed_new_line_ranges: [{ start_line: 1, end_line: 5 }], content: safeLiteralRs },
        { path: "src/safe_git.rs", change_kind: "added", line_semantics: "text", changed_new_line_ranges: [{ start_line: 1, end_line: 4 }], content: safeDirectBinaryRs },
      ],
    });
    expect(revSafe.findings).toHaveLength(0);

    const repo = createTempRepo({
      "src/unsafe_run.rs": unsafeRs,
      "src/safe_lit.rs": safeLiteralRs,
      "src/safe_git.rs": safeDirectBinaryRs,
    });
    const sec = await runSecurityAuditV1(repo, {});
    expect(sec.kind).toBe("report");
    if (sec.kind === "report") {
      expect(sec.report.findings.some((f) => f.rule_id === "SEC002" && f.path === "src/unsafe_run.rs")).toBe(true);
      expect(sec.report.findings.some((f) => f.path === "src/safe_lit.rs" || f.path === "src/safe_git.rs")).toBe(false);
    }
  });

  it("detects context-sensitive SHA-1 security hashing (U11) while exempting non-security checksums", async () => {
    const unsafeTs = [
      'import { createHash } from "node:crypto";',
      "export function fingerprintSecret(secret: string): string {",
      '  return createHash("sha1").update(secret).digest("hex");',
      "}",
      "",
    ].join("\n");
    const safeTs = [
      'import { createHash } from "node:crypto";',
      "export function computeEtagChecksum(payload: Buffer): string {",
      '  return createHash("sha1").update(payload).digest("hex");',
      "}",
      "",
    ].join("\n");
    const unsafePy = [
      "import hashlib",
      "def sign_session_token(token: str) -> str:",
      "    return hashlib.sha1(token.encode()).hexdigest()",
      "",
    ].join("\n");
    const safePy = [
      "import hashlib",
      "def blob_checksum(data: bytes) -> str:",
      "    return hashlib.sha1(data, usedforsecurity=False).hexdigest()",
      "",
    ].join("\n");

    const repo = createTempRepo({
      "src/auth/secret_fp.ts": unsafeTs,
      "src/http/etag.ts": safeTs,
      "app/token.py": unsafePy,
      "app/blob.py": safePy,
    });
    const sec = await runSecurityAuditV1(repo, {});
    expect(sec.kind).toBe("report");
    if (sec.kind === "report") {
      expect(sec.report.findings.some((f) => f.path === "src/auth/secret_fp.ts" && (f.rule_id === "SEC007" || f.rule_id === "SEC019"))).toBe(true);
      expect(sec.report.findings.some((f) => f.path === "app/token.py" && f.rule_id === "SEC007")).toBe(true);
      expect(sec.report.findings.some((f) => f.path === "src/http/etag.ts" || f.path === "app/blob.py")).toBe(false);
    }

    const revBad = runDeterministicReviewV2({
      target_id: "u11-bad",
      head_sha: HEAD,
      scope_kind: "commit",
      base_ref: "base",
      head_ref: HEAD,
      files: [{ path: "src/auth/secret_fp.ts", change_kind: "added", line_semantics: "text", changed_new_line_ranges: [{ start_line: 1, end_line: 4 }], content: unsafeTs }],
    });
    expect(revBad.findings.some((f) => f.rule_id === "REV009")).toBe(true);

    const revSafe = runDeterministicReviewV2({
      target_id: "u11-safe",
      head_sha: HEAD,
      scope_kind: "commit",
      base_ref: "base",
      head_ref: HEAD,
      files: [{ path: "src/http/etag.ts", change_kind: "added", line_semantics: "text", changed_new_line_ranges: [{ start_line: 1, end_line: 4 }], content: safeTs }],
    });
    expect(revSafe.findings).toHaveLength(0);
  });

  it("detects C/C++ (CPP001–CPP004) and C# (CS001–CS004) security/memory issues and exempts safe code", () => {
    expect(isSupportedMultiLangFileV1("src/parser.cpp")).toBe(true);
    expect(isSupportedMultiLangFileV1("src/Service.cs")).toBe(true);

    const badCpp = [
      "void handle(const char* input, char* out, size_t n) {",
      "  strcpy(out, input);",
      "  system(input);",
      "  printf(input);",
      "  memcpy(out, input, n);",
      "}",
      "",
    ].join("\n");
    const safeCpp = [
      "void handle_safe(const char* input, char* out, size_t n) {",
      '  snprintf(out, 64, "%s", input);',
      '  system("clear");',
      "  if (n < 64) { memcpy(out, input, n); }",
      "}",
      "",
    ].join("\n");

    const badCs = [
      "public class Repo {",
      '  public object Load(string id, byte[] blob, string arg) {',
      '    var cmd = new SqlCommand($"SELECT * FROM Users WHERE Id = {id}");',
      "    var bf = new BinaryFormatter();",
      '    Process.Start("cmd.exe", arg);',
      '    ServicePointManager.ServerCertificateValidationCallback += (s, c, ch, err) => true;',
      '    HttpClientHandler h = new HttpClientHandler { ServerCertificateCustomValidationCallback = (m, c, ch, e) => true };',
      "    return cmd;",
      "  }",
      "}",
      "",
    ].join("\n");
    const safeCs = [
      "public class SafeRepo {",
      "  public void Run(SqlConnection conn, string id) {",
      '    var cmd = new SqlCommand("SELECT * FROM Users WHERE Id = @id", conn);',
      '    cmd.Parameters.AddWithValue("@id", id);',
      '    var hash = SHA256.Create();',
      '    Process.Start("git", "status");',
      "  }",
      "}",
      "",
    ].join("\n");

    expect(findMultiLangIssuesV1("src/bad.cpp", badCpp).map((i) => i.rule_id)).toEqual([
      "CPP001",
      "CPP002",
      "CPP003",
      "CPP004",
    ]);
    expect(findMultiLangIssuesV1("src/safe.cpp", safeCpp)).toHaveLength(0);

    expect(findMultiLangIssuesV1("src/Bad.cs", badCs).map((i) => i.rule_id)).toEqual([
      "CS001",
      "CS002",
      "CS003",
      "CS004",
    ]);
    expect(findMultiLangIssuesV1("src/Safe.cs", safeCs)).toHaveLength(0);

    const v3 = runCoordinatedReviewPipelineV3({
      reviewInput: {
        target_id: "cpp-cs-v3",
        head_sha: HEAD,
        scope_kind: "commit",
        base_ref: "base",
        head_ref: HEAD,
        files: [
          { path: "src/bad.cpp", change_kind: "added", line_semantics: "text", changed_new_line_ranges: [{ start_line: 1, end_line: 6 }], content: badCpp },
          { path: "src/Bad.cs", change_kind: "added", line_semantics: "text", changed_new_line_ranges: [{ start_line: 1, end_line: 10 }], content: badCs },
        ],
      },
      snapshotStart: SNAP,
      snapshotEnd: SNAP,
    });
    expect(v3.outcome).toBe("FINDINGS");
    expect(v3.exit_code).toBe(1);
    expect(v3.blocking_finding_ids.length).toBe(7);
    expect(v3.taxonomy_counts.confirmed_security_vulnerability).toBe(7);
    expect(v3.taxonomy_counts.unverified_hypothesis).toBe(1);
  });
});
