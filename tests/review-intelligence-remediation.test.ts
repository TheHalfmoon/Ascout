import { describe, expect, it } from "vitest";

import { runDeterministicReviewV2 } from "../src/assurance/review/deterministic-review.js";
import { runCoordinatedReviewPipelineV3 } from "../src/assurance/review/pipeline.js";
import { verifyAndClusterFindingsV3 } from "../src/assurance/review/verification-engine.js";

const HEAD = "f".repeat(40);

function reviewSingle(path: string, content: string, baseContent?: string) {
  return runDeterministicReviewV2({
    target_id: "remediation-test",
    head_sha: HEAD,
    scope_kind: baseContent !== undefined ? "range" : "commit",
    base_ref: "main",
    files: [
      {
        path,
        change_kind: baseContent !== undefined ? "modified" : "added",
        line_semantics: "text",
        changed_new_line_ranges: [{ start_line: 1, end_line: content.split("\n").length }],
        content,
        ...(baseContent !== undefined ? { base_content: baseContent } : {}),
      },
    ],
  });
}

describe("Review intelligence remediation rules (TAINT001-006, REV004, REV019-023, AI filter)", () => {
  it("detects intra-procedural parameter taint for SQLi, CmdInj, Path Traversal, and SSRF while passing safe guards", () => {
    const sqli = reviewSingle(
      "src/users.ts",
      [
        "export function findUsers(db: any, role: string) {",
        "  const sql = \"SELECT id FROM users WHERE role = '\" + role + \"'\";",
        "  return db.query(sql);",
        "}",
      ].join("\n"),
    );
    expect(sqli.findings.some((f) => f.rule_id === "TAINT001")).toBe(true);

    const safeSql = reviewSingle(
      "src/users-safe.ts",
      [
        "export function findUsers(db: any, role: string) {",
        "  return db.query(\"SELECT id FROM users WHERE role = $1\", [role]);",
        "}",
      ].join("\n"),
    );
    expect(safeSql.findings.some((f) => f.rule_id === "TAINT001")).toBe(false);

    const cmdInj = reviewSingle(
      "src/archive.ts",
      [
        'import { execSync } from "node:child_process";',
        "export function archive(tag: string) {",
        "  const cmd = `tar -cf ${tag}.tar src/`;",
        "  return execSync(cmd);",
        "}",
      ].join("\n"),
    );
    expect(cmdInj.findings.some((f) => f.rule_id === "TAINT002")).toBe(true);

    const safeExec = reviewSingle(
      "src/archive-safe.ts",
      [
        'import { execFileSync } from "node:child_process";',
        "export function status(cwd: string) {",
        '  return execFileSync("git", ["status", "--short"], { cwd, shell: false });',
        "}",
      ].join("\n"),
    );
    expect(safeExec.findings.some((f) => f.rule_id === "TAINT002")).toBe(false);

    const pathTrav = reviewSingle(
      "src/read.ts",
      [
        'import { readFileSync } from "node:fs";',
        'import { join } from "node:path";',
        "export function readUpload(name: string) {",
        '  const target = join("/var/uploads", name);',
        '  return readFileSync(target, "utf8");',
        "}",
      ].join("\n"),
    );
    expect(pathTrav.findings.some((f) => f.rule_id === "TAINT005")).toBe(true);

    const safePath = reviewSingle(
      "src/read-safe.ts",
      [
        'import { readFileSync, realpathSync } from "node:fs";',
        'import { isAbsolute, relative, resolve } from "node:path";',
        "export function readSafe(baseDir: string, relFile: string) {",
        "  const root = realpathSync(baseDir);",
        "  const candidate = resolve(root, relFile);",
        "  const rel = relative(root, candidate);",
        '  if (!rel || rel.startsWith("..") || isAbsolute(rel)) throw new Error("escape");',
        '  return readFileSync(candidate, "utf8");',
        "}",
      ].join("\n"),
    );
    expect(safePath.findings.some((f) => f.rule_id === "TAINT005")).toBe(false);

    const ssrf = reviewSingle(
      "src/webhook.ts",
      [
        "export async function fetchPreview(userUrl: string) {",
        "  const resp = await fetch(userUrl);",
        "  return resp.text();",
        "}",
      ].join("\n"),
    );
    expect(ssrf.findings.some((f) => f.rule_id === "TAINT006")).toBe(true);

    const safeSsrf = reviewSingle(
      "src/webhook-safe.ts",
      [
        "export async function fetchPreview(userUrl: string) {",
        "  const parsed = new URL(userUrl);",
        '  if (parsed.hostname !== "api.example.com") throw new Error("blocked");',
        "  return (await fetch(parsed.toString())).text();",
        "}",
        "export async function fetchHealth() {",
        '  return (await fetch("https://status.example.com/ok")).text();',
        "}",
      ].join("\n"),
    );
    expect(safeSsrf.findings.some((f) => f.rule_id === "TAINT006")).toBe(false);

    const pySsrf = reviewSingle(
      "src/py_fetch.py",
      [
        "import requests",
        "def proxy(target_url):",
        "    return requests.get(target_url).text",
      ].join("\n"),
    );
    expect(pySsrf.findings.some((f) => f.rule_id === "TAINT006")).toBe(true);
  });

  it("detects REV004 fail-open catch, REV019 conditional assign, REV020 off-by-one, REV021 unawaited async, REV022 missing tenant SQL, and REV023 unsafe null cast cleanly", () => {
    const failOpen = reviewSingle(
      "src/auth.ts",
      [
        "export function verifyToken(check: (t: string) => boolean, tok: string): boolean {",
        "  try { return check(tok); }",
        "  catch {",
        "    return true;",
        "  }",
        "}",
      ].join("\n"),
    );
    expect(failOpen.findings.some((f) => f.rule_id === "REV004")).toBe(true);

    const condAssign = reviewSingle(
      "src/session.ts",
      [
        "export function grant(user: { isAdmin: boolean }) {",
        "  if (user.isAdmin = true) return true;",
        "  return false;",
        "}",
      ].join("\n"),
    );
    expect(condAssign.findings.some((f) => f.rule_id === "REV019")).toBe(true);

    const safeCompare = reviewSingle(
      "src/session-ok.ts",
      [
        "export function grant(user: { isAdmin: boolean }) {",
        "  if (user.isAdmin === true) return true;",
        "  return false;",
        "}",
      ].join("\n"),
    );
    expect(safeCompare.findings.some((f) => f.rule_id === "REV019")).toBe(false);

    const offByOne = reviewSingle(
      "src/batch.ts",
      [
        "export function collectIds(items: Array<{ id: string }>): string[] {",
        "  const out: string[] = [];",
        "  for (let i = 0; i <= items.length; i++) {",
        "    out.push(items[i].id);",
        "  }",
        "  return out;",
        "}",
      ].join("\n"),
    );
    expect(offByOne.findings.some((f) => f.rule_id === "REV020")).toBe(true);

    const unawaited = reviewSingle(
      "src/audit.ts",
      [
        "export async function recordAndRespond(store: { append: (s: string) => Promise<void> }, msg: string) {",
        "  store.append(msg);",
        "  return { recorded: true };",
        "}",
      ].join("\n"),
    );
    expect(unawaited.findings.some((f) => f.rule_id === "REV021")).toBe(true);

    const awaited = reviewSingle(
      "src/audit-ok.ts",
      [
        "export async function recordAndRespond(store: { append: (s: string) => Promise<void> }, msg: string) {",
        "  await store.append(msg);",
        "  return { recorded: true };",
        "}",
      ].join("\n"),
    );
    expect(awaited.findings.some((f) => f.rule_id === "REV021")).toBe(false);

    const idor = reviewSingle(
      "src/billing.ts",
      [
        "export async function deleteInvoice(db: any, invoiceId: string, _tenantId: string) {",
        '  return db.query("DELETE FROM invoices WHERE id = $1", [invoiceId]);',
        "}",
      ].join("\n"),
    );
    expect(idor.findings.some((f) => f.rule_id === "REV022")).toBe(true);

    const scopedSql = reviewSingle(
      "src/billing-ok.ts",
      [
        "export async function deleteInvoice(db: any, invoiceId: string, tenantId: string) {",
        '  return db.query("DELETE FROM invoices WHERE id = $1 AND tenant_id = $2", [invoiceId, tenantId]);',
        "}",
      ].join("\n"),
    );
    expect(scopedSql.findings.some((f) => f.rule_id === "REV022")).toBe(false);

    const nullCast = reviewSingle(
      "src/lookup.ts",
      [
        "export function findItem(items: string[], target: string): string {",
        "  const hit = items.find((x) => x === target);",
        "  return (hit ?? null) as unknown as string;",
        "}",
      ].join("\n"),
    );
    expect(nullCast.findings.some((f) => f.rule_id === "REV023")).toBe(true);
  });

  it("rejects factually contradicted AI hallucinations while retaining genuine AI advisories", () => {
    const safeSqlCode = [
      "export async function getUser(db: any, userId: string, tenantId: string) {",
      '  if (!userId || !tenantId) throw new Error("missing ids");',
      '  return db.query("SELECT * FROM users WHERE id = $1 AND tenant_id = $2", [userId, tenantId]);',
      "}",
    ].join("\n");
    const safeFdCode = [
      'import { closeSync, openSync } from "node:fs";',
      "export function readFd(path: string) {",
      '  const fd = openSync(path, "r");',
      "  try { return fd; } finally { closeSync(fd); }",
      "}",
    ].join("\n");
    const safePathCode = [
      "// clean contained reader",
      'import { readFileSync } from "node:fs";',
      'import { isAbsolute, relative, resolve } from "node:path";',
      "export function readBoxed(root: string, p: string) {",
      "  const full = resolve(root, p);",
      "  const rel = relative(root, full);",
      '  if (!rel || rel.startsWith("..") || isAbsolute(rel)) throw new Error("bad");',
      '  return readFileSync(full, "utf8");',
      "}",
    ].join("\n");

    const fileContents = new Map<string, string>([
      ["src/safe-sql.ts", safeSqlCode],
      ["src/safe-fd.ts", safeFdCode],
      ["src/safe-path.ts", safePathCode],
    ]);

    const res = verifyAndClusterFindingsV3(
      [
        {
          source_kind: "ai_advisory",
          engine_id: "ollama:1.5b",
          rule_id: "AI-SECURITY",
          severity: "high",
          validation_hint: "ADVISORY",
          path: "src/safe-sql.ts",
          line: 3,
          message: "SQL injection risk because query does not use placeholders.",
          remediation: "Parameterize",
        },
        {
          source_kind: "ai_advisory",
          engine_id: "ollama:1.5b",
          rule_id: "AI-BUG",
          severity: "high",
          validation_hint: "ADVISORY",
          path: "src/safe-sql.ts",
          line: 2,
          message: "Function does not validate or check when tenantId is missing or not set.",
          remediation: "Throw on missing",
        },
        {
          source_kind: "ai_advisory",
          engine_id: "ollama:1.5b",
          rule_id: "AI-LEAK",
          severity: "medium",
          validation_hint: "ADVISORY",
          path: "src/safe-fd.ts",
          line: 3,
          message: "File descriptor is not closed and causes a resource leak.",
          remediation: "Close in finally",
        },
        {
          source_kind: "ai_advisory",
          engine_id: "ollama:1.5b",
          rule_id: "AI-COMMENT",
          severity: "low",
          validation_hint: "ADVISORY",
          path: "src/safe-path.ts",
          line: 1,
          message: "Claim on comment line",
          remediation: "Ignore",
        },
        {
          source_kind: "ai_advisory",
          engine_id: "ollama:1.5b",
          rule_id: "AI-TRAV",
          severity: "high",
          validation_hint: "ADVISORY",
          path: "src/safe-path.ts",
          line: 8,
          message: "Potential path traversal escapes the root directory.",
          remediation: "Validate root",
        },
      ],
      { fileContents, enforceLineageOrderV: true },
    );

    expect(res.findings).toEqual([]);
    expect(res.state_counts.REJECTED).toBe(5);
    expect(res.loss_accounting.every((l) => l.reason_code === "AI_FACTUALLY_CONTRADICTED")).toBe(true);

    // Legitimate AI finding on real logic flaw is preserved cleanly as UNCONFIRMED
    const realPipe = runCoordinatedReviewPipelineV3({
      reviewInput: {
        target_id: "ai-keep",
        head_sha: HEAD,
        scope_kind: "commit",
        base_ref: "main",
        files: [
          {
            path: "src/logic.ts",
            change_kind: "added",
            line_semantics: "text",
            changed_new_line_ranges: [{ start_line: 1, end_line: 3 }],
            content: "export function discount(price: number) {\n  return price * 2;\n}\n",
          },
        ],
      },
      snapshotStart: { head_sha: HEAD, tree_digest: "t-keep" },
      snapshotEnd: { head_sha: HEAD, tree_digest: "t-keep" },
      aiCandidates: [
        {
          source_kind: "ai_advisory",
          engine_id: "ollama:qwen",
          rule_id: "AI-LOGIC",
          severity: "medium",
          validation_hint: "ADVISORY",
          path: "src/logic.ts",
          line: 2,
          message: "Multiplies price by 2 instead of applying discount fraction.",
          remediation: "Multiply by (1 - rate).",
        },
      ],
    });
    expect(realPipe.findings.some((f) => f.rule_id === "AI-LOGIC" && f.verification_state === "UNCONFIRMED")).toBe(true);
  });
});
