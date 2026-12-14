import { escapeTerminalText } from "../../terminal-text.js";
import { ASCOUT_PACKAGE_VERSION } from "../../version.js";
import type { ValidatedFixProposalV1 } from "./fix-validator.js";
import type { CoordinatedReviewReportV3 } from "./pipeline.js";
import type { CalibratedSeverityV3, StructuredReviewFindingV3 } from "./verification-engine.js";

const SEVERITY_RANK: Readonly<Record<CalibratedSeverityV3, number>> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
};

function compareUtf8(a: string, b: string): number {
  return Buffer.compare(Buffer.from(a, "utf8"), Buffer.from(b, "utf8"));
}

function sortFindingsV3(findings: readonly StructuredReviewFindingV3[]): StructuredReviewFindingV3[] {
  return [...findings].sort((a, b) =>
    compareUtf8(
      `${a.path}\0${String(a.line).padStart(8, "0")}\0${a.rule_id}\0${a.finding_id}`,
      `${b.path}\0${String(b.line).padStart(8, "0")}\0${b.rule_id}\0${b.finding_id}`,
    ),
  );
}

function sarifLevel(severity: CalibratedSeverityV3): "error" | "warning" | "note" {
  if (severity === "critical" || severity === "high") return "error";
  if (severity === "medium") return "warning";
  return "note";
}

function stripXmlInvalidControls(value: string): string {
  return value.replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\uFFFE\uFFFF]/gu, "");
}

function escapeXml(value: string): string {
  return stripXmlInvalidControls(value)
    .replace(/&/gu, "&amp;")
    .replace(/</gu, "&lt;")
    .replace(/>/gu, "&gt;")
    .replace(/"/gu, "&quot;")
    .replace(/'/gu, "&apos;");
}

function escapeMarkdownInlineCode(value: string): string {
  return escapeTerminalText(value).replace(/`/gu, "'");
}

function escapeMarkdownCell(value: string): string {
  return escapeMarkdownInlineCode(value).replace(/\|/gu, "\\|");
}

function sanitizeMultilineDiffFence(value: string): { readonly fence: string; readonly body: string } {
  const safeBody = value
    .split("\n")
    .map((line) => escapeTerminalText(line.replace(/\r$/u, "")))
    .join("\n");
  const matches = safeBody.match(/`+/gu) ?? [];
  let maxRun = 2;
  for (const run of matches) {
    if (run.length > maxRun) {
      maxRun = run.length;
    }
  }
  return { fence: "`".repeat(maxRun + 1), body: safeBody };
}

function sarifCodeFlowsForFinding(finding: StructuredReviewFindingV3): unknown[] | undefined {
  if (finding.taint_steps === undefined || finding.taint_steps.length === 0) {
    return undefined;
  }
  const locations = finding.taint_steps.map((step) => ({
    location: {
      physicalLocation: {
        artifactLocation: { uri: finding.path },
        region: { startLine: step.line },
      },
      message: {
        text: `[${step.kind}] ${escapeTerminalText(step.snippet)}`,
      },
    },
  }));
  return [{ threadFlows: [{ locations }] }];
}

function sarifFixesForFinding(
  finding: StructuredReviewFindingV3,
  fixes: readonly ValidatedFixProposalV1[],
): unknown[] | undefined {
  const matching = fixes.filter(
    (fix) =>
      fix.verdict !== "REJECTED_FIX" &&
      fix.path.replace(/\\/gu, "/") === finding.path &&
      fix.target_rule_id === finding.rule_id &&
      Math.abs(fix.target_line - finding.line) <= 2 &&
      fix.unified_diff !== null,
  );
  if (matching.length === 0) {
    return undefined;
  }
  return matching.map((fix) => ({
    description: {
      text: `Ascout ${fix.verdict} advisory fix for ${fix.target_rule_id} (${fix.gates.length} gates evaluated).`,
    },
    artifactChanges: [
      {
        artifactLocation: { uri: fix.path.replace(/\\/gu, "/") },
        replacements: [
          {
            deletedRegion: { startLine: fix.target_line },
            insertedContent: { text: fix.unified_diff! },
          },
        ],
      },
    ],
  }));
}

/**
 * Renders a deterministic JSON v3 representation of a `CoordinatedReviewReportV3`.
 */
export function renderCoordinatedReviewJsonV3(report: CoordinatedReviewReportV3): string {
  return `${JSON.stringify(report, null, 2)}\n`;
}

/**
 * Renders a SARIF 2.1.0 interchange document for a `CoordinatedReviewReportV3`, including taint
 * `codeFlows`, semantic fingerprints, optional mechanically validated advisory `fixes`, and
 * explicit non-canonical-truth interchange properties.
 */
export function renderCoordinatedReviewSarifV3(
  report: CoordinatedReviewReportV3,
  fixes: readonly ValidatedFixProposalV1[] = [],
): string {
  const sortedFindings = sortFindingsV3(report.findings);

  const ruleMap = new Map<string, CalibratedSeverityV3>();
  for (const f of sortedFindings) {
    const existing = ruleMap.get(f.rule_id);
    if (existing === undefined || SEVERITY_RANK[f.calibrated_severity] > SEVERITY_RANK[existing]) {
      ruleMap.set(f.rule_id, f.calibrated_severity);
    }
  }
  const rules = [...ruleMap.entries()]
    .sort((a, b) => compareUtf8(a[0], b[0]))
    .map(([ruleId, sev]) => ({
      id: ruleId,
      name: ruleId,
      shortDescription: { text: `Ascout coordinated review rule ${ruleId}.` },
      defaultConfiguration: { level: sarifLevel(sev) },
    }));

  const results = sortedFindings.map((finding) => {
    const codeFlows = sarifCodeFlowsForFinding(finding);
    const sarifFixes = sarifFixesForFinding(finding, fixes);
    return {
      ruleId: finding.rule_id,
      level: sarifLevel(finding.calibrated_severity),
      message: {
        text: `[${finding.verification_state}] ${finding.message} Remediation: ${finding.remediation}`,
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: finding.path },
            region: { startLine: finding.line },
          },
        },
      ],
      partialFingerprints: {
        semanticFingerprint: finding.semantic_fingerprint,
        findingId: finding.finding_id,
      },
      ...(codeFlows === undefined ? {} : { codeFlows }),
      ...(sarifFixes === undefined ? {} : { fixes: sarifFixes }),
      properties: {
        verification_state: finding.verification_state,
        confidence: finding.confidence,
        blast_radius_tier: finding.blast_radius_tier,
        corroborating_engines: finding.corroborating_engines,
      },
    };
  });

  const sarif = {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "Ascout",
            informationUri: "https://github.com/TheHalfMoon/Ascout",
            semanticVersion: ASCOUT_PACKAGE_VERSION,
            rules,
          },
        },
        results,
        properties: {
          ascout_outcome: report.outcome,
          ascout_head_sha: report.head_sha,
          ascout_tree_digest: report.tree_digest,
          ascout_drift_detected: report.drift_detected,
          ascout_sarif_is_canonical_truth: false,
        },
      },
    ],
  };
  return `${JSON.stringify(sarif, null, 2)}\n`;
}

/**
 * Renders a concise, deterministic Markdown PR summary for a `CoordinatedReviewReportV3` and optional
 * mechanically validated advisory fixes.
 */
export function renderCoordinatedReviewMarkdownV3(
  report: CoordinatedReviewReportV3,
  fixes: readonly ValidatedFixProposalV1[] = [],
): string {
  const sortedFindings = sortFindingsV3(report.findings);
  const lines: string[] = [
    `## Ascout Coordinated Review v3 — \`${report.outcome}\` (exit ${report.exit_code})`,
    "",
    `- **Target:** \`${escapeTerminalText(report.target_id)}\` (\`${report.head_sha.slice(0, 12)}\`)`,
    `- **Classification:** \`${report.classification.primary_category}\` | Risk: \`${report.classification.risk_level}\` | Depth: \`${report.classification.recommended_depth}\``,
  ];

  if (report.blast_radius !== null) {
    lines.push(
      `- **Blast Radius:** \`${report.blast_radius.blast_radius}\` (${report.blast_radius.impacted_files.length} impacted files, ${report.blast_radius.impacted_tests.length} impacted tests)`,
    );
  }

  lines.push(
    "",
    "### Verification States",
    "",
    "| State | Count |",
    "| --- | ---: |",
    `| CONFIRMED | ${report.state_counts.CONFIRMED} |`,
    `| STRONGLY_SUPPORTED | ${report.state_counts.STRONGLY_SUPPORTED} |`,
    `| UNCONFIRMED | ${report.state_counts.UNCONFIRMED} |`,
    `| DISPUTED | ${report.state_counts.DISPUTED} |`,
    `| EXTERNALLY_UNTESTABLE | ${report.state_counts.EXTERNALLY_UNTESTABLE} |`,
    `| REJECTED | ${report.state_counts.REJECTED} |`,
  );

  if (sortedFindings.length > 0) {
    lines.push(
      "",
      "### Findings",
      "",
      "| Rule | State | Severity | Location | Message |",
      "| --- | --- | --- | --- | --- |",
    );
    for (const f of sortedFindings) {
      lines.push(
        `| ${escapeMarkdownCell(f.rule_id)} | ${f.verification_state} | ${f.calibrated_severity} (${f.confidence}) | \`${escapeMarkdownCell(f.path)}:${f.line}\` | ${escapeMarkdownCell(f.message)} |`,
      );
    }
  }

  const usableFixes = fixes.filter((fix) => fix.verdict !== "REJECTED_FIX" && fix.unified_diff !== null);
  if (usableFixes.length > 0) {
    lines.push("", "### Advisory Fix Proposals");
    for (const fix of usableFixes) {
      const fenced = sanitizeMultilineDiffFence(fix.unified_diff!);
      lines.push(
        "",
        `- **${escapeTerminalText(fix.target_rule_id)}** at \`${escapeMarkdownInlineCode(fix.path)}:${fix.target_line}\` (\`${fix.verdict}\`):`,
        `${fenced.fence}diff`,
        fenced.body,
        fenced.fence,
      );
    }
  }

  if (report.loss_accounting.length > 0) {
    lines.push("", `### Loss Accounting (${report.loss_accounting.length} filtered/clustered)`);
    for (const loss of report.loss_accounting) {
      lines.push(
        `- \`${escapeMarkdownInlineCode(loss.reason_code)}\` \`${escapeMarkdownInlineCode(loss.rule_id)}\` at \`${escapeMarkdownInlineCode(loss.path)}:${loss.line}\`: ${escapeTerminalText(loss.detail)}`,
      );
    }
  }

  return `${lines.join("\n")}\n`;
}

/**
 * Renders deterministic, XML-escaped JUnit XML results from a `CoordinatedReviewReportV3`.
 */
export function renderCoordinatedReviewJunitV3(report: CoordinatedReviewReportV3): string {
  const sortedFindings = sortFindingsV3(report.findings);
  const testcases: string[] = [];
  let failures = 0;
  let skipped = 0;

  if (report.drift_detected) {
    failures += 1;
    testcases.push(
      `    <testcase classname="ascout.review.pipeline" name="source-drift-guard">\n      <failure message="Source tree drift detected between start and end snapshots." type="SOURCE_DRIFT" />\n    </testcase>`,
    );
  }

  for (const f of sortedFindings) {
    const name = escapeXml(`${f.rule_id} at ${f.path}:${f.line}`);
    const cls = escapeXml(`ascout.review.${f.verification_state.toLowerCase()}`);
    if (f.verification_state === "CONFIRMED" || f.verification_state === "STRONGLY_SUPPORTED") {
      failures += 1;
      const msg = escapeXml(`${f.calibrated_severity}: ${f.message}`);
      const detail = escapeXml(`Remediation: ${f.remediation}`);
      testcases.push(
        `    <testcase classname="${cls}" name="${name}">\n      <failure message="${msg}" type="${escapeXml(f.rule_id)}">${detail}</failure>\n    </testcase>`,
      );
    } else {
      skipped += 1;
      testcases.push(
        `    <testcase classname="${cls}" name="${name}">\n      <skipped message="${escapeXml(`${f.verification_state}: ${f.message}`)}" />\n    </testcase>`,
      );
    }
  }

  if (testcases.length === 0) {
    testcases.push(`    <testcase classname="ascout.review.pipeline" name="coordinated-review-clean" />`);
  }

  const totalTests = testcases.length;
  return [
    `<?xml version="1.0" encoding="UTF-8"?>`,
    `<testsuites tests="${totalTests}" failures="${failures}" skipped="${skipped}">`,
    `  <testsuite name="ascout-review" tests="${totalTests}" failures="${failures}" skipped="${skipped}">`,
    ...testcases,
    `  </testsuite>`,
    `</testsuites>`,
    "",
  ].join("\n");
}
