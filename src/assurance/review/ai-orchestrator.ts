import { createHash } from "node:crypto";
import { statSync } from "node:fs";
import { delimiter, isAbsolute, join } from "node:path";

import type { ReviewContextSliceV1 } from "../../intelligence/types.js";
import { runProcess } from "../../process.js";
import {
  M1_RECOGNIZED_SECRET_ENV_NAMES,
  redactExactValues,
  selectedSecretValues,
  truncateUtf8,
} from "../../redact.js";
import { escapeTerminalText } from "../../terminal-text.js";
import {
  assertReviewContextCapsuleV1,
  createReviewContextCapsuleV1,
  MAX_CAPSULE_BYTES,
  MAX_CAPSULE_SECTIONS,
  type ContextSectionV1,
  type ReviewContextCapsuleV1,
} from "./context-capsule.js";
import { assertOutsideRepositoryV1 } from "./delegated-review.js";
import type {
  DeterministicReviewFindingV2,
  DeterministicReviewInputV2,
} from "./deterministic-review.js";
import type { DiffClassificationResultV1 } from "./diff-classifier.js";
import { isCleanInjectionScreenV1, screenObservationInjectionV1 } from "./injection-boundary.js";
import {
  callLocalReviewModelV1,
  callOpenAICompatibleModelV1,
  isLoopbackEndpoint,
  parseReviewFindingsV1,
  unwrapJsonFenceV1,
} from "./local-review-provider.js";
import { isNeverSentPathV1 } from "./local-review-run.js";
import type { ObservationExecutionBindingV1, ObservationSeverityHintV1 } from "./raw-observation.js";
import type { CalibratedSeverityV3, CandidateFindingV3 } from "./verification-engine.js";

export type LocalAiEngineKindV3 = "ollama" | "openai-compatible" | "opencode" | "ocr";

export interface HttpAiEngineConfigV3 {
  readonly kind: "ollama" | "openai-compatible";
  readonly endpoint: string;
  readonly model: string;
  readonly engine_id?: string;
  readonly timeout_ms?: number;
  readonly max_response_bytes?: number;
}

export interface CliAiEngineConfigV3 {
  readonly kind: "opencode" | "ocr";
  readonly model?: string;
  readonly engine_id?: string;
  readonly timeout_ms?: number;
  readonly max_output_bytes?: number;
}

export type LocalAiEngineConfigV3 = HttpAiEngineConfigV3 | CliAiEngineConfigV3;

export interface DiscoveredAiEngineV3 {
  readonly kind: LocalAiEngineKindV3;
  readonly engine_id: string;
  readonly enabled: boolean;
  readonly target: string;
  readonly model: string;
  readonly resolved_binary?: string;
  readonly timeout_ms: number;
  readonly max_bytes: number;
  readonly rejection_reason?: string;
}

export interface EnrichedReviewPromptInputV3 {
  readonly reviewInput: DeterministicReviewInputV2;
  readonly classification?: DiffClassificationResultV1;
  readonly contextSlice?: ReviewContextSliceV1 | null;
  readonly deterministicFindings?: readonly DeterministicReviewFindingV2[];
  readonly maxPromptBytes?: number;
  readonly profileId?: string;
  readonly env?: NodeJS.ProcessEnv;
}

export interface EnrichedReviewPromptResultV3 {
  readonly capsule: ReviewContextCapsuleV1;
  readonly prompt: string;
  readonly excluded_paths: readonly string[];
  readonly included_files: number;
  readonly allowed_paths: readonly string[];
  readonly truncated: boolean;
}

export interface CliEngineExecInputV3 {
  readonly kind: "opencode" | "ocr";
  readonly binary: string;
  readonly args: readonly string[];
  readonly cwd: string;
  readonly stdin: string;
  readonly env: NodeJS.ProcessEnv;
  readonly timeoutMs: number;
  readonly maxOutputBytes: number;
  readonly signal?: AbortSignal;
}

export interface CliEngineExecResultV3 {
  readonly exitCode: number | null;
  readonly stdout: string;
  readonly timedOut?: boolean;
  readonly errorMessage?: string;
}

export interface AiEngineRunRecordV3 {
  readonly engine_id: string;
  readonly kind: LocalAiEngineKindV3;
  readonly status: "ok" | "skipped" | "rejected" | "failed";
  readonly version: string;
  readonly raw_count: number;
  readonly accepted_count: number;
  readonly rejected_count: number;
  readonly detail: string;
}

export interface MultiEngineAiReviewInputV3 {
  readonly repositoryRoot: string;
  readonly promptInput: EnrichedReviewPromptInputV3;
  readonly engines: readonly LocalAiEngineConfigV3[];
  readonly env?: NodeJS.ProcessEnv;
  readonly pathResolver?: (command: string, env: NodeJS.ProcessEnv) => string | null;
  readonly cliRunner?: (request: CliEngineExecInputV3) => Promise<CliEngineExecResultV3> | CliEngineExecResultV3;
  readonly signal?: AbortSignal;
  /** Optional provider circuit breaker shared across calls; defaults to a fresh per-run breaker. */
  readonly circuitBreaker?: ProviderCircuitBreakerV3;
}

const TRANSIENT_FAILURE_REASON_RE = /(?:HTTP (?:429|503|504)|did not answer in time|could not be reached|timed out)/iu;

/**
 * Bounded per-provider circuit breaker preventing repeated HTTP 429/503/504 or timeout stalls
 * from blocking multi-engine review pipelines or deterministic fallback execution.
 */
export class ProviderCircuitBreakerV3 {
  private readonly threshold: number;
  private readonly failures = new Map<string, number>();

  constructor(threshold = 2) {
    this.threshold = Math.max(1, Math.trunc(threshold));
  }

  private keyFor(engine: Pick<DiscoveredAiEngineV3, "kind" | "target">): string {
    return `${engine.kind}:${engine.target}`;
  }

  isOpen(engine: Pick<DiscoveredAiEngineV3, "kind" | "target">): boolean {
    return (this.failures.get(this.keyFor(engine)) ?? 0) >= this.threshold;
  }

  recordSuccess(engine: Pick<DiscoveredAiEngineV3, "kind" | "target">): void {
    this.failures.delete(this.keyFor(engine));
  }

  recordFailure(engine: Pick<DiscoveredAiEngineV3, "kind" | "target">, reason: string): boolean {
    if (!TRANSIENT_FAILURE_REASON_RE.test(reason)) return false;
    const key = this.keyFor(engine);
    const next = (this.failures.get(key) ?? 0) + 1;
    this.failures.set(key, next);
    return next >= this.threshold;
  }

  failureCount(engine: Pick<DiscoveredAiEngineV3, "kind" | "target">): number {
    return this.failures.get(this.keyFor(engine)) ?? 0;
  }
}

export interface MultiEngineAiReviewResultV3 {
  readonly candidates: readonly CandidateFindingV3[];
  readonly engine_runs: readonly AiEngineRunRecordV3[];
  readonly prompt_result: EnrichedReviewPromptResultV3;
  readonly limitations: readonly string[];
}

const DEFAULT_PROMPT_BYTES = 120 * 1024;
const DEFAULT_AI_TIMEOUT_MS = 30_000;
const DEFAULT_MAX_OUTPUT_BYTES = 1024 * 1024;
const SAFE_CLI_MODEL_RE = /^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$/u;
const ENV_STRIP_KEYS = new Set([
  "NODE_OPTIONS",
  "NODE_USE_ENV_PROXY",
  "LD_PRELOAD",
  "LD_LIBRARY_PATH",
  "BASH_ENV",
  "ENV",
  "PYTHONSTARTUP",
  "HTTP_PROXY",
  "HTTPS_PROXY",
  "ALL_PROXY",
  "NO_PROXY",
]);

function compareUtf8(a: string, b: string): number {
  return Buffer.compare(Buffer.from(a, "utf8"), Buffer.from(b, "utf8"));
}

function toOpaqueId(raw: string, fallback: string): string {
  const cleaned = raw.replace(/[^A-Za-z0-9._:-]+/gu, "-").replace(/^[^A-Za-z0-9]+/u, "").slice(0, 128);
  return cleaned.length > 0 ? cleaned : fallback;
}

function sha256Hex(text: string): string {
  return createHash("sha256").update(text, "utf8").digest("hex");
}

function escapePromptFence(text: string): string {
  return text.replace(/<\s*\/\s*diff\s*>/giu, "<\\/diff>");
}

function sanitizeInlinePromptText(text: string): string {
  return escapePromptFence(escapeTerminalText(text));
}

function mapObservationSeverity(hint: ObservationSeverityHintV1): CalibratedSeverityV3 {
  if (hint === "critical") return "critical";
  if (hint === "major") return "high";
  if (hint === "minor") return "medium";
  return "low";
}

function sanitizedAiSubprocessEnv(env: NodeJS.ProcessEnv): NodeJS.ProcessEnv {
  const secretKeys = new Set<string>(M1_RECOGNIZED_SECRET_ENV_NAMES);
  const out: NodeJS.ProcessEnv = { OCR_NO_UPDATE: "1" };
  for (const [k, v] of Object.entries(env)) {
    const upper = k.toUpperCase();
    if (upper.startsWith("GIT_") || upper.startsWith("DYLD_") || ENV_STRIP_KEYS.has(upper) || secretKeys.has(upper)) {
      continue;
    }
    out[k] = v;
  }
  return out;
}

function findTrustedExecutableInEnv(
  repositoryRoot: string,
  command: string,
  env: NodeJS.ProcessEnv,
): string | null {
  const rawPath = env.PATH ?? "";
  const exts = (env.PATHEXT ?? "")
    .split(";")
    .filter((e) => /^\.[A-Za-z0-9]+$/u.test(e));
  const candidateNames = [command, ...exts.map((e) => `${command}${e.toLowerCase()}`)];

  for (const rawEntry of rawPath.split(delimiter)) {
    const entry = rawEntry.replace(/^"(.*)"$/u, "$1");
    if (!isAbsolute(entry) || /^[\\/]{2}/u.test(entry)) continue;
    for (const name of candidateNames) {
      const full = join(entry, name);
      try {
        if (!statSync(full).isFile()) continue;
        return assertOutsideRepositoryV1(repositoryRoot, full, command);
      } catch {
        continue;
      }
    }
  }
  return null;
}

async function defaultCliRunner(req: CliEngineExecInputV3): Promise<CliEngineExecResultV3> {
  const res = await runProcess({
    file: req.binary,
    argv: req.args,
    cwd: req.cwd,
    env: req.env,
    timeout_ms: req.timeoutMs,
    termination_grace_ms: 1000,
    capture_cap_bytes: req.maxOutputBytes,
    stop_on_capture_limit: true,
    stdin_bytes: Buffer.from(req.stdin, "utf8"),
    ...(req.signal === undefined ? {} : { signal: req.signal }),
  });
  return {
    exitCode: res.exit_code,
    stdout: res.stdout.bytes.toString("utf8"),
    timedOut: res.timed_out || res.outcome === "timed_out",
    ...(res.error === undefined ? {} : { errorMessage: res.error.message }),
  };
}

function buildContextSummaryText(input: EnrichedReviewPromptInputV3, secrets: readonly string[]): string {
  const lines: string[] = [
    `# Ascout Context Summary (head=${input.reviewInput.head_sha.slice(0, 12)})`,
  ];
  if (input.classification !== undefined) {
    lines.push(
      `Classification: primary=${input.classification.primary_category}, risk=${input.classification.risk_level}, depth=${input.classification.recommended_depth}`,
    );
  }
  if (input.contextSlice !== undefined && input.contextSlice !== null) {
    const slice = input.contextSlice;
    const changed = slice.changed_files.map(sanitizeInlinePromptText).join(",");
    const tests = slice.blast_radius.impacted_tests.map(sanitizeInlinePromptText).join(",");
    const callers = slice.callers.map((e) => sanitizeInlinePromptText(e.from_file)).join(",");
    const callees = slice.callees.map((e) => sanitizeInlinePromptText(e.to_file)).join(",");
    lines.push(`RepoContext: changed=${changed}; impacted_tests=${tests}; callers=${callers}; callees=${callees}`);
    if (slice.blast_radius.boundary_violations.length > 0) {
      const violations = slice.blast_radius.boundary_violations
        .map(
          (v) =>
            `${sanitizeInlinePromptText(v.from_file)}->${sanitizeInlinePromptText(v.to_file)}(${sanitizeInlinePromptText(v.rule_id)})`,
        )
        .join("; ");
      lines.push(`BoundaryViolations: ${violations}`);
    }
  }
  for (const finding of input.deterministicFindings ?? []) {
    lines.push(
      `DeterministicFinding: [${sanitizeInlinePromptText(finding.rule_id)}] ${finding.severity} ${sanitizeInlinePromptText(finding.path.replace(/\\/gu, "/"))}:${finding.line} ${sanitizeInlinePromptText(finding.message)}`,
    );
  }
  return escapePromptFence(redactExactValues(lines.join("\n"), secrets));
}

/**
 * Packs filtered diff hunks, Wave B repository context slices, Wave C classification, and existing
 * deterministic findings into a secret-redacted, byte-bounded `ReviewContextCapsuleV1` and prompt.
 */
export function buildEnrichedReviewPromptV3(input: EnrichedReviewPromptInputV3): EnrichedReviewPromptResultV3 {
  const budgetCap = Math.min(input.maxPromptBytes ?? DEFAULT_PROMPT_BYTES, MAX_CAPSULE_BYTES);
  const secrets = selectedSecretValues(input.env ?? process.env, {
    recognized_names: [],
    configured_names: [],
    minimum_value_bytes: 8,
  });

  const sections: ContextSectionV1[] = [];
  const promptParts: string[] = [];
  const excludedPaths: string[] = [];
  const allowedPaths: string[] = [];
  let truncated = false;
  let remainingBytes = budgetCap;

  const summaryRaw = buildContextSummaryText(input, secrets);
  const summarySlice = truncateUtf8(summaryRaw, Math.max(0, remainingBytes));
  if (summarySlice.truncated) truncated = true;
  remainingBytes = Math.max(0, remainingBytes - summarySlice.byte_length);
  const summaryFullBytes = Buffer.byteLength(summaryRaw, "utf8");
  sections.push({
    kind: "architecture",
    ref: "context:summary",
    digest_sha256: sha256Hex(summarySlice.text),
    byte_size: summarySlice.byte_length,
    truncated: summarySlice.truncated,
    truncated_from_bytes: summarySlice.truncated ? summaryFullBytes : null,
  });
  promptParts.push(summarySlice.text);

  const sortedFiles = [...input.reviewInput.files].sort((a, b) =>
    compareUtf8(a.path.replace(/\\/gu, "/"), b.path.replace(/\\/gu, "/")),
  );

  for (const file of sortedFiles) {
    const normPath = file.path.replace(/\\/gu, "/");
    if (file.change_kind === "untracked" || isNeverSentPathV1(normPath)) {
      excludedPaths.push(normPath);
      continue;
    }
    if (file.line_semantics !== "text" || file.content === null) {
      continue;
    }
    allowedPaths.push(normPath);
    if (sections.length >= MAX_CAPSULE_SECTIONS || remainingBytes <= 2) {
      truncated = true;
      continue;
    }
    remainingBytes -= 2; // Account for "\n\n" separator between prompt parts.
    const numbered = file.content
      .split("\n")
      .map((lineText, idx) => `${idx + 1}: ${lineText}`)
      .join("\n");
    const fileHeader = escapePromptFence(`## File: ${sanitizeInlinePromptText(normPath)}\n${numbered}`);
    const scrubbed = redactExactValues(fileHeader, secrets);
    const rawBytes = Buffer.byteLength(scrubbed, "utf8");
    const slice = truncateUtf8(scrubbed, remainingBytes);
    if (slice.truncated) {
      truncated = true;
    }
    remainingBytes = Math.max(0, remainingBytes - slice.byte_length);
    sections.push({
      kind: "source",
      ref: toOpaqueId(`src:${normPath}`, `src:${sections.length}`),
      digest_sha256: sha256Hex(slice.text),
      byte_size: slice.byte_length,
      truncated: slice.truncated,
      truncated_from_bytes: slice.truncated ? rawBytes : null,
    });
    promptParts.push(slice.text);
  }

  excludedPaths.sort(compareUtf8);
  const prompt = promptParts.join("\n\n");
  const capsule = createReviewContextCapsuleV1({
    capsule_id: toOpaqueId(`cap:${sha256Hex(prompt).slice(0, 24)}`, "cap:0"),
    profile_id: toOpaqueId(input.profileId ?? "local-first-v3", "local-first-v3"),
    target_id: toOpaqueId(input.reviewInput.target_id, "target:default"),
    sections,
    provenance: {
      source_identity: toOpaqueId(`repo:${input.reviewInput.target_id}`, "repo:default"),
      collector_identity: "ascout:ai-orchestrator-v3",
      head_sha: input.reviewInput.head_sha,
    },
  });
  const check = assertReviewContextCapsuleV1(capsule);
  if (!check.ok) {
    throw new TypeError(`Invalid context capsule constructed: ${check.reasons.join("; ")}`);
  }

  return {
    capsule,
    prompt,
    excluded_paths: excludedPaths,
    included_files: allowedPaths.length,
    allowed_paths: allowedPaths,
    truncated,
  };
}

/**
 * Discovers explicitly opted-in local AI review engines (loopback HTTP endpoints or out-of-repo
 * trusted CLI binaries). Refuses remote endpoints and repo-local binaries with zero silent fallback.
 */
export function discoverLocalAiEnginesV3(options: {
  readonly repositoryRoot: string;
  readonly configs: readonly LocalAiEngineConfigV3[];
  readonly env?: NodeJS.ProcessEnv;
  readonly pathResolver?: (command: string, env: NodeJS.ProcessEnv) => string | null;
}): readonly DiscoveredAiEngineV3[] {
  const env = options.env ?? process.env;
  const discovered: DiscoveredAiEngineV3[] = [];

  for (const cfg of options.configs) {
    if ("endpoint" in cfg) {
      const engineId = cfg.engine_id ?? `${cfg.kind}:${cfg.model || "unset"}`;
      const timeoutMs = cfg.timeout_ms ?? DEFAULT_AI_TIMEOUT_MS;
      const maxBytes = cfg.max_response_bytes ?? DEFAULT_MAX_OUTPUT_BYTES;
      if (!isLoopbackEndpoint(cfg.endpoint)) {
        discovered.push({
          kind: cfg.kind,
          engine_id: engineId,
          enabled: false,
          target: cfg.endpoint,
          model: cfg.model,
          timeout_ms: timeoutMs,
          max_bytes: maxBytes,
          rejection_reason: "endpoint is not loopback; non-loopback endpoints are refused with zero remote fallback.",
        });
        continue;
      }
      if (cfg.model.trim().length === 0) {
        discovered.push({
          kind: cfg.kind,
          engine_id: engineId,
          enabled: false,
          target: cfg.endpoint,
          model: cfg.model,
          timeout_ms: timeoutMs,
          max_bytes: maxBytes,
          rejection_reason: "model identifier must be non-empty.",
        });
        continue;
      }
      discovered.push({
        kind: cfg.kind,
        engine_id: engineId,
        enabled: true,
        target: cfg.endpoint,
        model: cfg.model,
        timeout_ms: timeoutMs,
        max_bytes: maxBytes,
      });
      continue;
    }

    const command = cfg.kind === "opencode" ? "opencode" : "ocr";
    const model = cfg.model ?? "default";
    const engineId = cfg.engine_id ?? `${cfg.kind}:${model}`;
    const timeoutMs = cfg.timeout_ms ?? DEFAULT_AI_TIMEOUT_MS;
    const maxBytes = cfg.max_output_bytes ?? DEFAULT_MAX_OUTPUT_BYTES;

    if (!SAFE_CLI_MODEL_RE.test(model)) {
      discovered.push({
        kind: cfg.kind,
        engine_id: engineId,
        enabled: false,
        target: command,
        model,
        timeout_ms: timeoutMs,
        max_bytes: maxBytes,
        rejection_reason: "model identifier contains disallowed characters.",
      });
      continue;
    }

    const resolved =
      options.pathResolver !== undefined
        ? options.pathResolver(command, env)
        : findTrustedExecutableInEnv(options.repositoryRoot, command, env);
    if (resolved === null) {
      discovered.push({
        kind: cfg.kind,
        engine_id: engineId,
        enabled: false,
        target: command,
        model,
        timeout_ms: timeoutMs,
        max_bytes: maxBytes,
        rejection_reason: `${command} executable was not found on trusted external PATH.`,
      });
      continue;
    }

    try {
      const outside = assertOutsideRepositoryV1(options.repositoryRoot, resolved, command);
      discovered.push({
        kind: cfg.kind,
        engine_id: engineId,
        enabled: true,
        target: outside,
        model,
        resolved_binary: outside,
        timeout_ms: timeoutMs,
        max_bytes: maxBytes,
      });
    } catch (error) {
      discovered.push({
        kind: cfg.kind,
        engine_id: engineId,
        enabled: false,
        target: resolved,
        model,
        timeout_ms: timeoutMs,
        max_bytes: maxBytes,
        rejection_reason: (error as Error).message,
      });
    }
  }

  return discovered;
}

function tryParseOcrDelegateEnvelope(rawContent: string): {
  readonly matched: boolean;
  readonly version: string;
  readonly reviewableCount: number;
  readonly excludedCount: number;
} | null {
  let parsed: unknown;
  try {
    parsed = JSON.parse(unwrapJsonFenceV1(rawContent)) as unknown;
  } catch {
    return null;
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    return null;
  }
  const rec = parsed as Record<string, unknown>;
  if (Array.isArray(rec.findings) || !Array.isArray(rec.reviewable_files)) {
    return null;
  }
  const excludedArr = Array.isArray(rec.excluded_files) ? rec.excluded_files : [];
  return {
    matched: true,
    version: typeof rec.schema_version === "string" ? rec.schema_version : "cli",
    reviewableCount: rec.reviewable_files.length,
    excludedCount: excludedArr.length,
  };
}

function collectValidCandidates(
  rawJsonContent: string,
  engine: DiscoveredAiEngineV3,
  binding: ObservationExecutionBindingV1,
  allowedSet: ReadonlySet<string>,
  secrets: readonly string[],
  promptLineageId: string,
): { readonly accepted: readonly CandidateFindingV3[]; readonly rawCount: number; readonly rejectedCount: number; readonly wellFormed: boolean } {
  const parsed = parseReviewFindingsV1(unwrapJsonFenceV1(rawJsonContent), binding, (t) =>
    redactExactValues(t, secrets),
  );
  if (!parsed.well_formed) {
    return { accepted: [], rawCount: 0, rejectedCount: 0, wellFormed: false };
  }

  const accepted: CandidateFindingV3[] = [];
  let rejectedCount = parsed.rejected;
  for (const obs of parsed.observations) {
    const screen = screenObservationInjectionV1(obs);
    if (!isCleanInjectionScreenV1(screen)) {
      rejectedCount += 1;
      continue;
    }
    if (obs.location_hint === null || obs.location_hint.start_line === null) {
      rejectedCount += 1;
      continue;
    }
    const normPath = obs.location_hint.path.replace(/\\/gu, "/");
    if (!allowedSet.has(normPath)) {
      rejectedCount += 1;
      continue;
    }
    accepted.push({
      source_kind: "ai_advisory",
      engine_id: engine.engine_id,
      rule_id: `AI-${obs.category_hint.toUpperCase()}`,
      severity: mapObservationSeverity(obs.severity_hint),
      validation_hint: "ADVISORY",
      path: normPath,
      line: obs.location_hint.start_line,
      message: obs.body,
      remediation: "Review and verify AI advisory against source code and tests.",
      prompt_lineage_id: promptLineageId,
    });
  }

  return {
    accepted,
    rawCount: parsed.observations.length + parsed.rejected,
    rejectedCount,
    wellFormed: true,
  };
}

/**
 * Executes opted-in local-first AI engines (Ollama, OpenAI-compatible loopback servers, OpenCode,
 * and Alibaba OCR CLI) over an enriched context capsule and returns strictly non-authoritative
 * `ai_advisory` candidates vetted by location and prompt-injection guards.
 */
export async function runLocalMultiEngineAiReviewV3(
  input: MultiEngineAiReviewInputV3,
): Promise<MultiEngineAiReviewResultV3> {
  const env = input.env ?? process.env;
  const secrets = selectedSecretValues(env, {
    recognized_names: [],
    configured_names: [],
    minimum_value_bytes: 8,
  });
  const promptResult = buildEnrichedReviewPromptV3({
    ...input.promptInput,
    env,
  });
  const promptLineageId = `prompt:${promptResult.capsule.capsule_id}:${createHash("sha256").update(promptResult.prompt, "utf8").digest("hex").slice(0, 16)}`;
  const allowedSet = new Set<string>(promptResult.allowed_paths);
  const discovered = discoverLocalAiEnginesV3({
    repositoryRoot: input.repositoryRoot,
    configs: input.engines,
    env,
    ...(input.pathResolver === undefined ? {} : { pathResolver: input.pathResolver }),
  });

  const limitations: string[] = [];
  if (promptResult.excluded_paths.length > 0) {
    limitations.push(`${promptResult.excluded_paths.length} sensitive/untracked path(s) were withheld from AI review.`);
  }
  if (promptResult.truncated) {
    limitations.push("Context capsule exceeded byte or section budget and was deterministically truncated.");
  }

  const allCandidates: CandidateFindingV3[] = [];
  const engineRuns: AiEngineRunRecordV3[] = [];
  const cliExec = input.cliRunner ?? defaultCliRunner;
  const childEnv = sanitizedAiSubprocessEnv(env);
  const breaker = input.circuitBreaker ?? new ProviderCircuitBreakerV3();

  for (const engine of discovered) {
    if (input.signal?.aborted === true) {
      engineRuns.push({
        engine_id: engine.engine_id,
        kind: engine.kind,
        status: "skipped",
        version: "unknown",
        raw_count: 0,
        accepted_count: 0,
        rejected_count: 0,
        detail: "aborted by caller signal before execution",
      });
      continue;
    }
    if (breaker.isOpen(engine)) {
      const msg = `Circuit breaker open for '${engine.kind}' at '${engine.target}'; falling back to remaining authorized engines or deterministic analysis.`;
      limitations.push(msg);
      engineRuns.push({
        engine_id: engine.engine_id,
        kind: engine.kind,
        status: "skipped",
        version: "unknown",
        raw_count: 0,
        accepted_count: 0,
        rejected_count: 0,
        detail: msg,
      });
      continue;
    }
    if (!engine.enabled) {
      limitations.push(`Engine '${engine.engine_id}' skipped: ${engine.rejection_reason}`);
      engineRuns.push({
        engine_id: engine.engine_id,
        kind: engine.kind,
        status: "rejected",
        version: "unknown",
        raw_count: 0,
        accepted_count: 0,
        rejected_count: 0,
        detail: engine.rejection_reason!,
      });
      continue;
    }

    const binding: ObservationExecutionBindingV1 = {
      engine_id: toOpaqueId(engine.engine_id, "engine:ai"),
      binary_name: toOpaqueId(engine.kind, "ai"),
      observed_version: "unknown",
      profile_id: promptResult.capsule.profile_id,
      capsule_id: promptResult.capsule.capsule_id,
      head_sha: input.promptInput.reviewInput.head_sha,
    };

    let rawContent = "";
    let observedVersion = "unknown";
    if (engine.kind === "ollama" || engine.kind === "openai-compatible") {
      const callArgs = {
        endpoint: engine.target,
        model: engine.model,
        diff: promptResult.prompt,
        timeoutMs: engine.timeout_ms,
        maxResponseBytes: engine.max_bytes,
        ...(input.signal === undefined ? {} : { signal: input.signal }),
      };
      const callRes =
        engine.kind === "ollama"
          ? await callLocalReviewModelV1(callArgs)
          : await callOpenAICompatibleModelV1(callArgs);
      if (!callRes.ok) {
        breaker.recordFailure(engine, callRes.reason);
        limitations.push(`Engine '${engine.engine_id}' failed: ${callRes.reason}`);
        engineRuns.push({
          engine_id: engine.engine_id,
          kind: engine.kind,
          status: "failed",
          version: "unknown",
          raw_count: 0,
          accepted_count: 0,
          rejected_count: 0,
          detail: callRes.reason,
        });
        continue;
      }
      breaker.recordSuccess(engine);
      rawContent = callRes.content;
      observedVersion = callRes.version;
    } else {
      const cliArgs =
        engine.kind === "opencode"
          ? ["run", "--format", "json", "--model", engine.model]
          : ["delegate", "preview", "--format", "json"];
      const execRes = await cliExec({
        kind: engine.kind,
        binary: engine.resolved_binary!,
        args: cliArgs,
        cwd: input.repositoryRoot,
        stdin: promptResult.prompt,
        env: childEnv,
        timeoutMs: engine.timeout_ms,
        maxOutputBytes: engine.max_bytes,
        ...(input.signal === undefined ? {} : { signal: input.signal }),
      });
      if (execRes.timedOut === true || execRes.exitCode !== 0) {
        const failDetail =
          execRes.timedOut === true
            ? "CLI review timed out"
            : execRes.errorMessage ?? `CLI exited with code ${String(execRes.exitCode)}`;
        breaker.recordFailure(engine, failDetail);
        limitations.push(`Engine '${engine.engine_id}' failed: ${failDetail}`);
        engineRuns.push({
          engine_id: engine.engine_id,
          kind: engine.kind,
          status: "failed",
          version: "cli",
          raw_count: 0,
          accepted_count: 0,
          rejected_count: 0,
          detail: failDetail,
        });
        continue;
      }
      breaker.recordSuccess(engine);
      rawContent = execRes.stdout;
      observedVersion = "cli";
      if (engine.kind === "ocr") {
        const ocrEnv = tryParseOcrDelegateEnvelope(rawContent);
        if (ocrEnv !== null) {
          engineRuns.push({
            engine_id: engine.engine_id,
            kind: engine.kind,
            status: "ok",
            version: ocrEnv.version,
            raw_count: 0,
            accepted_count: 0,
            rejected_count: 0,
            detail: `delegate_preview: reviewable=${ocrEnv.reviewableCount}, excluded=${ocrEnv.excludedCount}.`,
          });
          continue;
        }
      }
    }

    const vetted = collectValidCandidates(rawContent, engine, binding, allowedSet, secrets, promptLineageId);
    if (!vetted.wellFormed) {
      limitations.push(`Engine '${engine.engine_id}' returned malformed non-JSON review output.`);
      engineRuns.push({
        engine_id: engine.engine_id,
        kind: engine.kind,
        status: "failed",
        version: observedVersion,
        raw_count: 0,
        accepted_count: 0,
        rejected_count: 0,
        detail: "malformed JSON findings payload",
      });
      continue;
    }

    for (const c of vetted.accepted) {
      allCandidates.push(c);
    }
    engineRuns.push({
      engine_id: engine.engine_id,
      kind: engine.kind,
      status: "ok",
      version: observedVersion,
      raw_count: vetted.rawCount,
      accepted_count: vetted.accepted.length,
      rejected_count: vetted.rejectedCount,
      detail: `accepted=${vetted.accepted.length}, rejected=${vetted.rejectedCount}.`,
    });
  }

  allCandidates.sort((a, b) =>
    compareUtf8(
      `${a.path}\0${String(a.line).padStart(8, "0")}\0${a.rule_id}\0${a.engine_id}\0${a.message}`,
      `${b.path}\0${String(b.line).padStart(8, "0")}\0${b.rule_id}\0${b.engine_id}\0${b.message}`,
    ),
  );
  engineRuns.sort((a, b) => compareUtf8(a.engine_id, b.engine_id));

  return {
    candidates: allCandidates,
    engine_runs: engineRuns,
    prompt_result: promptResult,
    limitations,
  };
}
