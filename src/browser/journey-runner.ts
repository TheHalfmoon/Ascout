import { lstatSync, realpathSync } from "node:fs";
import { isAbsolute, relative, resolve, sep } from "node:path";

import type { Browser, Locator, Page } from "playwright";

import { composeSourceState } from "../check.js";
import { redactLocalPathFromError } from "../command-functions.js";
import { canonicalRepositoryRoot } from "../discovery.js";
import {
  putCasObjectV1,
  readBoundedRegularFileV1,
  redactEvidenceTextV1,
} from "../evidence/cas-store.js";
import type { EvidenceSourceIdentityV1 } from "../evidence/manifest.js";
import { refuseUnsupportedRepository } from "../git.js";
import type { SourceStateV1 } from "../receipt/model.js";
import { escapeTerminalText } from "../terminal-text.js";
import { ASCOUT_PACKAGE_VERSION } from "../version.js";
import {
  createLocatorCandidate,
  resolveLocators,
  type LocatorCandidate,
  type LocatorResolution,
} from "./locators.js";
import {
  assertPinnedPlaywrightVersion,
  buildPlaywrightLaunchOptionsV1,
  chromiumOrThrowV1,
  installContextOriginGuardV1,
  loadedPlaywrightVersion,
  loadPlaywrightV1,
  resolveBrowserLaunchTargetV1,
  resolveNavigateTarget,
  type BrowserLaunchTargetV1,
} from "./playwright-adapter.js";
import { redactSecretMarkers } from "./secret-markers.js";
import { comparePngScreenshotsV1, type VisualDiffResultV1 } from "./visual-diff.js";

export const BROWSER_REPORT_SCHEMA_VERSION = 1 as const;
export const DEFAULT_BROWSER_CONFIG_PATH = "ascout.browser.json" as const;
const MAX_BROWSER_CONFIG_BYTES = 256 * 1024;
const MAX_BASELINE_PNG_BYTES = 8 * 1024 * 1024;
const MAX_JOURNEYS = 32;
const MAX_STEPS_PER_JOURNEY = 64;
const DEFAULT_STEP_TIMEOUT_MS = 10_000;

export type BrowserStepKindV1 =
  | "navigate"
  | "click"
  | "fill"
  | "type"
  | "press"
  | "select"
  | "assert_visible"
  | "assert_text"
  | "assert_url"
  | "assert_no_console_errors"
  | "assert_no_network_errors"
  | "assert_a11y"
  | "screenshot";

export interface BrowserJourneyStepConfigV1 {
  readonly kind: BrowserStepKindV1;
  readonly target?: string;
  readonly locator?: readonly LocatorCandidate[];
  readonly selector?: string;
  readonly value?: string;
  readonly expected?: string;
  readonly timeout_ms?: number;
  readonly baseline_screenshot?: string;
  readonly max_diff_ratio?: number;
}

export interface BrowserJourneyConfigV1 {
  readonly id: string;
  readonly name: string;
  readonly start_path: string;
  readonly viewport?: { readonly width: number; readonly height: number };
  readonly steps: readonly BrowserJourneyStepConfigV1[];
}

export interface BrowserSuiteConfigV1 {
  readonly version: 1;
  readonly origin: string;
  readonly journeys: readonly BrowserJourneyConfigV1[];
}

export interface BrowserA11yViolationV1 {
  readonly rule_id: string;
  readonly detail: string;
  readonly count: number;
}

export interface BrowserStepReportV1 {
  readonly index: number;
  readonly kind: BrowserStepKindV1;
  readonly status: "PASS" | "FAIL";
  readonly reason_code: string;
  readonly message: string;
  readonly duration_ms: number;
  readonly locator_resolution?: LocatorResolution;
  readonly screenshot_sha256?: string;
  readonly visual_diff?: VisualDiffResultV1;
  readonly a11y_violations?: readonly BrowserA11yViolationV1[];
}

export interface BrowserJourneyReportV1 {
  readonly id: string;
  readonly name: string;
  readonly start_url: string;
  readonly status: "PASS" | "FAIL";
  readonly steps: readonly BrowserStepReportV1[];
  readonly console_errors: readonly string[];
  readonly page_errors: readonly string[];
  readonly failed_network_requests: readonly { readonly url: string; readonly status: number }[];
  readonly blocked_off_origin_urls: readonly string[];
}

export interface BrowserVerificationReportV1 {
  readonly schema_version: typeof BROWSER_REPORT_SCHEMA_VERSION;
  readonly kind: "browser";
  readonly ascout_version: string;
  readonly origin: string;
  readonly origin_policy: "loopback_only" | "remote_explicitly_allowed";
  readonly source_identity?: string;
  readonly source_drifted?: boolean;
  readonly outcome: "COMPLETE" | "FINDINGS" | "INCOMPLETE" | "SOURCE_DRIFT";
  readonly exit_code: 0 | 1 | 3 | 4;
  readonly reason_code: string;
  readonly reason_text: string;
  readonly executed_count: number;
  readonly journeys: readonly BrowserJourneyReportV1[];
  readonly screenshot_digests: readonly string[];
  readonly evidence_id?: string;
}

/** Redacts secret markers, repository root paths, and case-insensitive home paths from browser text. */
export function sanitizeBrowserTextV1(text: string, repoRoot: string): string {
  return redactEvidenceTextV1(
    redactLocalPathFromError(redactSecretMarkers(text), repoRoot),
    [],
    { repoRoot },
  ).text;
}

/** Strips query strings, fragments, embedded credentials, and secret markers from browser URLs. */
export function sanitizeBrowserUrlV1(rawUrl: string): string {
  try {
    const parsed = new URL(rawUrl);
    if (
      parsed.protocol === "http:" ||
      parsed.protocol === "https:" ||
      parsed.protocol === "ws:" ||
      parsed.protocol === "wss:"
    ) {
      return redactSecretMarkers(`${parsed.origin}${parsed.pathname}`);
    }
    return `${parsed.protocol}//[redacted]`;
  } catch {
    return redactSecretMarkers(rawUrl);
  }
}

function isContainedRepoPath(repoRoot: string, candidateAbs: string): boolean {
  const rel = relative(repoRoot, candidateAbs);
  return rel !== "" && rel !== ".." && !rel.startsWith(`..${sep}`) && !isAbsolute(rel);
}

function resolvePhysicalContainedPathV1(
  repoRoot: string,
  relPath: string,
):
  | { readonly kind: "ok"; readonly path: string }
  | { readonly kind: "escaped" }
  | { readonly kind: "missing" }
  | { readonly kind: "unresolvable" } {
  const canonicalRoot = realpathSync.native(repoRoot);
  const absPath = resolve(canonicalRoot, relPath);
  if (!isContainedRepoPath(canonicalRoot, absPath)) return { kind: "escaped" };
  try {
    lstatSync(absPath);
  } catch (error) {
    return (error as NodeJS.ErrnoException).code === "ENOENT"
      ? { kind: "missing" }
      : { kind: "unresolvable" };
  }
  try {
    const realAbs = realpathSync.native(absPath);
    if (!isContainedRepoPath(canonicalRoot, realAbs)) return { kind: "escaped" };
    return { kind: "ok", path: absPath };
  } catch {
    return { kind: "unresolvable" };
  }
}

/** Formats an arbitrary thrown value as a single-line diagnostic string. */
export function formatBrowserErrorLineV1(error: unknown): string {
  const raw = error instanceof Error ? error.message : String(error);
  return raw.split("\n")[0]!;
}

/**
 * Validates an application origin and reports whether it targets localhost/loopback.
 * Rejects non-http(s) schemes and URLs carrying embedded credentials.
 */
export function validateBrowserOriginV1(
  rawOrigin: string,
): { readonly ok: true; readonly origin: string; readonly isLoopback: boolean } | { readonly ok: false; readonly message: string } {
  let parsed: URL;
  try {
    parsed = new URL(rawOrigin);
  } catch {
    return { ok: false, message: `Invalid browser origin URL: ${JSON.stringify(rawOrigin)}` };
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return { ok: false, message: `Browser origin must use http: or https:, got ${parsed.protocol}` };
  }
  if (parsed.username !== "" || parsed.password !== "") {
    return { ok: false, message: "Browser origin must not contain embedded credentials" };
  }
  const host = parsed.hostname.toLowerCase();
  const isLoopback = host === "127.0.0.1" || host === "localhost" || host === "[::1]" || host === "::1";
  return { ok: true, origin: parsed.origin, isLoopback };
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

const VALID_STEP_KINDS = new Set<string>([
  "navigate",
  "click",
  "fill",
  "type",
  "press",
  "select",
  "assert_visible",
  "assert_text",
  "assert_url",
  "assert_no_console_errors",
  "assert_no_network_errors",
  "assert_a11y",
  "screenshot",
]);

const VALUE_REQUIRED_STEP_KINDS = new Set<BrowserStepKindV1>(["fill", "type", "select", "press"]);

function optionalStringField(
  raw: Record<string, unknown>,
  key: string,
  index: number,
): string | undefined {
  const value = raw[key];
  if (value === undefined) return undefined;
  if (typeof value !== "string") {
    throw new TypeError(`Journey step[${index}].${key} must be a string`);
  }
  return value;
}

function optionalBoundedNumber(
  raw: Record<string, unknown>,
  key: string,
  index: number,
  min: number,
  max: number,
): number | undefined {
  const value = raw[key];
  if (value === undefined) return undefined;
  if (typeof value !== "number" || !Number.isFinite(value) || value < min || value > max) {
    throw new TypeError(`Journey step[${index}].${key} must be a finite number in [${min}, ${max}]`);
  }
  return value;
}

/** Validates a configured browser journey step strictly, refusing wrong field types or omitted targets. */
export function parseBrowserStepConfigV1(raw: unknown, index: number): BrowserJourneyStepConfigV1 {
  if (!isRecord(raw) || typeof raw.kind !== "string" || !VALID_STEP_KINDS.has(raw.kind)) {
    throw new TypeError(`Journey step[${index}] must be an object with a valid "kind"`);
  }
  const kind = raw.kind as BrowserStepKindV1;
  let locator: LocatorCandidate[] | undefined;
  if (raw.locator !== undefined) {
    if (!Array.isArray(raw.locator) || raw.locator.length === 0) {
      throw new TypeError(`Journey step[${index}].locator must be a non-empty array`);
    }
    locator = raw.locator.map((entry, idx) => {
      if (!isRecord(entry) || typeof entry.strategy !== "string" || typeof entry.value !== "string") {
        throw new TypeError(`Journey step[${index}].locator[${idx}] requires string strategy and value`);
      }
      return createLocatorCandidate({
        strategy: entry.strategy,
        role: typeof entry.role === "string" ? entry.role : null,
        value: entry.value,
        reason: typeof entry.reason === "string" ? entry.reason : null,
      });
    });
  }
  const target = optionalStringField(raw, "target", index);
  const selector = optionalStringField(raw, "selector", index);
  const value = optionalStringField(raw, "value", index);
  const expected = optionalStringField(raw, "expected", index);
  const baselineScreenshot = optionalStringField(raw, "baseline_screenshot", index);
  const rawTimeoutMs = optionalBoundedNumber(raw, "timeout_ms", index, 1, Number.MAX_SAFE_INTEGER);
  const timeoutMs = rawTimeoutMs === undefined ? undefined : Math.min(60_000, Math.trunc(rawTimeoutMs));
  const maxDiffRatio = optionalBoundedNumber(raw, "max_diff_ratio", index, 0, 1);

  if (kind === "navigate" && (target === undefined || target.trim() === "")) {
    throw new TypeError(`Journey step[${index}] (navigate) requires a non-empty string "target"`);
  }
  if ((kind === "assert_text" || kind === "assert_url") && (expected === undefined || expected.length === 0)) {
    throw new TypeError(`Journey step[${index}] (${kind}) requires a non-empty string "expected"`);
  }
  if (VALUE_REQUIRED_STEP_KINDS.has(kind)) {
    if (value === undefined) {
      throw new TypeError(`Journey step[${index}] (${kind}) requires string "value"`);
    }
    if (kind === "press" && value.trim() === "") {
      throw new TypeError(`Journey step[${index}] (press) requires a non-empty key in "value"`);
    }
  }

  return {
    kind,
    ...(target === undefined ? {} : { target }),
    ...(locator === undefined ? {} : { locator }),
    ...(selector === undefined ? {} : { selector }),
    ...(value === undefined ? {} : { value }),
    ...(expected === undefined ? {} : { expected }),
    ...(timeoutMs === undefined ? {} : { timeout_ms: timeoutMs }),
    ...(baselineScreenshot === undefined ? {} : { baseline_screenshot: baselineScreenshot }),
    ...(maxDiffRatio === undefined ? {} : { max_diff_ratio: maxDiffRatio }),
  };
}

/**
 * Validates parsed JSON / configuration objects into a strict `BrowserSuiteConfigV1`.
 */
export function parseBrowserSuiteConfigV1(parsed: unknown): BrowserSuiteConfigV1 {
  if (!isRecord(parsed) || parsed.version !== 1 || typeof parsed.origin !== "string" || !Array.isArray(parsed.journeys)) {
    throw new TypeError(`Browser config requires version=1, string "origin", and "journeys" array`);
  }
  if (parsed.journeys.length === 0 || parsed.journeys.length > MAX_JOURNEYS) {
    throw new TypeError(`Browser config must declare between 1 and ${MAX_JOURNEYS} journeys`);
  }
  const journeys: BrowserJourneyConfigV1[] = parsed.journeys.map((rawJourney, jIdx) => {
    if (
      !isRecord(rawJourney) ||
      typeof rawJourney.id !== "string" ||
      rawJourney.id.trim() === "" ||
      typeof rawJourney.name !== "string" ||
      rawJourney.name.trim() === "" ||
      typeof rawJourney.start_path !== "string" ||
      !Array.isArray(rawJourney.steps) ||
      rawJourney.steps.length === 0 ||
      rawJourney.steps.length > MAX_STEPS_PER_JOURNEY
    ) {
      throw new TypeError(`Journey[${jIdx}] requires non-empty id, name, start_path, and 1..${MAX_STEPS_PER_JOURNEY} steps`);
    }
    let viewport: { readonly width: number; readonly height: number } | undefined;
    if (rawJourney.viewport !== undefined) {
      if (
        !isRecord(rawJourney.viewport) ||
        typeof rawJourney.viewport.width !== "number" ||
        typeof rawJourney.viewport.height !== "number" ||
        !Number.isFinite(rawJourney.viewport.width) ||
        !Number.isFinite(rawJourney.viewport.height) ||
        rawJourney.viewport.width < 100 ||
        rawJourney.viewport.height < 100
      ) {
        throw new TypeError(`Journey[${jIdx}].viewport requires finite width and height >= 100`);
      }
      viewport = {
        width: Math.min(3840, Math.trunc(rawJourney.viewport.width)),
        height: Math.min(2160, Math.trunc(rawJourney.viewport.height)),
      };
    }
    return {
      id: rawJourney.id.trim(),
      name: rawJourney.name.trim(),
      start_path: rawJourney.start_path,
      ...(viewport === undefined ? {} : { viewport }),
      steps: rawJourney.steps.map((step, sIdx) => parseBrowserStepConfigV1(step, sIdx)),
    };
  });
  return { version: 1, origin: parsed.origin, journeys };
}

/**
 * Loads and validates `ascout.browser.json` via non-following bounded regular-file read.
 */
export function loadBrowserConfigV1(
  repoRoot: string,
  configRelPath: string = DEFAULT_BROWSER_CONFIG_PATH,
): { readonly kind: "ok"; readonly config: BrowserSuiteConfigV1 } | { readonly kind: "missing" } | { readonly kind: "error"; readonly message: string } {
  const resolved = resolvePhysicalContainedPathV1(repoRoot, configRelPath);
  if (resolved.kind === "escaped") {
    return { kind: "error", message: `Browser config path escapes repository root: ${configRelPath}` };
  }
  if (resolved.kind === "unresolvable") {
    return { kind: "error", message: `Browser config path could not be resolved safely: ${configRelPath}` };
  }
  if (resolved.kind === "missing") return { kind: "missing" };
  const read = readBoundedRegularFileV1(resolved.path, MAX_BROWSER_CONFIG_BYTES);
  if (read.kind !== "ok") {
    return { kind: "error", message: `Browser config is unreadable, oversized, or not a regular file: ${configRelPath}` };
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(read.bytes.toString("utf8"));
  } catch {
    return { kind: "error", message: `Browser config is not valid JSON: ${configRelPath}` };
  }
  try {
    return {
      kind: "ok",
      config: parseBrowserSuiteConfigV1(parsed),
    };
  } catch (error) {
    return { kind: "error", message: formatBrowserErrorLineV1(error) };
  }
}

/** Builds a default read-only smoke journey when the operator passes `--url` without a config file. */
export function buildDefaultSmokeSuiteV1(urlString: string): BrowserSuiteConfigV1 {
  const parsed = new URL(urlString);
  const startPath = `${parsed.pathname}${parsed.search}`;
  return {
    version: 1,
    origin: parsed.origin,
    journeys: [
      {
        id: "smoke-default",
        name: "Default page smoke verification",
        start_path: startPath,
        steps: [
          { kind: "assert_no_console_errors" },
          { kind: "assert_no_network_errors" },
          { kind: "assert_a11y" },
          { kind: "screenshot" },
        ],
      },
    ],
  };
}

/**
 * Binds an Ascout semantic `LocatorCandidate` onto a live Playwright `Page` using Playwright's
 * canonical user-facing `getBy*` APIs (falling back to CSS `page.locator` only when explicitly
 * declared as `structural-fallback`).
 */
export function bindCandidateToPlaywrightV1(page: Page, candidate: LocatorCandidate): Locator {
  switch (candidate.strategy) {
    case "role":
      return page.getByRole(candidate.role as Parameters<Page["getByRole"]>[0], { name: candidate.value });
    case "label":
      return page.getByLabel(candidate.value);
    case "text":
      return page.getByText(candidate.value);
    case "placeholder":
      return page.getByPlaceholder(candidate.value);
    case "alt-text":
      return page.getByAltText(candidate.value);
    case "title":
      return page.getByTitle(candidate.value);
    case "test-id":
      return page.getByTestId(candidate.value);
    case "structural-fallback":
      return page.locator(candidate.value);
  }
}

/**
 * Resolves live semantic locator candidates through Ascout's deterministic `resolveLocators` policy.
 * Fails closed on `E_LOCATOR_AMBIGUOUS` (multiple matches) and `E_LOCATOR_UNRESOLVED` (zero matches).
 */
export async function resolveLivePlaywrightLocatorV1(
  page: Page,
  targetDescription: string,
  candidates: readonly LocatorCandidate[],
): Promise<{ readonly resolution: LocatorResolution; readonly locator: Locator | null }> {
  const bound = candidates.map((candidate) => ({
    candidate,
    locator: bindCandidateToPlaywrightV1(page, candidate),
  }));
  const inputs = await Promise.all(
    bound.map(async (item) => ({
      candidate: item.candidate,
      match_count: await item.locator.count(),
    })),
  );
  const resolution = resolveLocators(targetDescription, inputs);
  if (resolution.outcome !== "resolved") {
    return { resolution, locator: null };
  }
  const selected = resolution.selected!;
  const chosen = bound.find(
    (item) =>
      item.candidate.strategy === selected.strategy &&
      item.candidate.role === selected.role &&
      item.candidate.value === selected.value,
  )!;
  return {
    resolution,
    locator: chosen.locator.nth(selected.index),
  };
}

export interface BrowserA11yDomSnapshotV1 {
  readonly lang: string;
  readonly title: string;
  readonly images_missing_alt_count: number;
  readonly unnamed_interactive_count: number;
  readonly unlabeled_controls_count: number;
  readonly duplicate_ids: readonly string[];
}

const A11Y_DOM_SNAPSHOT_EXPRESSION_V1 = `(() => {
  const lang = document.documentElement.getAttribute("lang")?.trim() ?? "";
  const title = document.title.trim();
  const imagesMissingAltCount = Array.from(document.querySelectorAll("img")).filter((img) => {
    const role = img.getAttribute("role");
    return role !== "presentation" && role !== "none" && !img.hasAttribute("alt");
  }).length;
  const unnamedInteractiveCount = Array.from(document.querySelectorAll("button, a[href]")).filter((el) => {
    const text = (el.textContent ?? "").trim();
    const ariaLabel = (el.getAttribute("aria-label") ?? "").trim();
    const ariaLabelledBy = (el.getAttribute("aria-labelledby") ?? "").trim();
    const titleAttr = (el.getAttribute("title") ?? "").trim();
    return text.length === 0 && ariaLabel.length === 0 && ariaLabelledBy.length === 0 && titleAttr.length === 0;
  }).length;
  const escapeCss = (val) => typeof CSS !== "undefined" && typeof CSS.escape === "function" ? CSS.escape(val) : val;
  const unlabeledControlsCount = Array.from(document.querySelectorAll("input, select, textarea")).filter((el) => {
    if (el.tagName === "INPUT" && (el.getAttribute("type") ?? "").toLowerCase() === "hidden") return false;
    const ariaLabel = (el.getAttribute("aria-label") ?? "").trim();
    const ariaLabelledBy = (el.getAttribute("aria-labelledby") ?? "").trim();
    const id = el.getAttribute("id");
    const hasForLabel = id !== null && id !== "" && document.querySelector(\`label[for="\${escapeCss(id)}"]\`) !== null;
    const wrappedInLabel = el.closest("label") !== null;
    return ariaLabel.length === 0 && ariaLabelledBy.length === 0 && !hasForLabel && !wrappedInLabel;
  }).length;
  const idCounts = new Map();
  for (const el of Array.from(document.querySelectorAll("[id]"))) {
    const id = el.getAttribute("id") ?? "";
    if (id.length > 0) idCounts.set(id, (idCounts.get(id) ?? 0) + 1);
  }
  const duplicateIds = [...idCounts.entries()].filter(([, count]) => count > 1).map(([id]) => id);
  return {
    lang,
    title,
    images_missing_alt_count: imagesMissingAltCount,
    unnamed_interactive_count: unnamedInteractiveCount,
    unlabeled_controls_count: unlabeledControlsCount,
    duplicate_ids: duplicateIds,
  };
})()`;

/** Converts an in-page DOM accessibility snapshot into structured violations in Node. */
export function analyzeA11yDomSnapshotV1(snapshot: BrowserA11yDomSnapshotV1): readonly BrowserA11yViolationV1[] {
  const violations: BrowserA11yViolationV1[] = [];
  if (snapshot.lang.length === 0) {
    violations.push({ rule_id: "A11Y_HTML_LANG", detail: "Document <html> element is missing a non-empty lang attribute.", count: 1 });
  }
  if (snapshot.title.length === 0) {
    violations.push({ rule_id: "A11Y_DOCUMENT_TITLE", detail: "Document is missing a non-empty <title>.", count: 1 });
  }
  if (snapshot.images_missing_alt_count > 0) {
    violations.push({
      rule_id: "A11Y_IMG_ALT",
      detail: `${snapshot.images_missing_alt_count} <img> element(s) lack an alt attribute.`,
      count: snapshot.images_missing_alt_count,
    });
  }
  if (snapshot.unnamed_interactive_count > 0) {
    violations.push({
      rule_id: "A11Y_INTERACTIVE_NAME",
      detail: `${snapshot.unnamed_interactive_count} button/link element(s) lack an accessible name.`,
      count: snapshot.unnamed_interactive_count,
    });
  }
  if (snapshot.unlabeled_controls_count > 0) {
    violations.push({
      rule_id: "A11Y_FORM_LABEL",
      detail: `${snapshot.unlabeled_controls_count} form control(s) lack an associated label.`,
      count: snapshot.unlabeled_controls_count,
    });
  }
  if (snapshot.duplicate_ids.length > 0) {
    violations.push({
      rule_id: "A11Y_DUPLICATE_ID",
      detail: `Duplicate element id(s): ${redactSecretMarkers(snapshot.duplicate_ids.slice(0, 5).join(", "))}.`,
      count: snapshot.duplicate_ids.length,
    });
  }
  return violations;
}

/** Deterministic offline in-page accessibility audit (zero external scripts/CDNs). */
export async function runInPageA11yAuditV1(page: Page): Promise<readonly BrowserA11yViolationV1[]> {
  const snapshot = (await page.evaluate(A11Y_DOM_SNAPSHOT_EXPRESSION_V1)) as BrowserA11yDomSnapshotV1;
  return analyzeA11yDomSnapshotV1(snapshot);
}

function candidatesForStep(step: BrowserJourneyStepConfigV1): readonly LocatorCandidate[] {
  if (step.locator !== undefined && step.locator.length > 0) return step.locator;
  if (step.selector !== undefined && step.selector.length > 0) {
    return [createLocatorCandidate({ strategy: "structural-fallback", role: null, value: step.selector, reason: "configured selector" })];
  }
  return [];
}

export interface RunBrowserSuiteOptionsV1 {
  readonly allowRemoteOrigin?: boolean;
  readonly launchBrowser?: () => Promise<Browser>;
  readonly loadJourneyRunner?: () => Promise<typeof import("./journey-runner.js")>;
  readonly readSourceState?: (repoRoot: string) => SourceStateV1;
  readonly captureEvidenceSource?: (repoRoot: string) => EvidenceSourceIdentityV1;
}

export class BrowserOperationalError extends Error {
  override readonly name = "BrowserOperationalError";
}

/**
 * Launches Playwright Chromium with pinned-version enforcement, explicit install verification,
 * and Chromium's renderer sandbox enabled (`chromiumSandbox: true`).
 */
export async function launchVerifiedChromiumV1(deps?: {
  readonly loadPw?: typeof loadPlaywrightV1;
  readonly readVersion?: typeof loadedPlaywrightVersion;
  readonly checkChromium?: (loadedPw?: typeof import("playwright") | null) => string;
}): Promise<Browser> {
  let pw: Awaited<ReturnType<typeof loadPlaywrightV1>>;
  try {
    pw = await (deps?.loadPw ?? loadPlaywrightV1)();
  } catch (error) {
    throw new BrowserOperationalError(formatBrowserErrorLineV1(error));
  }
  const chromium = chromiumOrThrowV1(pw);
  try {
    assertPinnedPlaywrightVersion((deps?.readVersion ?? loadedPlaywrightVersion)());
  } catch (error) {
    throw new BrowserOperationalError(formatBrowserErrorLineV1(error));
  }
  let target: BrowserLaunchTargetV1;
  if (deps?.checkChromium !== undefined) {
    target = { executablePath: deps.checkChromium(pw), source: "playwright_bundled" };
  } else {
    target = resolveBrowserLaunchTargetV1(pw);
  }
  return await chromium.launch({
    ...buildPlaywrightLaunchOptionsV1(target, { headless: true }),
    args: ["--disable-dev-shm-usage", "--disable-gpu"],
  });
}

/**
 * Executes browser verification journeys against a live Chromium instance with strict default-deny
 * off-origin request blocking, start/end source-state drift detection, live semantic locator
 * resolution, DOM/console/network/a11y checks, CAS screenshot capture, and PNG visual diffing.
 */
export async function runBrowserSuiteV1(
  repoRoot: string,
  suite: BrowserSuiteConfigV1,
  options: RunBrowserSuiteOptionsV1 = {},
): Promise<BrowserVerificationReportV1> {
  const originCheck = validateBrowserOriginV1(suite.origin);
  if (!originCheck.ok) {
    throw new Error(originCheck.message);
  }
  if (!originCheck.isLoopback && options.allowRemoteOrigin !== true) {
    throw new Error(
      `Browser origin ${originCheck.origin} is not loopback; pass --allow-remote-origin explicitly to permit non-loopback browsing.`,
    );
  }
  if (suite.journeys.length === 0) {
    throw new Error("Browser suite must declare at least 1 journey.");
  }
  const resolvedStarts = suite.journeys.map((journey) => {
    if (journey.steps.length === 0) {
      throw new Error(`Journey ${journey.id} must declare at least 1 step.`);
    }
    const startUrl = resolveNavigateTarget(originCheck.origin, journey.start_path);
    if (startUrl === null) {
      throw new Error(`Journey ${journey.id} start_path escapes origin ${originCheck.origin}: ${journey.start_path}`);
    }
    return { journey, startUrl };
  });
  const canonicalRoot = canonicalRepositoryRoot(repoRoot);
  const readSource = options.readSourceState ?? composeSourceState;
  if (options.readSourceState === undefined) {
    refuseUnsupportedRepository(canonicalRoot);
  }
  const startSource = readSource(canonicalRoot);
  const sourceIdentity = `${startSource.head_sha}:${startSource.tree_digest}`;
  const originPolicy: BrowserVerificationReportV1["origin_policy"] = originCheck.isLoopback
    ? "loopback_only"
    : "remote_explicitly_allowed";

  let browser: Browser;
  try {
    const launch = options.launchBrowser ?? launchVerifiedChromiumV1;
    browser = await launch();
  } catch (error) {
    if (error instanceof BrowserOperationalError) {
      throw error;
    }
    return {
      schema_version: BROWSER_REPORT_SCHEMA_VERSION,
      kind: "browser",
      ascout_version: ASCOUT_PACKAGE_VERSION,
      origin: originCheck.origin,
      origin_policy: originPolicy,
      source_identity: sourceIdentity,
      source_drifted: false,
      outcome: "INCOMPLETE",
      exit_code: 4,
      reason_code: "BROWSER_ENGINE_UNAVAILABLE",
      reason_text: `Chromium browser engine could not be launched: ${sanitizeBrowserTextV1(formatBrowserErrorLineV1(error), canonicalRoot)}`,
      executed_count: 0,
      journeys: [],
      screenshot_digests: [],
    };
  }

  const journeyReports: BrowserJourneyReportV1[] = [];
  const screenshotDigests: string[] = [];

  try {
    for (const { journey, startUrl } of resolvedStarts) {
      const context = await browser.newContext({
        viewport: journey.viewport ?? { width: 1280, height: 720 },
        serviceWorkers: "block",
      });
      const consoleErrors: string[] = [];
      const pageErrors: string[] = [];
      const failedNetwork: Array<{ readonly url: string; readonly status: number }> = [];
      const blockedOffOrigin: string[] = [];
      const redirectedNavUrls = new Map<string, string>();

      await installContextOriginGuardV1(
        context,
        originCheck.origin,
        (url) => {
          blockedOffOrigin.push(sanitizeBrowserUrlV1(url));
        },
        (requestedUrl, finalUrl) => {
          if (finalUrl === requestedUrl) redirectedNavUrls.delete(requestedUrl);
          else redirectedNavUrls.set(requestedUrl, finalUrl);
        },
      );

      const stepReports: BrowserStepReportV1[] = [];
      try {
        const page = await context.newPage();
        page.on("console", (msg) => {
          if (msg.type() === "error") consoleErrors.push(sanitizeBrowserTextV1(msg.text().slice(0, 300), canonicalRoot));
        });
        page.on("pageerror", (err) => {
          pageErrors.push(sanitizeBrowserTextV1(err.message.slice(0, 300), canonicalRoot));
        });
        page.on("response", (res) => {
          if (res.status() >= 400) failedNetwork.push({ url: sanitizeBrowserUrlV1(res.url()), status: res.status() });
        });

        const syncRedirectedUrl = async (): Promise<void> => {
          const finalUrl = redirectedNavUrls.get(page.url());
          if (finalUrl === undefined) return;
          const parsed = new URL(finalUrl);
          await page.evaluate(
            `history.replaceState(null, "", ${JSON.stringify(parsed.href)})`,
          );
        };

        const navStarted = Date.now();
        let startNavOk = true;
        try {
          await page.goto(startUrl, { waitUntil: "load", timeout: DEFAULT_STEP_TIMEOUT_MS });
          await syncRedirectedUrl();
        } catch (navError) {
          startNavOk = false;
          stepReports.push({
            index: 0,
            kind: "navigate",
            status: "FAIL",
            reason_code: "START_NAVIGATION_FAILED",
            message: sanitizeBrowserTextV1(formatBrowserErrorLineV1(navError), canonicalRoot),
            duration_ms: Date.now() - navStarted,
          });
        }

        if (startNavOk) {
          for (let stepIdx = 0; stepIdx < journey.steps.length; stepIdx += 1) {
          const step = journey.steps[stepIdx]!;
          const timeoutMs = step.timeout_ms ?? DEFAULT_STEP_TIMEOUT_MS;
          const started = Date.now();
          try {
            if (step.kind === "navigate") {
              if (step.target === undefined || step.target.trim() === "") {
                stepReports.push({
                  index: stepIdx,
                  kind: step.kind,
                  status: "FAIL",
                  reason_code: "MISSING_NAVIGATION_TARGET",
                  message: "Navigation step requires a non-empty target.",
                  duration_ms: Date.now() - started,
                });
                continue;
              }
              const targetUrl = resolveNavigateTarget(originCheck.origin, step.target);
              if (targetUrl === null) {
                stepReports.push({
                  index: stepIdx,
                  kind: step.kind,
                  status: "FAIL",
                  reason_code: "OFF_ORIGIN_NAVIGATION_REFUSED",
                  message: `Navigation target refused outside origin ${originCheck.origin}.`,
                  duration_ms: Date.now() - started,
                });
                continue;
              }
              await page.goto(targetUrl, { waitUntil: "load", timeout: timeoutMs });
              await syncRedirectedUrl();
              stepReports.push({
                index: stepIdx,
                kind: step.kind,
                status: "PASS",
                reason_code: "NAVIGATED",
                message: `Navigated to ${sanitizeBrowserUrlV1(targetUrl)}`,
                duration_ms: Date.now() - started,
              });
              continue;
            }
            if (step.kind === "assert_url") {
              if (step.expected === undefined || step.expected.length === 0) {
                stepReports.push({
                  index: stepIdx,
                  kind: step.kind,
                  status: "FAIL",
                  reason_code: "MISSING_EXPECTED_URL",
                  message: "assert_url step requires a non-empty expected URL fragment.",
                  duration_ms: Date.now() - started,
                });
                continue;
              }
              const current = page.url();
              const expected = step.expected;
              const matched = current.includes(expected);
              stepReports.push({
                index: stepIdx,
                kind: step.kind,
                status: matched ? "PASS" : "FAIL",
                reason_code: matched ? "URL_MATCHED" : "URL_MISMATCH",
                message: matched
                  ? `URL matched ${redactSecretMarkers(expected)}`
                  : `Expected URL containing ${redactSecretMarkers(expected)}, observed ${sanitizeBrowserUrlV1(current)}`,
                duration_ms: Date.now() - started,
              });
              continue;
            }
            if (step.kind === "assert_no_console_errors") {
              const clean = consoleErrors.length === 0 && pageErrors.length === 0;
              stepReports.push({
                index: stepIdx,
                kind: step.kind,
                status: clean ? "PASS" : "FAIL",
                reason_code: clean ? "CONSOLE_CLEAN" : "CONSOLE_OR_PAGE_ERRORS",
                message: clean
                  ? "No console or uncaught page errors observed."
                  : `Observed ${consoleErrors.length} console error(s) and ${pageErrors.length} page error(s).`,
                duration_ms: Date.now() - started,
              });
              continue;
            }
            if (step.kind === "assert_no_network_errors") {
              const clean = failedNetwork.length === 0;
              stepReports.push({
                index: stepIdx,
                kind: step.kind,
                status: clean ? "PASS" : "FAIL",
                reason_code: clean ? "NETWORK_CLEAN" : "HTTP_ERROR_RESPONSES",
                message: clean
                  ? "No HTTP >=400 responses observed."
                  : `Observed ${failedNetwork.length} failed HTTP response(s) (first: ${failedNetwork[0]!.status} ${failedNetwork[0]!.url}).`,
                duration_ms: Date.now() - started,
              });
              continue;
            }
            if (step.kind === "assert_a11y") {
              const violations = await runInPageA11yAuditV1(page);
              const clean = violations.length === 0;
              stepReports.push({
                index: stepIdx,
                kind: step.kind,
                status: clean ? "PASS" : "FAIL",
                reason_code: clean ? "A11Y_CLEAN" : "A11Y_VIOLATIONS",
                message: clean
                  ? "No deterministic accessibility violations detected."
                  : `Detected ${violations.length} accessibility violation rule(s).`,
                duration_ms: Date.now() - started,
                a11y_violations: violations,
              });
              continue;
            }
            if (step.kind === "screenshot") {
              const pngBytes = await page.screenshot({ type: "png" });
              let cas;
              try {
                cas = putCasObjectV1(canonicalRoot, pngBytes);
              } catch (casError) {
                throw new BrowserOperationalError(
                  sanitizeBrowserTextV1(formatBrowserErrorLineV1(casError), canonicalRoot),
                );
              }
              screenshotDigests.push(cas.sha256);
              let visualDiff: VisualDiffResultV1 | undefined;
              let status: "PASS" | "FAIL" = "PASS";
              let reasonCode = "SCREENSHOT_CAPTURED";
              let message = `Captured PNG screenshot (${pngBytes.byteLength} bytes, sha256:${cas.sha256.slice(0, 12)}).`;
              if (step.baseline_screenshot !== undefined) {
                const baselineLabel = sanitizeBrowserTextV1(step.baseline_screenshot, canonicalRoot);
                const baselineResolved = resolvePhysicalContainedPathV1(canonicalRoot, step.baseline_screenshot);
                if (baselineResolved.kind === "escaped") {
                  status = "FAIL";
                  reasonCode = "BASELINE_PATH_ESCAPED";
                  message = `Baseline screenshot path escapes repository root: ${baselineLabel}`;
                } else if (baselineResolved.kind !== "ok") {
                  status = "FAIL";
                  reasonCode = "BASELINE_MISSING_OR_UNSAFE";
                  message = `Baseline screenshot missing or unreadable: ${baselineLabel}`;
                } else {
                  const baseRead = readBoundedRegularFileV1(baselineResolved.path, MAX_BASELINE_PNG_BYTES);
                  if (baseRead.kind !== "ok") {
                    status = "FAIL";
                    reasonCode = "BASELINE_MISSING_OR_UNSAFE";
                    message = `Baseline screenshot missing or unreadable: ${baselineLabel}`;
                  } else {
                    visualDiff = comparePngScreenshotsV1(baseRead.bytes, pngBytes, {
                      ...(step.max_diff_ratio === undefined ? {} : { maxDiffRatio: step.max_diff_ratio }),
                    });
                    status = visualDiff.status;
                    reasonCode = visualDiff.reason_code;
                    message =
                      visualDiff.status === "PASS"
                        ? `Visual diff matched baseline (changed_ratio=${visualDiff.diff_ratio}).`
                        : `Visual diff failed (${visualDiff.reason_code}, changed_ratio=${visualDiff.diff_ratio}).`;
                  }
                }
              }
              stepReports.push({
                index: stepIdx,
                kind: step.kind,
                status,
                reason_code: reasonCode,
                message,
                duration_ms: Date.now() - started,
                screenshot_sha256: cas.sha256,
                ...(visualDiff === undefined ? {} : { visual_diff: visualDiff }),
              });
              continue;
            }

            // Locator-targeted interaction / assertion steps
            const candidates = candidatesForStep(step);
            if (candidates.length === 0) {
              stepReports.push({
                index: stepIdx,
                kind: step.kind,
                status: "FAIL",
                reason_code: "MISSING_LOCATOR",
                message: `Step ${step.kind} requires a semantic locator or selector.`,
                duration_ms: Date.now() - started,
              });
              continue;
            }
            const targetDesc = step.target ?? `${step.kind}#${stepIdx}`;
            const resolved = await resolveLivePlaywrightLocatorV1(page, targetDesc, candidates);
            if (resolved.locator === null) {
              stepReports.push({
                index: stepIdx,
                kind: step.kind,
                status: "FAIL",
                reason_code: resolved.resolution.error_code!,
                message: `Locator ${resolved.resolution.outcome} for ${targetDesc}.`,
                duration_ms: Date.now() - started,
                locator_resolution: resolved.resolution,
              });
              continue;
            }

            if (
              step.kind === "fill" ||
              step.kind === "type" ||
              step.kind === "select" ||
              step.kind === "press"
            ) {
              if (step.value === undefined || (step.kind === "press" && step.value.trim() === "")) {
                stepReports.push({
                  index: stepIdx,
                  kind: step.kind,
                  status: "FAIL",
                  reason_code: "MISSING_STEP_VALUE",
                  message: `${step.kind} step requires a value.`,
                  duration_ms: Date.now() - started,
                  locator_resolution: resolved.resolution,
                });
                continue;
              }
            }

            if (step.kind === "click") {
              await resolved.locator.click({ timeout: timeoutMs });
              await syncRedirectedUrl();
            } else if (step.kind === "fill") {
              await resolved.locator.fill(step.value!, { timeout: timeoutMs });
            } else if (step.kind === "type") {
              await resolved.locator.pressSequentially(step.value!, { timeout: timeoutMs });
            } else if (step.kind === "press") {
              await resolved.locator.press(step.value!, { timeout: timeoutMs });
              await syncRedirectedUrl();
            } else if (step.kind === "select") {
              await resolved.locator.selectOption(step.value!, { timeout: timeoutMs });
            } else if (step.kind === "assert_visible") {
              await resolved.locator.waitFor({ state: "visible", timeout: timeoutMs });
            } else {
              if (step.expected === undefined || step.expected.length === 0) {
                stepReports.push({
                  index: stepIdx,
                  kind: step.kind,
                  status: "FAIL",
                  reason_code: "MISSING_EXPECTED_TEXT",
                  message: "assert_text step requires a non-empty expected string.",
                  duration_ms: Date.now() - started,
                  locator_resolution: resolved.resolution,
                });
                continue;
              }
              const observed = await resolved.locator.innerText({ timeout: timeoutMs });
              const expected = step.expected;
              const ok = observed.includes(expected);
              stepReports.push({
                index: stepIdx,
                kind: step.kind,
                status: ok ? "PASS" : "FAIL",
                reason_code: ok ? "TEXT_MATCHED" : "TEXT_MISMATCH",
                message: ok
                  ? `Element text matched ${JSON.stringify(redactSecretMarkers(expected))}.`
                  : `Expected text containing ${JSON.stringify(redactSecretMarkers(expected))}, observed ${JSON.stringify(sanitizeBrowserTextV1(observed.slice(0, 120), canonicalRoot))}.`,
                duration_ms: Date.now() - started,
                locator_resolution: resolved.resolution,
              });
              continue;
            }

            stepReports.push({
              index: stepIdx,
              kind: step.kind,
              status: "PASS",
              reason_code: "STEP_PASSED",
              message: `${step.kind} succeeded via ${resolved.resolution.selected!.strategy}.`,
              duration_ms: Date.now() - started,
              locator_resolution: resolved.resolution,
            });
          } catch (stepError) {
            if (stepError instanceof BrowserOperationalError) {
              throw stepError;
            }
            stepReports.push({
              index: stepIdx,
              kind: step.kind,
              status: "FAIL",
              reason_code: "STEP_EXECUTION_ERROR",
              message: sanitizeBrowserTextV1(formatBrowserErrorLineV1(stepError), canonicalRoot),
              duration_ms: Date.now() - started,
            });
          }
          }
        }
      } finally {
        await context.close();
      }

      const journeyPassed = stepReports.every((s) => s.status === "PASS");
      journeyReports.push({
        id: journey.id,
        name: journey.name,
        start_url: sanitizeBrowserUrlV1(startUrl),
        status: journeyPassed ? "PASS" : "FAIL",
        steps: stepReports,
        console_errors: consoleErrors,
        page_errors: pageErrors,
        failed_network_requests: failedNetwork,
        blocked_off_origin_urls: blockedOffOrigin,
      });
    }
  } finally {
    await browser.close();
  }

  const endSource = readSource(canonicalRoot);
  const drifted =
    endSource.head_sha !== startSource.head_sha || endSource.tree_digest !== startSource.tree_digest;
  if (drifted) {
    return {
      schema_version: BROWSER_REPORT_SCHEMA_VERSION,
      kind: "browser",
      ascout_version: ASCOUT_PACKAGE_VERSION,
      origin: originCheck.origin,
      origin_policy: originPolicy,
      source_identity: sourceIdentity,
      source_drifted: true,
      outcome: "SOURCE_DRIFT",
      exit_code: 3,
      reason_code: "SOURCE_DRIFT",
      reason_text: "Repository changed while running browser verification; decision discarded.",
      executed_count: journeyReports.length,
      journeys: journeyReports,
      screenshot_digests: screenshotDigests,
    };
  }

  const allPassed = journeyReports.every((j) => j.status === "PASS");
  const failedCount = journeyReports.filter((j) => j.status === "FAIL").length;
  return {
    schema_version: BROWSER_REPORT_SCHEMA_VERSION,
    kind: "browser",
    ascout_version: ASCOUT_PACKAGE_VERSION,
    origin: originCheck.origin,
    origin_policy: originPolicy,
    source_identity: sourceIdentity,
    source_drifted: false,
    outcome: allPassed ? "COMPLETE" : "FINDINGS",
    exit_code: allPassed ? 0 : 1,
    reason_code: allPassed ? "BROWSER_JOURNEYS_PASSED" : "BROWSER_JOURNEY_FINDINGS",
    reason_text: allPassed
      ? `All ${journeyReports.length} browser verification journey(s) passed against ${originCheck.origin}.`
      : `${failedCount} of ${journeyReports.length} browser verification journey(s) reported findings.`,
    executed_count: journeyReports.length,
    journeys: journeyReports,
    screenshot_digests: screenshotDigests,
  };
}

export function renderBrowserReportTerminalV1(report: BrowserVerificationReportV1): string {
  const lines = [
    `=== Ascout Browser (${report.outcome}) ===`,
    `origin: ${escapeTerminalText(report.origin)} (${report.origin_policy})`,
    ...(report.source_identity === undefined ? [] : [`source: ${escapeTerminalText(report.source_identity)}`]),
    `outcome: ${report.outcome} (${report.reason_code})`,
    escapeTerminalText(report.reason_text),
    `journeys executed: ${report.executed_count}`,
  ];
  for (const j of report.journeys) {
    lines.push(`  [${j.status}] ${escapeTerminalText(j.id)}: ${escapeTerminalText(j.name)} (${j.steps.length} steps)`);
    for (const s of j.steps) {
      if (s.status === "FAIL") {
        lines.push(`    - step ${s.index} (${s.kind}): FAIL (${s.reason_code}) ${escapeTerminalText(s.message)}`);
      }
    }
  }
  if (report.screenshot_digests.length > 0) {
    lines.push(`screenshots stored in CAS: ${report.screenshot_digests.length}`);
  }
  if (report.evidence_id !== undefined) {
    lines.push(`evidence recorded: ${report.evidence_id}`);
  }
  lines.push(`exit code: ${report.exit_code}`);
  return lines.join("\n");
}
