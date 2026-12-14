import { redactSecretMarkers } from "./secret-markers.js";

export interface BrowserJourneyViewportResultV2 {
  readonly viewport: "desktop" | "mobile";
  readonly width: number;
  readonly height: number;
  readonly navigation_ok: boolean;
  readonly accessibility_violations: number;
  readonly visual_diff_ratio: number;
  readonly console_error_count: number;
  readonly failed_network_requests: number;
}

export interface BrowserJourneyQualificationInputV2 {
  readonly build_digest: string;
  readonly browser_version: string;
  readonly origin: string;
  readonly synthetic_account_id: string;
  readonly is_synthetic_account: boolean;
  readonly storage_isolated: boolean;
  readonly login_verified: boolean;
  readonly form_validation_verified: boolean;
  readonly backend_durable_state_verified: boolean;
  readonly persistence_after_reload_verified: boolean;
  readonly offline_recovery_verified: boolean;
  readonly recovery_ms: number;
  readonly max_recovery_ms: number;
  readonly max_visual_diff_ratio?: number;
  readonly viewports: readonly BrowserJourneyViewportResultV2[];
  readonly raw_trace_lines: readonly string[];
}

export interface BrowserJourneyQualificationVerdictV2 {
  readonly build_digest: string;
  readonly browser_version: string;
  readonly passed: boolean;
  readonly failure_reasons: readonly string[];
  readonly redacted_traces: readonly string[];
}

/**
 * Qualifies browser journeys beyond screenshot or navigation success, requiring isolated synthetic
 * credentials, dual viewports, accessibility/visual/console/network controls, bounded offline
 * recovery, independent backend durable-state verification, and secret-redacted traces.
 */
export function qualifyBrowserJourneyV2(
  input: BrowserJourneyQualificationInputV2,
): BrowserJourneyQualificationVerdictV2 {
  const reasons: string[] = [];
  if (!input.is_synthetic_account || !input.synthetic_account_id.startsWith("synthetic:")) {
    reasons.push("NON_SYNTHETIC_ACCOUNT_FORBIDDEN");
  }
  if (!input.storage_isolated) reasons.push("STORAGE_NOT_ISOLATED");
  if (!input.login_verified) reasons.push("LOGIN_UNVERIFIED");
  if (!input.form_validation_verified) reasons.push("FORM_VALIDATION_UNVERIFIED");
  if (!input.backend_durable_state_verified) reasons.push("BACKEND_STATE_UNVERIFIED");
  if (!input.persistence_after_reload_verified) reasons.push("RELOAD_PERSISTENCE_UNVERIFIED");
  if (
    !input.offline_recovery_verified ||
    !Number.isFinite(input.recovery_ms) ||
    !Number.isFinite(input.max_recovery_ms) ||
    input.recovery_ms < 0 ||
    input.recovery_ms > input.max_recovery_ms
  ) {
    reasons.push("OFFLINE_RECOVERY_FAILED");
  }

  const rawMaxVisual = input.max_visual_diff_ratio ?? 0.05;
  if (!Number.isFinite(rawMaxVisual) || rawMaxVisual < 0) {
    reasons.push("INVALID_VISUAL_DIFF_THRESHOLD");
  }
  const maxVisualDiff = rawMaxVisual;
  const seenViewports = new Set(input.viewports.map((v) => v.viewport));
  if (!seenViewports.has("desktop") || !seenViewports.has("mobile")) {
    reasons.push("DUAL_VIEWPORT_COVERAGE_MISSING");
  }
  for (const vp of input.viewports) {
    if (
      !vp.navigation_ok ||
      !Number.isInteger(vp.console_error_count) ||
      vp.console_error_count !== 0 ||
      !Number.isInteger(vp.failed_network_requests) ||
      vp.failed_network_requests !== 0
    ) {
      reasons.push(`VIEWPORT_RUNTIME_ERROR:${vp.viewport}`);
    }
    if (!Number.isInteger(vp.accessibility_violations) || vp.accessibility_violations !== 0) {
      reasons.push(`ACCESSIBILITY_VIOLATIONS:${vp.viewport}:${vp.accessibility_violations}`);
    }
    if (!Number.isFinite(vp.visual_diff_ratio) || vp.visual_diff_ratio < 0 || vp.visual_diff_ratio > maxVisualDiff) {
      reasons.push(`VISUAL_DIFF_EXCEEDED:${vp.viewport}`);
    }
  }

  return {
    build_digest: input.build_digest,
    browser_version: input.browser_version,
    passed: reasons.length === 0,
    failure_reasons: reasons,
    redacted_traces: input.raw_trace_lines.map((line) => redactSecretMarkers(line)),
  };
}
