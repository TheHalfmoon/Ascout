import { MOBILE_ARTEMIS_DONOR_SHA, MOBILE_ARTEMIS_PROVENANCE_REF } from "./descriptor.js";

export type MobileTargetClassV2 = "android_emulator" | "ios_simulator" | "physical_android" | "physical_ios";

export type MobileLifecycleStepV2 =
  | "install"
  | "launch"
  | "navigate"
  | "permission_denied"
  | "rotate"
  | "background_resume"
  | "offline"
  | "crash_recovery"
  | "upgrade"
  | "uninstall";

export interface MobileProtocolRunInputV2 {
  readonly donor_sha: string;
  readonly provenance_ref: string;
  readonly target_class: MobileTargetClassV2;
  readonly os: "linux" | "darwin" | "win32";
  readonly app_hash: string;
  readonly owner_consent_personal_device?: boolean;
  readonly is_personal_device?: boolean;
  readonly framework: "artemis" | "maestro" | "appium" | "xctest_corelibs";
  readonly executed_steps: readonly MobileLifecycleStepV2[];
  readonly cleanup_verified: boolean;
}

export interface MobileProtocolQualificationV2 {
  readonly pin_verified: boolean;
  readonly target_class: MobileTargetClassV2;
  readonly framework: MobileProtocolRunInputV2["framework"];
  readonly device_policy_allowed: boolean;
  readonly simulated_only: boolean;
  readonly physical_android_qualified: boolean;
  readonly physical_ios_qualified: boolean;
  readonly missing_lifecycle_steps: readonly MobileLifecycleStepV2[];
  readonly cleanup_verified: boolean;
  readonly passed: boolean;
  readonly denial_reasons: readonly string[];
}

const REQUIRED_STEPS: readonly MobileLifecycleStepV2[] = [
  "install",
  "launch",
  "navigate",
  "permission_denied",
  "rotate",
  "background_resume",
  "offline",
  "crash_recovery",
  "upgrade",
  "uninstall",
] as const;

/**
 * Validates pinned Artemis mobile protocol transitions and device-class boundaries offline,
 * preventing emulator, simulator, or Swift corelibs XCTest runs from crediting physical cells.
 */
export function qualifyMobileProtocolRunV2(input: MobileProtocolRunInputV2): MobileProtocolQualificationV2 {
  const reasons: string[] = [];
  const pinVerified =
    input.donor_sha === MOBILE_ARTEMIS_DONOR_SHA &&
    input.provenance_ref === MOBILE_ARTEMIS_PROVENANCE_REF;
  if (!pinVerified) {
    reasons.push(`ARTEMIS_PIN_MISMATCH:${input.donor_sha}`);
  }

  const deviceAllowed = !(input.is_personal_device === true && input.owner_consent_personal_device !== true);
  if (!deviceAllowed) {
    reasons.push("PERSONAL_DEVICE_CONSENT_REQUIRED");
  }
  if ((input.target_class === "ios_simulator" || input.target_class === "physical_ios") && input.os !== "darwin") {
    reasons.push(`IOS_TARGET_REQUIRES_DARWIN:${input.os}`);
  }
  if (!input.cleanup_verified) {
    reasons.push("CLEANUP_UNVERIFIED");
  }
  if (input.framework === "xctest_corelibs") {
    reasons.push("XCTEST_CORELIBS_NOT_IOS_UI_PROOF");
  }

  const stepSet = new Set(input.executed_steps);
  const missingSteps = REQUIRED_STEPS.filter((s) => !stepSet.has(s));
  if (missingSteps.length > 0) {
    reasons.push(`MISSING_MOBILE_STEPS:${missingSteps.join(",")}`);
  }

  const simulatedOnly = input.target_class === "android_emulator" || input.target_class === "ios_simulator";
  const passed = reasons.length === 0;
  return {
    pin_verified: pinVerified,
    target_class: input.target_class,
    framework: input.framework,
    device_policy_allowed: deviceAllowed,
    simulated_only: simulatedOnly,
    physical_android_qualified: passed && input.target_class === "physical_android",
    physical_ios_qualified: passed && input.target_class === "physical_ios",
    missing_lifecycle_steps: missingSteps,
    cleanup_verified: input.cleanup_verified,
    passed,
    denial_reasons: reasons,
  };
}
