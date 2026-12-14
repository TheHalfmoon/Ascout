import { describe, expect, it } from "vitest";

import { replaySentrdelBundleV2 } from "../src/assurance/security/sentrdel-replay-v2.js";
import { SENTRDEL_PINNED_REVISION, SENTRDEL_PINNED_TREE, SENTRDEL_PIN_REF } from "../src/assurance/security/sentrdel-source-pin.js";
import { evaluateScopedObligationsV2 } from "../src/quality/scoped-obligations-v2.js";
import { qualifyBrowserJourneyV2 } from "../src/browser/journey-qualification-v2.js";
import { qualifyMobileProtocolRunV2, type MobileLifecycleStepV2 } from "../src/assurance/engines/mobile-artemis/protocol-qualification-v2.js";
import { MOBILE_ARTEMIS_DONOR_SHA, MOBILE_ARTEMIS_PROVENANCE_REF } from "../src/assurance/engines/mobile-artemis/descriptor.js";
import { evaluateOwnedRuntimeLifecycleV2 } from "../src/runtime/owned-lifecycle-v2.js";

describe("wave2 Orders S, N, W, X, Y domain qualifications", () => {
  it("Order S replays Sentrdel bundles offline while conserving coverage and blocking authority escalation", () => {
    const partialOk = replaySentrdelBundleV2({
      schema_version: 2,
      producer_revision: SENTRDEL_PINNED_REVISION,
      producer_tree: SENTRDEL_PINNED_TREE,
      pin_ref: SENTRDEL_PIN_REF,
      reserved_execution_crate: "reserved",
      observations: [
        { external_source_id: "s-1", rule_id: "R1", language: "ts", file_path: "src\\a.ts", line: 10, bucket: "supported", summary: "ok" },
        { external_source_id: "s-2", rule_id: "R2", language: "py", file_path: "src/b.py", line: 20, bucket: "partial", summary: "partial" },
        { external_source_id: "s-3", rule_id: "R3", language: "go", file_path: "src/c.go", line: 5, bucket: "denied", summary: "denied" },
        { external_source_id: "s-4", rule_id: "R4", language: "rs", file_path: "src/d.rs", line: 8, bucket: "unavailable", summary: "unavail" },
        { external_source_id: "s-5", rule_id: "R5", language: "java", file_path: "src/e.java", line: 3, bucket: "unknown", summary: "unknown" },
      ],
    });
    expect(partialOk.authority).toBe("OBSERVATION_ONLY");
    expect(partialOk.pin_verified).toBe(true);
    expect(partialOk.total_conserved).toBe(5);
    expect(partialOk.completeness).toBe("incomplete");
    expect(partialOk.opaque_id_map["s-1"]).toBe("ascout-sec-obs-1");

    const cleanScope = replaySentrdelBundleV2({
      schema_version: 2,
      producer_revision: SENTRDEL_PINNED_REVISION,
      producer_tree: SENTRDEL_PINNED_TREE,
      pin_ref: SENTRDEL_PIN_REF,
      reserved_execution_crate: "reserved",
      observations: [
        { external_source_id: "s-1", rule_id: "R1", language: "ts", file_path: "src/a.ts", line: 10, bucket: "supported", summary: "ok" },
      ],
    });
    expect(cleanScope.completeness).toBe("complete_within_scope");

    const hostile = replaySentrdelBundleV2({
      schema_version: 9 as 2,
      producer_revision: "wrong-rev",
      producer_tree: SENTRDEL_PINNED_TREE,
      pin_ref: SENTRDEL_PIN_REF,
      reserved_execution_crate: "reserved",
      observations: [
        {
          external_source_id: "h-1",
          rule_id: "R1",
          language: "ts",
          file_path: "src/a.ts",
          line: 1,
          bucket: "bad-bucket" as "supported",
          summary: "escalate",
          requests_policy_override: true,
          requests_global_pass: true,
          requests_hook_execution: true,
          requests_subprocess: true,
        },
      ],
    });
    expect(hostile.donor_policy_rejected).toBe(true);
    expect(hostile.rejection_reasons).toHaveLength(7);
    expect(hostile.normalized_observations).toEqual([]);
  });

  it("Order N traces scoped acceptance obligations and ignores self-reported completion flags", () => {
    const spec = {
      spec_id: "spec-1",
      spec_digest: "sha256:spec1",
      required_obligation_ids: ["req-1", "req-neg"],
      negative_journey_ids: ["req-neg"],
      allowed_path_prefixes: ["src/feature", "package.json"],
      expected_contract_digests: { "src/feature/contract.ts": "sha256:c1" },
    };
    const pass = evaluateScopedObligationsV2(spec, {
      spec_digest: "sha256:spec1",
      changed_paths: ["src\\feature\\impl.ts", "package.json"],
      observed_contract_digests: { "src/feature/contract.ts": "sha256:c1" },
      witness_map: { "req-1": ["w1"], "req-neg": ["w2"] },
      external_claimed_complete: true,
    });
    expect(pass.passed).toBe(true);
    expect(pass.external_claim_ignored).toBe(true);

    const sameDataWrongDigest = evaluateScopedObligationsV2(spec, {
      spec_digest: "sha256:drifted",
      changed_paths: ["src/feature/impl.ts"],
      observed_contract_digests: { "src/feature/contract.ts": "sha256:c1" },
      witness_map: { "req-1": ["w1"], "req-neg": ["w2"] },
    });
    expect(sameDataWrongDigest.passed).toBe(false);
    expect(sameDataWrongDigest.trace_digest).not.toBe(pass.trace_digest);

    const violations = evaluateScopedObligationsV2(spec, {
      spec_digest: "sha256:other",
      changed_paths: ["/etc/passwd", "../escape.ts", "src/other/file.ts"],
      observed_contract_digests: { "src/feature/contract.ts": "sha256:drifted" },
      witness_map: { "req-1": ["w1"] },
    });
    expect(violations.passed).toBe(false);
    expect(violations.external_claim_ignored).toBe(false);
    expect(violations.uncovered_obligation_ids).toEqual(["req-neg"]);
    expect(violations.omitted_negative_journeys).toEqual(["req-neg"]);
    expect(violations.unauthorized_edits).toHaveLength(3);
    expect(violations.contract_mismatches).toEqual(["src/feature/contract.ts"]);
  });

  it("Order W qualifies isolated browser journeys with durable backend state and secret redaction", () => {
    const passInput = {
      build_digest: "b1",
      browser_version: "msedge-130",
      origin: "http://127.0.0.1:4123",
      synthetic_account_id: "synthetic:test-user-1",
      is_synthetic_account: true,
      storage_isolated: true,
      login_verified: true,
      form_validation_verified: true,
      backend_durable_state_verified: true,
      persistence_after_reload_verified: true,
      offline_recovery_verified: true,
      recovery_ms: 150,
      max_recovery_ms: 2000,
      viewports: [
        { viewport: "desktop" as const, width: 1280, height: 800, navigation_ok: true, accessibility_violations: 0, visual_diff_ratio: 0, console_error_count: 0, failed_network_requests: 0 },
        { viewport: "mobile" as const, width: 390, height: 844, navigation_ok: true, accessibility_violations: 0, visual_diff_ratio: 0, console_error_count: 0, failed_network_requests: 0 },
      ],
      raw_trace_lines: ["auth header ghp_12345678901234567890123456789012"],
    };
    const pass = qualifyBrowserJourneyV2(passInput);
    expect(pass.passed).toBe(true);
    expect(pass.redacted_traces[0]).not.toContain("ghp_");

    const navWithoutBackend = qualifyBrowserJourneyV2({
      build_digest: "b1",
      browser_version: "msedge-130",
      origin: "http://127.0.0.1:4123",
      synthetic_account_id: "real-admin",
      is_synthetic_account: false,
      storage_isolated: false,
      login_verified: false,
      form_validation_verified: false,
      backend_durable_state_verified: false,
      persistence_after_reload_verified: false,
      offline_recovery_verified: false,
      recovery_ms: 3000,
      max_recovery_ms: 2000,
      viewports: [
        { viewport: "desktop", width: 1280, height: 800, navigation_ok: false, accessibility_violations: 2, visual_diff_ratio: 0.2, console_error_count: 1, failed_network_requests: 1 },
      ],
      raw_trace_lines: [],
    });
    expect(navWithoutBackend.passed).toBe(false);
    expect(navWithoutBackend.failure_reasons).toContain("BACKEND_STATE_UNVERIFIED");
    expect(navWithoutBackend.failure_reasons).toContain("DUAL_VIEWPORT_COVERAGE_MISSING");
    expect(navWithoutBackend.failure_reasons).toContain("VISUAL_DIFF_EXCEEDED:desktop");

    const badThreshold = qualifyBrowserJourneyV2({
      ...passInput,
      max_visual_diff_ratio: Number.POSITIVE_INFINITY,
    });
    expect(badThreshold.passed).toBe(false);
    expect(badThreshold.failure_reasons).toContain("INVALID_VISUAL_DIFF_THRESHOLD");
  });

  it("Order X separates simulated vs physical mobile cells and enforces Artemis pin + consent", () => {
    const allSteps: MobileLifecycleStepV2[] = [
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
    ];
    const emu = qualifyMobileProtocolRunV2({
      donor_sha: MOBILE_ARTEMIS_DONOR_SHA,
      provenance_ref: MOBILE_ARTEMIS_PROVENANCE_REF,
      target_class: "android_emulator",
      os: "linux",
      app_hash: "app-1",
      framework: "artemis",
      executed_steps: allSteps,
      cleanup_verified: true,
    });
    expect(emu.passed).toBe(true);
    expect(emu.simulated_only).toBe(true);
    expect(emu.physical_android_qualified).toBe(false);

    const physIos = qualifyMobileProtocolRunV2({
      donor_sha: MOBILE_ARTEMIS_DONOR_SHA,
      provenance_ref: MOBILE_ARTEMIS_PROVENANCE_REF,
      target_class: "physical_ios",
      os: "darwin",
      app_hash: "app-2",
      framework: "maestro",
      is_personal_device: true,
      owner_consent_personal_device: true,
      executed_steps: allSteps,
      cleanup_verified: true,
    });
    expect(physIos.physical_ios_qualified).toBe(true);

    const corelibsFail = qualifyMobileProtocolRunV2({
      donor_sha: "wrong-sha",
      provenance_ref: MOBILE_ARTEMIS_PROVENANCE_REF,
      target_class: "ios_simulator",
      os: "linux",
      app_hash: "app-3",
      framework: "xctest_corelibs",
      is_personal_device: true,
      executed_steps: ["launch"],
      cleanup_verified: false,
    });
    expect(corelibsFail.passed).toBe(false);
    expect(corelibsFail.denial_reasons).toContain("XCTEST_CORELIBS_NOT_IOS_UI_PROOF");
    expect(corelibsFail.denial_reasons).toContain("PERSONAL_DEVICE_CONSENT_REQUIRED");
    expect(corelibsFail.denial_reasons).toContain("IOS_TARGET_REQUIRES_DARWIN:linux");
  });

  it("Order Y binds owned runtime lifecycle to durable persistence and orphan-free shutdown", () => {
    const pass = evaluateOwnedRuntimeLifecycleV2({
      build_digest: "b1",
      env_digest: "e1",
      storage_digest: "s1",
      root_pid: 1001,
      owned_descendant_pids: [1002],
      surviving_orphan_pids: [],
      readiness_ok: true,
      durable_write_verified: true,
      queue_drained: true,
      restart_persistence_verified: true,
      graceful_shutdown_ok: true,
      shutdown_ms: 120,
      max_shutdown_ms: 1000,
      max_retained_samples: 2,
      samples: [
        { rss_bytes: 100, queue_depth: 2, timestamp_ms: 1 },
        { rss_bytes: 110, queue_depth: 1, timestamp_ms: 2 },
        { rss_bytes: 110, queue_depth: 0, timestamp_ms: 3 },
      ],
    });
    expect(pass.passed).toBe(true);
    expect(pass.dropped_sample_count).toBe(1);
    expect(pass.retained_samples).toHaveLength(2);

    const orphanFail = evaluateOwnedRuntimeLifecycleV2({
      build_digest: "b1",
      env_digest: "e1",
      storage_digest: "s1",
      root_pid: 1001,
      owned_descendant_pids: [1002, 1003],
      surviving_orphan_pids: [1003],
      readiness_ok: false,
      durable_write_verified: false,
      queue_drained: false,
      restart_persistence_verified: false,
      graceful_shutdown_ok: false,
      shutdown_ms: 2000,
      max_shutdown_ms: 1000,
      max_retained_samples: 5,
      samples: [],
    });
    expect(orphanFail.passed).toBe(false);
    expect(orphanFail.orphan_detected).toBe(true);
    expect(orphanFail.failure_reasons).toHaveLength(6);
  });
});
