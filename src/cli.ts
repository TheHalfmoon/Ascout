#!/usr/bin/env node
import { allowlistedTaskEnvironmentV1, PASS_ENV_NAME } from "./assurance/containment/task-environment.js";
import { closeSync, fstatSync, openSync, readFileSync, realpathSync, existsSync, lstatSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { randomBytes } from "node:crypto";
import { fileURLToPath } from "node:url";
import { join, resolve } from "node:path";
import { runCheck, TaskSandboxRefusedError, type CheckRunOptions } from "./check.js";
import {
  prepareTaskSandboxV1 as prepareTaskSandbox,
  type PreparedTaskSandboxV1,
} from "./assurance/containment/task-sandbox.js";
import { collectDiscoveredProject } from "./discovery.js";
import { loadConfig, composeSourceState } from "./check.js";
import { classifyCommandSurfaces, type CommandSurfaceClassifyOptions } from "./discovery.js";
import {
  readRepositoryPrefix,
  readStagedChangedPaths,
  readContainedWorktreeText,
  readWorkingTreeComparison,
  refuseUnsupportedRepository,
} from "./git.js";
import { renderReceiptAgent } from "./receipt/agent.js";
import { renderReceiptJson } from "./receipt/json.js";
import {
  buildEmptyReviewScopeV1,
  buildReviewAbsenceReportV1,
  buildReviewCommandReportV1,
  buildReviewDriftReportV1,
  defaultUnavailableExecutionV1,
  renderReviewJsonV1,
  renderReviewTerminalV1,
  type ReviewChangeV1,
  type ReviewReportV1,
} from "./assurance/review/review-command.js";
import {
  buildTestCommandReportV1,
  renderTestCommandTerminalV1,
  renderTestPlanJsonV1,
  TEST_PLAN_DEFAULT_PROFILE,
} from "./assurance/test/test-plan-command.js";
import { escapeTerminalText } from "./terminal-text.js";
import { looksInsideGitWorkTreeV1 } from "./assurance/repository-presence.js";
import { ASCOUT_PACKAGE_VERSION, serveMcpV1 } from "./mcp/server.js";
import {
  AGENT_INTEGRATION_TARGETS,
  isAgentIntegrationTargetV1,
  scaffoldAgentConfigsV1,
  scaffoldCiWorkflowV1,
  scaffoldGitHooksV1,
  type AgentIntegrationTargetV1,
} from "./integrations/scaffold.js";
import { collectPrEvidenceV1 } from "./github/collect.js";
import { runPrPublishMainV1 } from "./github/publish-run.js";
import { runPrAiPublishMainV1, runPrAiReviewMainV1 } from "./github/pr-ai-review.js";
import {
  renderDeterministicReviewJsonV2,
  renderDeterministicReviewTerminalV2,
} from "./assurance/review/deterministic-review.js";
import {
  computeDoctorV1,
  computeDelegatedExportV1,
  computeDelegatedIngestV1,
  computeRemoteReviewV1,
  computeReviewV1,
  computeSecurityV1,
  computeTestPlanV1,
  redactLocalPathFromError,
  renderDoctorTerminalV1,
  type ReviewCommandOutputV2,
} from "./command-functions.js";
import { readLocalReviewConfigV1 } from "./assurance/review/local-review-provider.js";
import { runLocalReviewV1 } from "./assurance/review/local-review-run.js";
import { redactExactValues, selectedSecretValues } from "./redact.js";
import {
  buildTestNotRunReportV2,
  renderTestRunTerminalV1,
  testRunResultFromReceiptV1,
  type TestRunReportV2,
} from "./assurance/test/test-run-command.js";
import { runExtendedTestProfileEnginesV1 } from "./assurance/test/extended-runners.js";
import {
  renderSecurityAuditTerminalV1,
  runSecurityAuditV1,
} from "./assurance/security/audit-engine.js";
import { renderSecurityAuditSarifV1 } from "./assurance/security/audit-sarif.js";
import {
  configuredGitleaksPathV1,
  renderSecurityGitleaksTerminalV1,
} from "./assurance/security/security-gitleaks.js";
import { writeAtomicSafeRegularFileV1 } from "./evidence/cas-store.js";
import {
  parseEvidenceSubcommandArgsV1,
  parseReportArgsV1,
  runEvidenceCommandV1,
  runReportCommandV1,
  type EvidenceSubcommandV1,
  type ReportCommandOptionsV1,
} from "./evidence/cli-command.js";
import {
  parseBrowserCliArgsV1,
  runBrowserCommandV1,
  type BrowserCommandOptionsV1,
} from "./browser/cli-command.js";
import {
  parseRuntimeCliArgsV1,
  runRuntimeCommandV1,
  type RuntimeCommandOptionsV1,
} from "./runtime/cli-command.js";
import {
  parseVerifyCliArgsV1,
  runVerifyCommandV1,
  type VerifyCommandOptionsV1,
} from "./assurance/verify/cli-command.js";
import {
  parseReleaseCliArgsV1,
  runReleaseCommandV1,
  type ReleaseCommandOptionsV1,
} from "./quality/release-command.js";
import {
  parseServeCliArgsV1,
  runServeCommandV1,
  type ServeCommandOptionsV1,
} from "./serve/cli-command.js";
import {
  parseBenchmarkCliArgsV1,
  runBenchmarkCommandV1,
  type BenchmarkCommandOptionsV1,
} from "./benchmark/cli-command.js";
import { runCoordinatedReviewCommandV3 } from "./assurance/review/exit-reconciler-v3.js";
import {
  parseSbomCliArgsV1,
  runSbomCommandV1,
  type SbomCommandOptionsV1,
} from "./assurance/security/sbom-command.js";
import { getTestProfilePolicyV1, type TestProfile } from "./assurance/test/profile-policy.js";

const COMMANDS = ["init", "doctor", "check", "review", "test", "security", "sbom", "browser", "runtime", "verify", "release", "serve", "benchmark", "evidence", "report", "mcp", "pr-evidence", "pr-publish", "pr-ai-review", "pr-ai-publish"] as const;
const ALLOW_CHANGED_COMMAND_SURFACE = "--allow-changed-command-surface";
const CLEAN_ENV_FLAG = "--clean-env";
const SANDBOX_FLAG = "--sandbox";
const PASS_ENV_FLAG = "--pass-env";

/** Says what --clean-env is and isn't: one capability removed, and no isolation claimed. */
const CLEAN_ENV_NOTICE = "Tasks ran without inheriting your environment (--clean-env). Containment is still T0: tasks run with your full rights, can read and write files (including credential files in your home folder), reach the network, and can still read Ascout's own environment from the operating system.";

/** The allowlisted task environment when the invocation asked for one. */
function taskEnvironmentFor(invocation: CliInvocation): NodeJS.ProcessEnv | undefined {
  return invocation.cleanEnv || invocation.sandbox ? allowlistedTaskEnvironmentV1(process.env, process.platform, invocation.passEnv) : undefined;
}
const FORMAT_FLAG = "--format";
const PROFILE_FLAG = "--profile";
const PLAN_FLAG = "--plan";
const LOCAL_MODEL_FLAG = "--local-model";
const COORDINATED_V3_FLAG = "--coordinated-v3";
const EXPORT_TASK_FLAG = "--export-task";
const INGEST_FLAG = "--ingest";
const REMOTE_MODEL_FLAG = "--remote-model";
const DRY_RUN_FLAG = "--dry-run";
const OUT_FLAG = "--out";
const MAX_FILES_FLAG = "--max-files";
const SHARD_FLAG = "--shard";
const STAGED_FLAG = "--staged";
const COMMIT_FLAG = "--commit";
const BASE_FLAG = "--base";
const HEAD_FLAG = "--head";
const AGENT_FLAG = "--agent";
const HOOKS_FLAG = "--hooks";
const CI_FLAG = "--ci";
const CHECK_FORMATS = ["json", "agent"] as const;
const REVIEW_FORMATS = ["json", "terminal"] as const;
const TEST_FORMATS = ["json", "terminal"] as const;
const SECURITY_FORMATS = ["json", "terminal", "sarif"] as const;
const TEST_PROFILE_TOKENS = ["quick", "standard", "deep", "release"] as const;
const REVIEW_WRITE_FLAGS = ["--publish", "--write", "--output", "--push"] as const;
const OPERATIONAL_ERROR_EXIT_CODE = 2;

export type CliCommand = (typeof COMMANDS)[number];
export type CheckFormat = (typeof CHECK_FORMATS)[number];
export type ReviewFormat = (typeof REVIEW_FORMATS)[number];
export type TestFormat = (typeof TEST_FORMATS)[number];
export type SecurityFormat = (typeof SECURITY_FORMATS)[number];
export type TestProfileToken = (typeof TEST_PROFILE_TOKENS)[number];

type EntryDisposition = "direct" | "not_direct" | "resolution_error";

export interface CliInvocation {
  command: CliCommand;
  allowChangedCommandSurface: boolean;
  cleanEnv?: true;
  /** `check --sandbox`: every task runs inside the OS sandbox, with the allowlisted environment. */
  sandbox?: true;
  passEnv?: readonly string[];
  format?: CheckFormat | ReviewFormat | TestFormat | SecurityFormat;
  profile?: TestProfile;
  plan?: true;
  localModel?: true;
  coordinatedV3?: true;
  exportTaskPath?: string;
  ingestPath?: string;
  remoteModel?: true;
  dryRun?: true;
  staged?: true;
  commit?: string;
  base?: string;
  head?: string;
  skipTests?: true;
  bundlePath?: string;
  prHead?: string;
  evidenceSubcommand?: EvidenceSubcommandV1;
  reportOptions?: ReportCommandOptionsV1;
  browserOptions?: BrowserCommandOptionsV1;
  runtimeOptions?: RuntimeCommandOptionsV1;
  verifyOptions?: VerifyCommandOptionsV1;
  releaseOptions?: ReleaseCommandOptionsV1;
  serveOptions?: ServeCommandOptionsV1;
  benchmarkOptions?: BenchmarkCommandOptionsV1;
  sbomOptions?: SbomCommandOptionsV1;
  outPath?: string;
  maxFiles?: number;
  shard?: { readonly index: number; readonly total: number };
  initAgents?: readonly AgentIntegrationTargetV1[];
  initHooks?: true;
  initCi?: true;
}

export class CliUsageError extends Error {
  override readonly name = "CliUsageError";
}

function isCliCommand(value: string): value is CliCommand {
  return COMMANDS.includes(value as CliCommand);
}

function isCheckFormat(value: string): value is CheckFormat {
  return CHECK_FORMATS.includes(value as CheckFormat);
}

function isReviewFormat(value: string): value is ReviewFormat {
  return REVIEW_FORMATS.includes(value as ReviewFormat);
}

function isTestFormat(value: string): value is TestFormat {
  return TEST_FORMATS.includes(value as TestFormat);
}

function isSecurityFormat(value: string): value is SecurityFormat {
  return SECURITY_FORMATS.includes(value as SecurityFormat);
}

function isTestProfileToken(value: string): value is TestProfileToken {
  return TEST_PROFILE_TOKENS.includes(value as TestProfileToken);
}

function resolveTestProfileToken(value: TestProfileToken): TestProfile {
  if (value === "quick") {
    return "QUICK";
  }
  if (value === "standard") {
    return "STANDARD";
  }
  if (value === "deep") {
    return "DEEP";
  }
  return "RELEASE";
}

export function parseCliArgs(argv: readonly string[]): CliInvocation {
  const [commandToken, ...rest] = argv;

  if (commandToken === undefined) {
    throw new CliUsageError("Missing command.");
  }

  if (!isCliCommand(commandToken)) {
    throw new CliUsageError(`Unknown command: ${commandToken}`);
  }

  let allowChangedCommandSurface = false;
  let cleanEnv = false;
  let sandbox = false;
  const passEnv: string[] = [];
  let format: CheckFormat | ReviewFormat | TestFormat | SecurityFormat | undefined;
  let profile: TestProfile | undefined;
  let plan = false;
  let localModel = false;
  let coordinatedV3 = false;
  let exportTaskPath: string | undefined;
  let ingestPath: string | undefined;
  let remoteModel = false;
  let dryRun = false;
  let outPath: string | undefined;
  let maxFiles: number | undefined;
  let shard: { readonly index: number; readonly total: number } | undefined;
  let staged = false;
  let commit: string | undefined;
  let base: string | undefined;
  let head: string | undefined;
  const initAgents: AgentIntegrationTargetV1[] = [];
  let initHooks = false;
  let initCi = false;

  if (commandToken === "pr-ai-review") {
    if (rest.length !== 0) throw new CliUsageError("ascout pr-ai-review takes no arguments; it reads the workflow's environment.");
    return { command: "pr-ai-review", allowChangedCommandSurface: false };
  }
  if (commandToken === "pr-ai-publish") {
    if (rest.length !== 1 || rest[0]!.startsWith("-")) throw new CliUsageError("ascout pr-ai-publish takes one argument: the AI review artifact path.");
    return { command: "pr-ai-publish", allowChangedCommandSurface: false, bundlePath: rest[0]! };
  }
  if (commandToken === "pr-publish") {
    if (rest.length !== 1 || rest[0]!.startsWith("-")) {
      throw new CliUsageError("ascout pr-publish takes one argument: the evidence bundle path.");
    }
    return { command: "pr-publish", allowChangedCommandSurface: false, bundlePath: rest[0]! };
  }

  if (commandToken === "pr-evidence") {
    let skipTests = false;
    let prHead: string | undefined;
    let evidenceCleanEnv = false;
    const evidencePassEnv: string[] = [];
    for (let index = 0; index < rest.length; index += 1) {
      const token = rest[index]!;
      if (token === "--skip-tests" && !skipTests) {
        skipTests = true;
      } else if (token === "--pr-head" && prHead === undefined && /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/u.test(rest[index + 1] ?? "")) {
        prHead = rest[index + 1]!;
        index += 1;
      } else if (token === CLEAN_ENV_FLAG && !evidenceCleanEnv) {
        evidenceCleanEnv = true;
      } else if (token === PASS_ENV_FLAG && PASS_ENV_NAME.test(rest[index + 1] ?? "")) {
        evidencePassEnv.push(rest[index + 1]!);
        index += 1;
      } else {
        throw new CliUsageError(`ascout pr-evidence accepts --skip-tests, --pr-head <sha> (a lowercase 40- or 64-hex commit ID), and ${CLEAN_ENV_FLAG} [${PASS_ENV_FLAG} NAME]...`);
      }
    }
    if (evidencePassEnv.length > 0 && !evidenceCleanEnv) throw new CliUsageError(`${PASS_ENV_FLAG} is valid only with ${CLEAN_ENV_FLAG}.`);
    return {
      command: "pr-evidence",
      allowChangedCommandSurface: false,
      ...(skipTests ? { skipTests: true as const } : {}),
      ...(prHead === undefined ? {} : { prHead }),
      ...(evidenceCleanEnv ? { cleanEnv: true as const } : {}),
      ...(evidencePassEnv.length > 0 ? { passEnv: evidencePassEnv } : {}),
    };
  }

  if (commandToken === "evidence") {
    try {
      return {
        command: "evidence",
        allowChangedCommandSurface: false,
        evidenceSubcommand: parseEvidenceSubcommandArgsV1(rest),
      };
    } catch (error) {
      throw new CliUsageError((error as Error).message);
    }
  }
  if (commandToken === "report") {
    try {
      return {
        command: "report",
        allowChangedCommandSurface: false,
        reportOptions: parseReportArgsV1(rest),
      };
    } catch (error) {
      throw new CliUsageError((error as Error).message);
    }
  }
  if (commandToken === "sbom") {
    try {
      return {
        command: "sbom",
        allowChangedCommandSurface: false,
        sbomOptions: parseSbomCliArgsV1(rest),
      };
    } catch (error) {
      throw new CliUsageError((error as Error).message);
    }
  }
  if (commandToken === "browser") {
    try {
      return {
        command: "browser",
        allowChangedCommandSurface: false,
        browserOptions: parseBrowserCliArgsV1(rest),
      };
    } catch (error) {
      throw new CliUsageError((error as Error).message);
    }
  }
  if (commandToken === "runtime") {
    try {
      return {
        command: "runtime",
        allowChangedCommandSurface: false,
        runtimeOptions: parseRuntimeCliArgsV1(rest),
      };
    } catch (error) {
      throw new CliUsageError((error as Error).message);
    }
  }
  if (commandToken === "verify") {
    try {
      return {
        command: "verify",
        allowChangedCommandSurface: false,
        verifyOptions: parseVerifyCliArgsV1(rest),
      };
    } catch (error) {
      throw new CliUsageError((error as Error).message);
    }
  }
  if (commandToken === "release") {
    try {
      return {
        command: "release",
        allowChangedCommandSurface: false,
        releaseOptions: parseReleaseCliArgsV1(rest),
      };
    } catch (error) {
      throw new CliUsageError((error as Error).message);
    }
  }
  if (commandToken === "serve") {
    try {
      return {
        command: "serve",
        allowChangedCommandSurface: false,
        serveOptions: parseServeCliArgsV1(rest),
      };
    } catch (error) {
      throw new CliUsageError((error as Error).message);
    }
  }
  if (commandToken === "benchmark") {
    try {
      return {
        command: "benchmark",
        allowChangedCommandSurface: false,
        benchmarkOptions: parseBenchmarkCliArgsV1(rest),
      };
    } catch (error) {
      throw new CliUsageError((error as Error).message);
    }
  }

  if (commandToken === "mcp" && rest.length > 0) {
    // The scope of an MCP server is fixed by whoever launches it, and a repository's own MCP
    // config can launch it, so it accepts no options at all (E8 design, "who launches the server").
    throw new CliUsageError("ascout mcp takes no options.");
  }

  for (let index = 0; index < rest.length; index += 1) {
    const token = rest[index]!;

    if ((REVIEW_WRITE_FLAGS as readonly string[]).includes(token)) {
      if (commandToken === "review") {
        throw new CliUsageError(
          `${token} is refused: ascout review is read-only and has no write or publication authority.`,
        );
      }
    }

    if (token === ALLOW_CHANGED_COMMAND_SURFACE) {
      if (commandToken !== "check") {
        throw new CliUsageError(
          `${ALLOW_CHANGED_COMMAND_SURFACE} is valid only with the check command.`,
        );
      }
      if (allowChangedCommandSurface) {
        throw new CliUsageError(`${ALLOW_CHANGED_COMMAND_SURFACE} may be supplied only once.`);
      }
      allowChangedCommandSurface = true;
      continue;
    }

    if (token === SANDBOX_FLAG) {
      if (commandToken !== "check" && commandToken !== "test") throw new CliUsageError(`${SANDBOX_FLAG} is valid only with the check and test commands.`);
      if (sandbox) throw new CliUsageError(`${SANDBOX_FLAG} may be supplied only once.`);
      sandbox = true;
      continue;
    }

    if (token === CLEAN_ENV_FLAG || token === PASS_ENV_FLAG) {
      if (commandToken !== "check" && commandToken !== "test") throw new CliUsageError(`${token} is valid only with the check, test, and pr-evidence commands.`);
      if (token === CLEAN_ENV_FLAG) {
        if (cleanEnv) throw new CliUsageError(`${CLEAN_ENV_FLAG} may be supplied only once.`);
        cleanEnv = true;
        continue;
      }
      const name = rest[index + 1];
      if (name === undefined || !PASS_ENV_NAME.test(name)) throw new CliUsageError(`${PASS_ENV_FLAG} requires an environment variable name.`);
      passEnv.push(name);
      index += 1;
      continue;
    }

    if (token === FORMAT_FLAG) {
      if (commandToken !== "check" && commandToken !== "review" && commandToken !== "test" && commandToken !== "security" && commandToken !== "doctor") {
        throw new CliUsageError(`${FORMAT_FLAG} is valid only with the check, doctor, review, test, or security command.`);
      }
      if (format !== undefined) {
        throw new CliUsageError(`${FORMAT_FLAG} may be supplied only once.`);
      }
      const value = rest[index + 1];
      if (commandToken === "check") {
        if (value === undefined) {
          throw new CliUsageError(`${FORMAT_FLAG} requires one of: ${CHECK_FORMATS.join("|")}.`);
        }
        if (!isCheckFormat(value)) {
          throw new CliUsageError(
            `Unsupported check format: ${value}. Expected one of: ${CHECK_FORMATS.join("|")}.`,
          );
        }
        format = value;
        index += 1;
        continue;
      }
      if (value === undefined) {
        const allowed = commandToken === "security" ? SECURITY_FORMATS : REVIEW_FORMATS;
        throw new CliUsageError(`${FORMAT_FLAG} requires one of: ${allowed.join("|")}.`);
      }
      if (commandToken === "doctor") {
        if (!isReviewFormat(value)) {
          throw new CliUsageError(
            `Unsupported doctor format: ${value}. Expected one of: ${REVIEW_FORMATS.join("|")}.`,
          );
        }
        format = value;
        index += 1;
        continue;
      }
      if (commandToken === "security") {
        if (!isSecurityFormat(value)) {
          throw new CliUsageError(
            `Unsupported security format: ${value}. Expected one of: ${SECURITY_FORMATS.join("|")}.`,
          );
        }
        format = value;
        index += 1;
        continue;
      }
      if (commandToken === "test") {
        if (!isTestFormat(value)) {
          throw new CliUsageError(
            `Unsupported test format: ${value}. Expected one of: ${TEST_FORMATS.join("|")}.`,
          );
        }
        format = value;
        index += 1;
        continue;
      }
      if (!isReviewFormat(value)) {
        throw new CliUsageError(
          `Unsupported review format: ${value}. Expected one of: ${REVIEW_FORMATS.join("|")}.`,
        );
      }
      format = value;
      index += 1;
      continue;
    }

    if (token === PROFILE_FLAG) {
      if (commandToken !== "test") {
        throw new CliUsageError(`${PROFILE_FLAG} is valid only with the test command.`);
      }
      if (profile !== undefined) {
        throw new CliUsageError(`${PROFILE_FLAG} may be supplied only once.`);
      }
      const value = rest[index + 1];
      if (value === undefined) {
        throw new CliUsageError(`${PROFILE_FLAG} requires one of: ${TEST_PROFILE_TOKENS.join("|")}.`);
      }
      if (!isTestProfileToken(value)) {
        throw new CliUsageError(
          `Unsupported test profile: ${value}. Expected one of: ${TEST_PROFILE_TOKENS.join("|")}.`,
        );
      }
      profile = resolveTestProfileToken(value);
      index += 1;
      continue;
    }

    if (token === LOCAL_MODEL_FLAG) {
      if (commandToken !== "review") {
        throw new CliUsageError(`${LOCAL_MODEL_FLAG} is valid only with the review command.`);
      }
      if (localModel) {
        throw new CliUsageError(`${LOCAL_MODEL_FLAG} may be supplied only once.`);
      }
      localModel = true;
      continue;
    }

    if (token === COORDINATED_V3_FLAG) {
      if (commandToken !== "review") {
        throw new CliUsageError(`${COORDINATED_V3_FLAG} is valid only with the review command.`);
      }
      if (coordinatedV3) {
        throw new CliUsageError(`${COORDINATED_V3_FLAG} may be supplied only once.`);
      }
      coordinatedV3 = true;
      continue;
    }

    if (token === REMOTE_MODEL_FLAG || token === DRY_RUN_FLAG) {
      if (commandToken !== "review") {
        throw new CliUsageError(`${token} is valid only with the review command.`);
      }
      if (token === REMOTE_MODEL_FLAG) {
        if (remoteModel) throw new CliUsageError(`${REMOTE_MODEL_FLAG} may be supplied only once.`);
        remoteModel = true;
      } else {
        if (dryRun) throw new CliUsageError(`${DRY_RUN_FLAG} may be supplied only once.`);
        dryRun = true;
      }
      continue;
    }

    if (token === EXPORT_TASK_FLAG || token === INGEST_FLAG) {
      if (commandToken !== "review") {
        throw new CliUsageError(`${token} is valid only with the review command.`);
      }
      const value = rest[index + 1];
      if (value === undefined || value === "" || value.startsWith("--")) {
        throw new CliUsageError(`${token} needs a file path.`);
      }
      if (token === EXPORT_TASK_FLAG) {
        if (exportTaskPath !== undefined) throw new CliUsageError(`${EXPORT_TASK_FLAG} may be supplied only once.`);
        exportTaskPath = value;
      } else {
        if (ingestPath !== undefined) throw new CliUsageError(`${INGEST_FLAG} may be supplied only once.`);
        ingestPath = value;
      }
      index += 1;
      continue;
    }

    if (token === STAGED_FLAG) {
      if (commandToken !== "review") {
        throw new CliUsageError(`${STAGED_FLAG} is valid only with the review command.`);
      }
      if (staged) throw new CliUsageError(`${STAGED_FLAG} may be supplied only once.`);
      staged = true;
      continue;
    }

    if (token === COMMIT_FLAG || token === BASE_FLAG || token === HEAD_FLAG) {
      if (commandToken !== "review") {
        throw new CliUsageError(`${token} is valid only with the review command.`);
      }
      const value = rest[index + 1];
      if (value === undefined || value === "" || value.startsWith("-")) {
        throw new CliUsageError(`${token} requires a Git ref.`);
      }
      if (token === COMMIT_FLAG) {
        if (commit !== undefined) throw new CliUsageError(`${COMMIT_FLAG} may be supplied only once.`);
        commit = value;
      } else if (token === BASE_FLAG) {
        if (base !== undefined) throw new CliUsageError(`${BASE_FLAG} may be supplied only once.`);
        base = value;
      } else {
        if (head !== undefined) throw new CliUsageError(`${HEAD_FLAG} may be supplied only once.`);
        head = value;
      }
      index += 1;
      continue;
    }

    if (token === PLAN_FLAG) {
      if (commandToken !== "test") {
        throw new CliUsageError(`${PLAN_FLAG} is valid only with the test command.`);
      }
      if (plan) {
        throw new CliUsageError(`${PLAN_FLAG} may be supplied only once.`);
      }
      plan = true;
      continue;
    }

    if (token === OUT_FLAG) {
      if (commandToken !== "security") {
        throw new CliUsageError(`${OUT_FLAG} is valid only with the security command.`);
      }
      if (outPath !== undefined) {
        throw new CliUsageError(`${OUT_FLAG} may be supplied only once.`);
      }
      const value = rest[index + 1];
      if (value === undefined || value === "" || value.startsWith("--")) {
        throw new CliUsageError(`${OUT_FLAG} needs a file path.`);
      }
      outPath = value;
      index += 1;
      continue;
    }

    if (token === MAX_FILES_FLAG) {
      if (commandToken !== "security") throw new CliUsageError(`${MAX_FILES_FLAG} is valid only with the security command.`);
      if (maxFiles !== undefined) throw new CliUsageError(`${MAX_FILES_FLAG} may be supplied only once.`);
      const raw = rest[index + 1] ?? "";
      const parsed = /^\d+$/u.test(raw) ? Number(raw) : 0;
      if (!Number.isSafeInteger(parsed) || parsed < 1) {
        throw new CliUsageError(`${MAX_FILES_FLAG} requires a positive integer.`);
      }
      maxFiles = parsed;
      index += 1;
      continue;
    }

    if (token === SHARD_FLAG) {
      if (commandToken !== "security") throw new CliUsageError(`${SHARD_FLAG} is valid only with the security command.`);
      if (shard !== undefined) throw new CliUsageError(`${SHARD_FLAG} may be supplied only once.`);
      const raw = rest[index + 1] ?? "";
      const m = /^(\d+)\/(\d+)$/u.exec(raw);
      const idx = m === null ? 0 : Number(m[1]);
      const total = m === null ? 0 : Number(m[2]);
      if (!Number.isSafeInteger(idx) || !Number.isSafeInteger(total) || total < 1 || idx < 1 || idx > total) {
        throw new CliUsageError(`${SHARD_FLAG} requires <index>/<total> with 1 <= index <= total.`);
      }
      shard = { index: idx, total };
      index += 1;
      continue;
    }

    if (token === AGENT_FLAG) {
      if (commandToken !== "init") throw new CliUsageError(`${AGENT_FLAG} is valid only with the init command.`);
      const raw = rest[index + 1] ?? "";
      if (raw === "all") {
        initAgents.push(...AGENT_INTEGRATION_TARGETS);
      } else if (isAgentIntegrationTargetV1(raw)) {
        initAgents.push(raw);
      } else {
        throw new CliUsageError(`${AGENT_FLAG} requires one of: ${AGENT_INTEGRATION_TARGETS.join(", ")}, all.`);
      }
      index += 1;
      continue;
    }

    if (token === HOOKS_FLAG) {
      if (commandToken !== "init") throw new CliUsageError(`${HOOKS_FLAG} is valid only with the init command.`);
      if (initHooks) throw new CliUsageError(`${HOOKS_FLAG} may be supplied only once.`);
      initHooks = true;
      continue;
    }

    if (token === CI_FLAG) {
      if (commandToken !== "init") throw new CliUsageError(`${CI_FLAG} is valid only with the init command.`);
      if (initCi) throw new CliUsageError(`${CI_FLAG} may be supplied only once.`);
      initCi = true;
      continue;
    }

    throw new CliUsageError(`Unknown argument for ${commandToken}: ${token}`);
  }

  if ([localModel, remoteModel, exportTaskPath !== undefined, ingestPath !== undefined].filter(Boolean).length > 1) {
    throw new CliUsageError(`${LOCAL_MODEL_FLAG}, ${REMOTE_MODEL_FLAG}, ${EXPORT_TASK_FLAG}, and ${INGEST_FLAG} can't be combined.`);
  }
  if ([staged, commit !== undefined, base !== undefined].filter(Boolean).length > 1) {
    throw new CliUsageError(`${STAGED_FLAG}, ${COMMIT_FLAG}, and ${BASE_FLAG} can't be combined.`);
  }
  if (head !== undefined && base === undefined) {
    throw new CliUsageError(`${HEAD_FLAG} is valid only with ${BASE_FLAG}.`);
  }
  const hasExplicitScope = staged || commit !== undefined || base !== undefined;
  const hasAltReviewMode = remoteModel || exportTaskPath !== undefined || ingestPath !== undefined;
  if (hasExplicitScope && (hasAltReviewMode || localModel)) {
    throw new CliUsageError(`${STAGED_FLAG}, ${COMMIT_FLAG}, and ${BASE_FLAG} apply to deterministic review only and can't be combined with model or delegated review flags.`);
  }
  if (coordinatedV3 && (hasAltReviewMode || localModel)) {
    throw new CliUsageError(`${COORDINATED_V3_FLAG} cannot be combined with remote or delegated review flags.`);
  }
  if (dryRun && !remoteModel) {
    throw new CliUsageError(`${DRY_RUN_FLAG} is valid only with ${REMOTE_MODEL_FLAG}.`);
  }
  if (plan && sandbox) {
    throw new CliUsageError(`${SANDBOX_FLAG} cannot be combined with ${PLAN_FLAG}.`);
  }
  if (passEnv.length > 0 && !cleanEnv && !sandbox) {
    throw new CliUsageError(`${PASS_ENV_FLAG} is valid only with ${CLEAN_ENV_FLAG} or ${SANDBOX_FLAG}.`);
  }

  return {
    command: commandToken,
    allowChangedCommandSurface,
    ...(cleanEnv ? { cleanEnv: true as const } : {}),
    ...(sandbox ? { sandbox: true as const } : {}),
    ...(passEnv.length > 0 ? { passEnv } : {}),
    ...(format === undefined ? {} : { format }),
    ...(profile === undefined ? {} : { profile }),
    ...(plan ? { plan: true as const } : {}),
    ...(localModel ? { localModel: true as const } : {}),
    ...(coordinatedV3 ? { coordinatedV3: true as const } : {}),
    ...(exportTaskPath === undefined ? {} : { exportTaskPath }),
    ...(ingestPath === undefined ? {} : { ingestPath }),
    ...(remoteModel ? { remoteModel: true as const } : {}),
    ...(dryRun ? { dryRun: true as const } : {}),
    ...(outPath === undefined ? {} : { outPath }),
    ...(maxFiles === undefined ? {} : { maxFiles }),
    ...(shard === undefined ? {} : { shard }),
    ...(staged ? { staged: true as const } : {}),
    ...(commit === undefined ? {} : { commit }),
    ...(base === undefined ? {} : { base }),
    ...(head === undefined ? {} : { head }),
    ...(initAgents.length > 0 ? { initAgents: [...new Set(initAgents)] } : {}),
    ...(initHooks ? { initHooks: true as const } : {}),
    ...(initCi ? { initCi: true as const } : {}),
  };
}

export function usageText(): string {
  return [
    "Usage:",
    `  ascout init [${AGENT_FLAG} <target|all>] [${HOOKS_FLAG}] [${CI_FLAG}]`,
    `  ascout doctor [${FORMAT_FLAG} json|terminal]`,
    `  ascout check [${ALLOW_CHANGED_COMMAND_SURFACE}] [${CLEAN_ENV_FLAG} | ${SANDBOX_FLAG}] [${PASS_ENV_FLAG} NAME]... [${FORMAT_FLAG} json|agent]`,
    `  ascout review [${STAGED_FLAG} | ${COMMIT_FLAG} <ref> | ${BASE_FLAG} <ref> [${HEAD_FLAG} <ref>] | ${LOCAL_MODEL_FLAG} | ${REMOTE_MODEL_FLAG} [${DRY_RUN_FLAG}] | ${EXPORT_TASK_FLAG} <path> | ${INGEST_FLAG} <findings.json>] [${COORDINATED_V3_FLAG}] [${FORMAT_FLAG} json|terminal]`,
    `  ascout test [${PLAN_FLAG}] [${PROFILE_FLAG} quick|standard|deep|release] [${CLEAN_ENV_FLAG} | ${SANDBOX_FLAG}] [${PASS_ENV_FLAG} NAME]... [${FORMAT_FLAG} json|terminal]`,
    "  ascout pr-evidence [--skip-tests] [--pr-head <sha>] [--clean-env [--pass-env NAME]...]",
    "  ascout pr-publish <bundle>",
    "  ascout pr-ai-review",
    "  ascout pr-ai-publish <artifact>",
    `  ascout security [${FORMAT_FLAG} json|terminal|sarif] [${OUT_FLAG} <path>] [${MAX_FILES_FLAG} <n>] [${SHARD_FLAG} <i/n>]`,
    `  ascout sbom [${FORMAT_FLAG} cyclonedx|json] [${OUT_FLAG} <path>]`,
    `  ascout browser [--config <path>] [--url <origin>] [--allow-remote-origin] [--record] [${FORMAT_FLAG} json|terminal]`,
    `  ascout runtime [--config <path>] [${ALLOW_CHANGED_COMMAND_SURFACE}] [${CLEAN_ENV_FLAG}] [${PASS_ENV_FLAG} NAME]... [--record] [${FORMAT_FLAG} json|terminal]`,
    `  ascout verify --claims <path> [--record] [${FORMAT_FLAG} json|terminal]`,
    `  ascout release [--require <domain>]... [--record] [${FORMAT_FLAG} json|terminal]`,
    "  ascout serve [--host 127.0.0.1] [--port <port>] [--allow-exec]",
    `  ascout benchmark [--suite v05|v06] [--out <path>] [--record] [--format terminal|json|markdown]`,
    `  ascout evidence <list|show|verify|diff|export|import|prune|recover|record|attest|migrate> [options]`,
    `  ascout report [--id <id>] [${FORMAT_FLAG} terminal|json|markdown] [--out <path>]`,
    "  ascout mcp",
    "  ascout --help | --version",
  ].join("\n");
}

export { redactLocalPathFromError };

function describeOperationalError(error: unknown): string {
  try {
    return redactLocalPathFromError(error, process.cwd());
  } catch {
    return "ascout: operational error; details withheld because the working directory is unavailable.";
  }
}

function reportOperationalError(message: string): void {
  try {
    console.error(message);
  } catch {
    // Nothing further can be reported; the exit code still carries the error.
  }
}

/** Writes a CLI report file atomically (0o600 temp file + fsync + rename) without following symlinks or overwriting non-regular targets. */
export { writeAtomicSafeRegularFileV1 as writeSafeCliOutputFileV1 };

/** Throws unless `path` is absent or a regular file, so init never writes through a link. */
function requireAbsentOrRegularFile(path: string, name: string): void {
  let stats;
  try {
    stats = lstatSync(path);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return;
    throw error;
  }
  if (!stats.isFile()) throw new Error(`${name} is not a regular file; init does not write through links`);
}

/**
 * Reads .gitignore through a descriptor and accepts it only if the opened file is the same regular
 * file the link check saw, so a link swapped in between can't make init copy outside content into
 * the repository. An absent file reads as empty.
 */
function readCheckedGitignore(path: string): string {
  let before;
  try {
    // BigInt stats: Windows file IDs exceed 2^53, so number inodes could compare equal for two files.
    before = lstatSync(path, { bigint: true });
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return "";
    throw error;
  }
  const descriptor = openSync(path, "r");
  try {
    const opened = fstatSync(descriptor, { bigint: true });
    if (!before.isFile() || !opened.isFile() || opened.dev !== before.dev || opened.ino !== before.ino) {
      throw new Error(".gitignore changed while init was reading it; init does not write through links");
    }
    return readFileSync(descriptor, "utf8");
  } finally {
    closeSync(descriptor);
  }
}

async function runInit(options?: {
  readonly agents?: readonly AgentIntegrationTargetV1[];
  readonly hooks?: boolean;
  readonly ci?: boolean;
}): Promise<number> {
  try {
    const root = process.cwd();
    // Inside a .git directory Git reports an empty prefix, so the check below would let init write
    // its files into Git's own storage.
    if (resolve(root).split(/[\\/]/u).some((segment) => segment.toLowerCase() === ".git")) {
      throw new Error("this folder is inside a .git directory; run ascout init at the repository root");
    }
    // check reads the config only at the repository root, so a config written in a subdirectory
    // would be silently ignored. Outside any repository, init is still allowed (before git init).
    const prefix = looksInsideGitWorkTreeV1(root) ? readRepositoryPrefix(root) : "";
    if (prefix !== "") {
      // Name the folder by its place in the repository, never by an absolute local path. The
      // enclosing repository may be a home folder under version control, so offer git init too.
      throw new Error(
        `this folder is ${JSON.stringify(prefix.replace(/\/$/u, ""))} inside a Git repository, and check reads a config only at a repository root. Run ascout init at that repository's root, or, if this folder is its own project, run git init here first.`,
      );
    }

    const configPath = join(root, "ascout.config.json");
    requireAbsentOrRegularFile(configPath, "ascout.config.json");
    const configCreated = !existsSync(configPath);
    if (configCreated) {
      // "wx" fails on anything already there, including a link created since the check.
      writeFileSync(configPath, JSON.stringify({ version: 1 }, null, 2), { flag: "wx" });
    }

    const gitignorePath = join(root, ".gitignore");
    requireAbsentOrRegularFile(gitignorePath, ".gitignore");
    const gitignoreEntry = ".ascout/";
    const gitignoreContent = readCheckedGitignore(gitignorePath);
    const lines = gitignoreContent.split(/\r?\n/);
    const ignoreAdded = !lines.some((line) => line.trim() === gitignoreEntry);
    if (ignoreAdded) {
      const newContent = gitignoreContent.endsWith("\n")
        ? gitignoreContent + gitignoreEntry
        : gitignoreContent
        ? gitignoreContent + "\n" + gitignoreEntry
        : gitignoreEntry;
      // Write a new file and rename it into place: a rename replaces whatever is at the path,
      // including a link swapped in since the check, instead of writing through it.
      const temporaryPath = join(root, `.gitignore.ascout-${randomBytes(6).toString("hex")}`);
      writeFileSync(temporaryPath, newContent, { flag: "wx" });
      try {
        renameSync(temporaryPath, gitignorePath);
      } catch (error) {
        rmSync(temporaryPath, { force: true });
        throw error;
      }
    }

    console.error(`ascout init: ${configCreated ? "created" : "kept the existing"} ascout.config.json; ${ignoreAdded ? "added .ascout/ to" : ".ascout/ was already in"} .gitignore.`);
    if (options?.agents !== undefined && options.agents.length > 0) {
      const agentResults = scaffoldAgentConfigsV1(root, options.agents);
      console.error(`ascout init: agents ${agentResults.map((r) => `${r.target}:${r.status}(${r.path})`).join(", ")}.`);
    }
    if (options?.hooks === true) {
      const hooksResult = scaffoldGitHooksV1(root);
      console.error(
        `ascout init: hooks ${hooksResult.files.map((r) => `${r.path}:${r.status}`).join(", ")}; enable with \`${hooksResult.activation_command}\`.`,
      );
    }
    if (options?.ci === true) {
      const ciResult = scaffoldCiWorkflowV1(root);
      console.error(`ascout init: ci ${ciResult.path}:${ciResult.status}.`);
    }
    return 0;
  } catch (error) {
    reportOperationalError(`ascout init failed: ${describeOperationalError(error)}`);
    return OPERATIONAL_ERROR_EXIT_CODE;
  }
}
function writeReviewReport(report: ReviewCommandOutputV2, format: ReviewFormat): void {
  if (report.kind === "deterministic_review") {
    if (format === "json") {
      process.stdout.write(renderDeterministicReviewJsonV2(report));
    } else {
      console.error(renderDeterministicReviewTerminalV2(report));
    }
    return;
  }
  if (format === "json") {
    process.stdout.write(renderReviewJsonV1(report));
  } else {
    console.error(renderReviewTerminalV1(report));
  }
}

export async function runReview(
  repositoryRoot: string,
  format: ReviewFormat | undefined,
  localModel = false,
  /** Tests only: where review-provider.json lives. The CLI itself never passes it. */
  testConfigHome?: string,
  scopeOptions?: {
    readonly staged?: boolean;
    readonly commit?: string;
    readonly base?: string;
    readonly head?: string;
  },
): Promise<number> {
  const result = await computeReviewV1(repositoryRoot, {
    localModel,
    ...(testConfigHome === undefined ? {} : { configHome: testConfigHome }),
    ...(scopeOptions?.staged === true ? { staged: true } : {}),
    ...(scopeOptions?.commit === undefined ? {} : { commit: scopeOptions.commit }),
    ...(scopeOptions?.base === undefined ? {} : { base: scopeOptions.base }),
    ...(scopeOptions?.head === undefined ? {} : { head: scopeOptions.head }),
  });
  if (result.kind === "error") {
    reportOperationalError(result.message);
    return result.exit_code;
  }
  writeReviewReport(result.report, format ?? "terminal");
  return result.exit_code;
}

/** `ascout review --export-task <path>` (E10d): writes the task for the operator's own agent. */
export function runDelegatedExport(repositoryRoot: string, path: string, format: ReviewFormat | undefined): number {
  const result = computeDelegatedExportV1(repositoryRoot, path);
  if (result.kind === "error") {
    reportOperationalError(`ascout review --export-task failed: ${result.message}`);
    return result.exit_code;
  }
  if (result.report.kind === "drift") {
    writeReviewReport(result.report, format ?? "terminal");
  } else if (format === "json") {
    process.stdout.write(`${JSON.stringify(result.report, null, 2)}\n`);
  } else {
    const lines = [`=== Ascout review task (${result.report.outcome}) ===`, result.report.reason_text];
    if (result.report.task_sha256 !== null) lines.push(`task_sha256: ${result.report.task_sha256}`, `files: ${result.report.reviewed_files.length}`);
    console.error(lines.join("\n"));
  }
  return result.exit_code;
}

/** `ascout review --remote-model [--dry-run]` (E10c): an operator-paid remote model, off by default. */
export async function runRemoteReview(repositoryRoot: string, dryRun: boolean, format: ReviewFormat | undefined, testConfigHome?: string): Promise<number> {
  const result = await withRunCancellation((signal) => computeRemoteReviewV1(repositoryRoot, { dryRun, signal, ...(testConfigHome === undefined ? {} : { configHome: testConfigHome }) }));
  if (result.kind === "error") {
    reportOperationalError(result.message);
    return result.exit_code;
  }
  const value = result.report as { kind?: string };
  if (value.kind === "remote_review_dry_run") {
    if (format === "json") {
      process.stdout.write(`${JSON.stringify(value, null, 2)}\n`);
    } else {
      const dry = value as unknown as { reason_text: string; disclosure: Record<string, unknown>; payload: string };
      console.error([`=== Ascout remote review (DRY RUN) ===`, dry.reason_text, ...Object.entries(dry.disclosure).map(([key, entry]) => `${key}: ${String(entry)}`), "--- payload ---", escapeTerminalText(dry.payload)].join("\n"));
    }
    return result.exit_code;
  }
  writeReviewReport(result.report as Parameters<typeof writeReviewReport>[0], format ?? "terminal");
  return result.exit_code;
}

/** `ascout review --ingest <findings.json>` (E10d): checks the agent's findings against the current task. */
export function runDelegatedIngest(repositoryRoot: string, path: string, format: ReviewFormat | undefined): number {
  const result = computeDelegatedIngestV1(repositoryRoot, path);
  if (result.kind === "error") {
    reportOperationalError(result.message);
    return result.exit_code;
  }
  writeReviewReport(result.report, format ?? "terminal");
  return result.exit_code;
}

async function runTest(
  profile: TestProfile,
  planOnly: boolean,
  format: TestFormat | undefined,
  taskEnvironment: NodeJS.ProcessEnv | undefined,
  useSandbox: boolean,
  passEnv?: readonly string[],
): Promise<number> {
  if (planOnly) {
    const result = computeTestPlanV1(profile);
    if (result.kind === "error") return result.exit_code;
    if (format === "json") {
      process.stdout.write(renderTestPlanJsonV1(result.report));
    } else {
      console.error(renderTestCommandTerminalV1(result.report));
    }
    return result.exit_code;
  }

  const writeReport = (report: TestRunReportV2, checkSummary: string | null): number => {
    if (format === "json") {
      process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
    } else {
      console.error(renderTestRunTerminalV1(report, checkSummary));
    }
    return report.exit_code;
  };
  // Outside a repository, or without a working directory, nothing is bound to test (A07). A Git
  // failure inside a repository is an error instead, and the catch in runCli makes it exit 2.
  let root: string;
  try {
    root = process.cwd();
  } catch {
    return writeReport(buildTestNotRunReportV2(profile, "NO_REPOSITORY"), null);
  }
  if (!looksInsideGitWorkTreeV1(root)) {
    return writeReport(buildTestNotRunReportV2(profile, "NO_REPOSITORY"), null);
  }
  readRepositoryPrefix(root);
  refuseUnsupportedRepository(root);
  const policy = getTestProfilePolicyV1(profile);
  const budgetMs = Number(policy.budgets.max_wall_time_ms);
  const startedAtMs = Date.now();
  return await withRunCancellation(async (signal) => {
    const sandboxed = await runWithOptionalTaskSandbox(
      useSandbox,
      "test",
      root,
      (prepareTaskSandbox) => runCheck(root, {
        signal,
        budgetMs,
        ...buildCheckContainmentOptions(taskEnvironment, prepareTaskSandbox),
      }),
      undefined,
      passEnv,
    );
    if (!sandboxed.ok) return OPERATIONAL_ERROR_EXIT_CODE;
    logTaskContainmentNotice(sandboxed.notice, taskEnvironment !== undefined);
    const outcome = sandboxed.value;
    const extended = await runExtendedTestProfileEnginesV1(root, profile, outcome.receipt, {
      budgetMs,
      startedAtMs,
      useSandbox,
      ...(taskEnvironment === undefined ? {} : { taskEnvironment }),
      signal,
    });
    const result = testRunResultFromReceiptV1(profile, outcome.receipt, {
      ...(extended === undefined ? {} : { extended }),
      wallTimeElapsedMs: Date.now() - startedAtMs,
    });
    if (result.kind === "error") {
      // Exit 2 keeps stdout empty (A07); the check receipt stays in its run directory.
      reportOperationalError(result.message);
      return OPERATIONAL_ERROR_EXIT_CODE;
    }
    return writeReport(result.report, outcome.terminalSummary);
  });
}

export async function runWithOptionalTaskSandbox<T>(
  useSandbox: boolean,
  commandLabel: "check" | "test",
  _root: string,
  run: (prepareTaskSandbox: CheckRunOptions["prepareTaskSandbox"]) => Promise<T>,
  prepare: (
    workspace: string,
    deps?: undefined,
    options?: { readonly passEnv?: readonly string[] },
  ) => Promise<{ sandbox: PreparedTaskSandboxV1 } | { refused: string }> = prepareTaskSandbox,
  passEnv?: readonly string[],
): Promise<{ readonly ok: true; readonly value: T; readonly notice: string | null } | { readonly ok: false }> {
  let notice: string | null = null;
  const lockedPrepare: CheckRunOptions["prepareTaskSandbox"] = useSandbox
    ? async (canonicalRoot: string) => {
        const prepared = passEnv === undefined
          ? await prepare(canonicalRoot)
          : await prepare(canonicalRoot, undefined, { passEnv });
        if ("refused" in prepared) return prepared;
        notice = prepared.sandbox.notice;
        return prepared;
      }
    : undefined;
  try {
    const value = await run(lockedPrepare);
    return { ok: true, value, notice };
  } catch (error) {
    if (error instanceof TaskSandboxRefusedError) {
      console.error(`ascout ${commandLabel} ${SANDBOX_FLAG} refused: ${error.message}. Nothing ran: Ascout never falls back to running tasks outside the sandbox.`);
      return { ok: false };
    }
    throw error;
  }
}

export function buildCheckContainmentOptions(
  taskEnvironment: ReturnType<typeof allowlistedTaskEnvironmentV1> | undefined,
  prepareTaskSandbox: CheckRunOptions["prepareTaskSandbox"] | undefined,
): {
  readonly taskEnvironment?: ReturnType<typeof allowlistedTaskEnvironmentV1>;
  readonly prepareTaskSandbox?: NonNullable<CheckRunOptions["prepareTaskSandbox"]>;
} {
  return {
    ...(taskEnvironment === undefined ? {} : { taskEnvironment }),
    ...(prepareTaskSandbox === undefined ? {} : { prepareTaskSandbox }),
  };
}

export function logTaskContainmentNotice(sandboxNotice: string | null, cleanEnvActive: boolean): void {
  if (sandboxNotice !== null) console.error(sandboxNotice);
  else if (cleanEnvActive) console.error(CLEAN_ENV_NOTICE);
}

const CANCEL_SIGNALS = ["SIGINT", "SIGTERM", "SIGHUP"] as const;

/**
 * Runs check with its own cancellation. The first SIGINT, SIGTERM, or SIGHUP stops the running
 * task's process tree and skips the rest, so the receipt still records the run; a second exits at
 * once. Without this, Ctrl-C ended Ascout and left the task tree running with no timeout.
 */
export async function withRunCancellation<T>(run: (signal: AbortSignal) => Promise<T>): Promise<T> {
  const controller = new AbortController();
  const onSignal = (): void => {
    if (controller.signal.aborted) process.exit(OPERATIONAL_ERROR_EXIT_CODE);
    reportOperationalError("ascout: cancelling; stopping the running task. Signal again to exit at once.");
    controller.abort();
  };
  for (const name of CANCEL_SIGNALS) process.on(name, onSignal);
  try {
    return await run(controller.signal);
  } finally {
    for (const name of CANCEL_SIGNALS) process.off(name, onSignal);
  }
}

export async function runCli(argv: readonly string[]): Promise<number> {
  // Help and version are recognized only as the sole argument, so they never change what a
  // command does. Both go to stdout and exit 0; a usage error still goes to stderr with exit 2.
  if (argv.length === 1 && (argv[0] === "--help" || argv[0] === "-h" || argv[0] === "help")) {
    process.stdout.write(`${usageText()}\n`);
    return 0;
  }
  if (argv.length === 1 && argv[0] === "--version") {
    process.stdout.write(`${ASCOUT_PACKAGE_VERSION}\n`);
    return 0;
  }
  try {
    const invocation = parseCliArgs(argv);
    if (invocation.command === "init") {
      return await runInit({
        ...(invocation.initAgents === undefined ? {} : { agents: invocation.initAgents }),
        ...(invocation.initHooks ? { hooks: true } : {}),
        ...(invocation.initCi ? { ci: true } : {}),
      });
    }
    if (invocation.command === "check") {
      refuseUnsupportedRepository(process.cwd());
      const taskEnvironment = taskEnvironmentFor(invocation);
      const sandboxed = await runWithOptionalTaskSandbox(
        invocation.sandbox === true,
        "check",
        process.cwd(),
        (prepareTaskSandbox) => withRunCancellation((signal) => runCheck(process.cwd(), {
          allowChangedCommandSurface: invocation.allowChangedCommandSurface,
          ...buildCheckContainmentOptions(taskEnvironment, prepareTaskSandbox),
          signal,
        })),
        undefined,
        invocation.passEnv,
      );
      if (!sandboxed.ok) return 2;
      logTaskContainmentNotice(sandboxed.notice, invocation.cleanEnv === true);
      const outcome = sandboxed.value;
      if (invocation.format === "json") {
        process.stdout.write(renderReceiptJson(outcome.receipt));
      } else if (invocation.format === "agent") {
        process.stdout.write(renderReceiptAgent(outcome.receipt));
      } else {
        console.error(outcome.terminalSummary);
      }
      return outcome.receipt.summary.exit_code;
    }
    if (invocation.command === "pr-ai-review" || invocation.command === "pr-ai-publish") {
      // E10f: optional, advisory AI review in pull requests. Never changes a check run.
      const io = { env: process.env, cwd: realpathSync.native(process.cwd()), out: (line: string) => process.stdout.write(`${line}\n`), err: (line: string) => reportOperationalError(line) };
      return invocation.command === "pr-ai-review"
        ? await runPrAiReviewMainV1([], io)
        : await runPrAiPublishMainV1([invocation.bundlePath!], io);
    }
    if (invocation.command === "pr-publish") {
      // Privileged GitHub publish step; the same dependency-free function the C1 App-mode job runs.
      return await runPrPublishMainV1([invocation.bundlePath!], { env: process.env, cwd: process.cwd(), out: process.stdout, err: process.stderr });
    }
    if (invocation.command === "pr-evidence") {
      // The PR evidence bundle for the GitHub integration, as JSON on stdout. Runs the repository's
      // own tests unless --skip-tests (T0 trusted-local); exits with the overall A07 code.
      const root = realpathSync.native(process.cwd());
      const taskEnvironment = taskEnvironmentFor(invocation);
      const evidence = await withRunCancellation((signal) => collectPrEvidenceV1({ root, gitleaksPath: configuredGitleaksPathV1(), runTests: invocation.skipTests !== true, ...(invocation.prHead === undefined ? {} : { prHead: invocation.prHead }), ...(taskEnvironment === undefined ? {} : { taskEnvironment }), signal }));
      // Only when tasks ran: --skip-tests runs none.
      if (taskEnvironment !== undefined && invocation.skipTests !== true) console.error(CLEAN_ENV_NOTICE);
      process.stdout.write(`${JSON.stringify(evidence, null, 2)}
`);
      return evidence.overall.exit_code;
    }
    if (invocation.command === "mcp") {
      // Refuses to start outside a repository root, or in a repository Ascout refuses (exit 2).
      const root = realpathSync.native(process.cwd());
      refuseUnsupportedRepository(root);
      return await serveMcpV1({
        root,
        gitleaksPath: configuredGitleaksPathV1(),
        input: process.stdin,
        output: process.stdout,
        log: (line) => reportOperationalError(line),
      });
    }
    if (invocation.command === "doctor") {
      const result = computeDoctorV1(process.cwd());
      if (result.kind === "error") {
        console.error(result.message);
      } else if (invocation.format === "json") {
        process.stdout.write(`${JSON.stringify(result.report, null, 2)}
`);
      } else {
        console.error(renderDoctorTerminalV1(result.report));
      }
      return result.exit_code;
    }
    if (invocation.command === "review") {
      // parseCliArgs admits only json|terminal for the review command,
      // so this narrowing reflects parser-guaranteed input.
      const reviewFormat = invocation.format as ReviewFormat | undefined;
      if (invocation.coordinatedV3 === true) {
        return await runCoordinatedReviewCommandV3(
          process.cwd(),
          {
            ...(reviewFormat === undefined ? {} : { format: reviewFormat }),
            ...(invocation.staged === true ? { staged: true } : {}),
            ...(invocation.commit === undefined ? {} : { commit: invocation.commit }),
            ...(invocation.base === undefined ? {} : { base: invocation.base }),
            ...(invocation.head === undefined ? {} : { head: invocation.head }),
          },
          {
            writeStdout: (text) => { process.stdout.write(text); },
            writeStderr: (text) => { process.stderr.write(text); },
          },
        );
      }
      if (invocation.exportTaskPath !== undefined) return runDelegatedExport(process.cwd(), invocation.exportTaskPath, reviewFormat);
      if (invocation.ingestPath !== undefined) return runDelegatedIngest(process.cwd(), invocation.ingestPath, reviewFormat);
      if (invocation.remoteModel === true) return await runRemoteReview(process.cwd(), invocation.dryRun === true, reviewFormat);
      return await runReview(process.cwd(), reviewFormat, invocation.localModel === true, undefined, {
        ...(invocation.staged === true ? { staged: true } : {}),
        ...(invocation.commit === undefined ? {} : { commit: invocation.commit }),
        ...(invocation.base === undefined ? {} : { base: invocation.base }),
        ...(invocation.head === undefined ? {} : { head: invocation.head }),
      });
    }
    if (invocation.command === "test") {
      // parseCliArgs admits only json|terminal for the test command,
      // so this narrowing reflects parser-guaranteed input.
      const testFormat = invocation.format as TestFormat | undefined;
      return await runTest(
        invocation.profile ?? TEST_PLAN_DEFAULT_PROFILE,
        invocation.plan === true,
        testFormat,
        taskEnvironmentFor(invocation),
        invocation.sandbox === true,
        invocation.passEnv,
      );
    }
    if (invocation.command === "evidence") {
      return await runEvidenceCommandV1(process.cwd(), invocation.evidenceSubcommand!, {
        writeStdout: (text) => { process.stdout.write(text); },
        writeStderr: (text) => { process.stderr.write(text); },
      });
    }
    if (invocation.command === "report") {
      return runReportCommandV1(process.cwd(), invocation.reportOptions!, {
        writeStdout: (text) => { process.stdout.write(text); },
        writeStderr: (text) => { process.stderr.write(text); },
      });
    }
    if (invocation.command === "sbom") {
      return runSbomCommandV1(process.cwd(), invocation.sbomOptions!, {
        writeStdout: (text) => { process.stdout.write(text); },
        writeStderr: (text) => { process.stderr.write(text); },
      });
    }
    if (invocation.command === "browser") {
      return await runBrowserCommandV1(process.cwd(), invocation.browserOptions!, {
        writeStdout: (text) => { process.stdout.write(text); },
        writeStderr: (text) => { process.stderr.write(text); },
      });
    }
    if (invocation.command === "runtime") {
      if (!looksInsideGitWorkTreeV1(process.cwd())) {
        console.error("ascout runtime: must run inside a Git repository root.");
        return OPERATIONAL_ERROR_EXIT_CODE;
      }
      return await withRunCancellation((signal) =>
        runRuntimeCommandV1(
          process.cwd(),
          invocation.runtimeOptions!,
          {
            writeStdout: (text) => { process.stdout.write(text); },
            writeStderr: (text) => { process.stderr.write(text); },
          },
          { signal },
        ),
      );
    }
    if (invocation.command === "verify") {
      if (!looksInsideGitWorkTreeV1(process.cwd())) {
        console.error("ascout verify: must run inside a Git repository root.");
        return OPERATIONAL_ERROR_EXIT_CODE;
      }
      return await runVerifyCommandV1(process.cwd(), invocation.verifyOptions!, {
        writeStdout: (text) => { process.stdout.write(text); },
        writeStderr: (text) => { process.stderr.write(text); },
      });
    }
    if (invocation.command === "release") {
      if (!looksInsideGitWorkTreeV1(process.cwd())) {
        console.error("ascout release: must run inside a Git repository root.");
        return OPERATIONAL_ERROR_EXIT_CODE;
      }
      return await runReleaseCommandV1(process.cwd(), invocation.releaseOptions!, {
        writeStdout: (text) => { process.stdout.write(text); },
        writeStderr: (text) => { process.stderr.write(text); },
      });
    }
    if (invocation.command === "serve") {
      return await withRunCancellation((signal) =>
        runServeCommandV1(
          process.cwd(),
          invocation.serveOptions!,
          { writeStderr: (text) => { process.stderr.write(text); } },
          { signal },
        ),
      );
    }
    if (invocation.command === "benchmark") {
      return await runBenchmarkCommandV1(process.cwd(), invocation.benchmarkOptions!, {
        writeStdout: (text) => { process.stdout.write(text); },
        writeStderr: (text) => { process.stderr.write(text); },
      });
    }
    if (invocation.command === "security") {
      const gitleaksPath = configuredGitleaksPathV1();
      let root: string | null = null;
      try {
        root = process.cwd();
      } catch {
        // A deleted working directory is outside a repository.
        root = null;
      }
      const auditOptions = {
        ...(invocation.maxFiles === undefined ? {} : { maxFiles: invocation.maxFiles }),
        ...(invocation.shard === undefined ? {} : { shard: invocation.shard }),
      };
      const resolved = invocation.format === "sarif"
        ? await runSecurityAuditV1(root, { gitleaksPath, ...auditOptions }).then((outcome) =>
            outcome.kind === "error"
              ? { kind: "error" as const, message: outcome.message, exit_code: OPERATIONAL_ERROR_EXIT_CODE }
              : { kind: "report" as const, engine: "ascout-security-core" as const, report: outcome.report, exit_code: outcome.report.exit_code },
          )
        : await computeSecurityV1(root, gitleaksPath, undefined, auditOptions).then((res) =>
            res.kind === "error"
              ? res
              : { kind: "report" as const, engine: res.report.engine, report: res.report.report, exit_code: res.exit_code },
          );
      if (resolved.kind === "error") {
        // Exit 2 keeps stdout empty and reports no findings from the failed run (A07).
        reportOperationalError(resolved.message);
        return resolved.exit_code;
      }
      const rendered = renderSecurityCliOutcomeV1((invocation.format ?? "terminal") as SecurityFormat, resolved.engine, resolved.report);
      if (invocation.outPath !== undefined && rendered.writeOut) {
        writeAtomicSafeRegularFileV1(invocation.outPath, rendered.text);
      } else if (rendered.stream === "stdout") {
        process.stdout.write(rendered.text);
      } else {
        console.error(rendered.text);
      }
      return resolved.exit_code;
    }
    console.error(`ascout ${invocation.command}: not implemented.`);
    return 2;
  } catch (error: unknown) {
    if (error instanceof CliUsageError) {
      console.error(`${error.message}\n\n${usageText()}`);
      return 2;
    }
    // EnvironmentIdentityIntegrityError and every other operational error exit 2 (Amendment A07).
    reportOperationalError(describeOperationalError(error));
    return OPERATIONAL_ERROR_EXIT_CODE;
  }
}

export function renderSecurityCliOutcomeV1(
  format: SecurityFormat,
  engine: "gitleaks" | "ascout-security-core",
  report: Parameters<typeof renderSecurityGitleaksTerminalV1>[0] | Parameters<typeof renderSecurityAuditTerminalV1>[0],
): { readonly text: string; readonly stream: "stdout" | "stderr"; readonly writeOut: boolean } {
  if (report.kind === "drift") {
    return {
      text: format === "json" ? `${JSON.stringify(report, null, 2)}\n` : renderSecurityAuditTerminalV1(report),
      stream: format === "json" ? "stdout" : "stderr",
      writeOut: false,
    };
  }
  if (format === "sarif") {
    return { text: renderSecurityAuditSarifV1(report as Parameters<typeof renderSecurityAuditSarifV1>[0]), stream: "stdout", writeOut: true };
  }
  if (format === "json") {
    return { text: `${JSON.stringify(report, null, 2)}\n`, stream: "stdout", writeOut: true };
  }
  const text = engine === "gitleaks"
    ? renderSecurityGitleaksTerminalV1(report as Parameters<typeof renderSecurityGitleaksTerminalV1>[0])
    : renderSecurityAuditTerminalV1(report as Parameters<typeof renderSecurityAuditTerminalV1>[0]);
  return { text, stream: "stderr", writeOut: true };
}

function classifyEntry(): EntryDisposition {
  const entryPath = process.argv[1];
  if (entryPath === undefined) {
    return "not_direct";
  }

  try {
    return realpathSync(entryPath) === realpathSync(fileURLToPath(import.meta.url))
      ? "direct"
      : "not_direct";
  } catch {
    return "resolution_error";
  }
}

// A fault handler stops Node from terminating, so it must exit itself. Otherwise
// a pending runCli could still assign its own result over the error.
function terminateOnOperationalFault(error: unknown): void {
  reportOperationalError(`ascout: unexpected error: ${describeOperationalError(error)}`);
  process.exit(OPERATIONAL_ERROR_EXIT_CODE);
}

function installOperationalFaultHandlers(): void {
  process.on("uncaughtException", terminateOnOperationalFault);
  process.on("unhandledRejection", terminateOnOperationalFault);
  process.stdout.on("error", () => process.exit(OPERATIONAL_ERROR_EXIT_CODE));
  process.stderr.on("error", () => process.exit(OPERATIONAL_ERROR_EXIT_CODE));
}

const entryDisposition = classifyEntry();
if (entryDisposition === "direct") {
  installOperationalFaultHandlers();
  runCli(process.argv.slice(2)).then((code) => {
    process.exitCode = code;
  }).catch(terminateOnOperationalFault);
} else if (entryDisposition === "resolution_error") {
  console.error("ascout: unable to resolve CLI entry path. No project task was executed.");
  process.exitCode = 2;
}
