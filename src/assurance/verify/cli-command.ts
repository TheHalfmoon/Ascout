import { canonicalRepositoryRoot } from "../../discovery.js";
import { refuseUnsupportedRepository } from "../../git.js";
import {
  loadClaimManifestV1,
  renderClaimVerifyTerminalV1,
  sanitizeAssuranceErrorV1,
  sanitizeAssuranceTextV1,
  verifyClaimsV1,
  type VerifyClaimsOptionsV1,
} from "./claim-verifier.js";

export type VerifyOutputFormatV1 = "json" | "terminal";

export interface VerifyCommandOptionsV1 {
  readonly claimsPath: string;
  readonly record: boolean;
  readonly format: VerifyOutputFormatV1;
}

export class VerifyCliUsageError extends Error {
  override readonly name = "VerifyCliUsageError";
}

export function parseVerifyCliArgsV1(args: readonly string[]): VerifyCommandOptionsV1 {
  let claimsPath: string | undefined;
  let record = false;
  let format: VerifyOutputFormatV1 | undefined;

  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i]!;
    if (arg === "--claims") {
      if (claimsPath !== undefined) throw new VerifyCliUsageError("Duplicate --claims flag for ascout verify.");
      const next = args[i + 1];
      if (next === undefined || next.trim() === "" || next.startsWith("-")) {
        throw new VerifyCliUsageError("--claims requires a repository-relative JSON path.");
      }
      claimsPath = next;
      i += 1;
      continue;
    }
    if (arg === "--record") {
      if (record) throw new VerifyCliUsageError("Duplicate --record flag for ascout verify.");
      record = true;
      continue;
    }
    if (arg === "--format") {
      if (format !== undefined) throw new VerifyCliUsageError("Duplicate --format flag for ascout verify.");
      const next = args[i + 1];
      if (next !== "json" && next !== "terminal") {
        throw new VerifyCliUsageError(
          `Unsupported verify format: ${sanitizeAssuranceTextV1(String(next), process.cwd())}. Use json or terminal.`,
        );
      }
      format = next;
      i += 1;
      continue;
    }
    throw new VerifyCliUsageError(`Unexpected option for ascout verify: ${sanitizeAssuranceTextV1(arg, process.cwd())}`);
  }

  if (claimsPath === undefined) {
    throw new VerifyCliUsageError("ascout verify requires --claims <path>.");
  }

  return {
    claimsPath,
    record,
    format: format ?? "terminal",
  };
}

export interface VerifyCliStreamsV1 {
  readonly writeStdout: (text: string) => void;
  readonly writeStderr: (text: string) => void;
}

/**
 * Executes `ascout verify --claims <path>` against live Git diff and CAS evidence manifests.
 */
export async function runVerifyCommandV1(
  repoRoot: string,
  options: VerifyCommandOptionsV1,
  streams: VerifyCliStreamsV1,
  verifyOptions: VerifyClaimsOptionsV1 = {},
): Promise<number> {
  try {
    const canonicalRoot = canonicalRepositoryRoot(repoRoot);
    refuseUnsupportedRepository(canonicalRoot);

    const loaded = loadClaimManifestV1(canonicalRoot, options.claimsPath);
    if (loaded.kind === "error") {
      streams.writeStderr(`ascout verify: ${sanitizeAssuranceErrorV1(loaded.message, canonicalRoot)}\n`);
      return 2;
    }

    const report = await verifyClaimsV1(canonicalRoot, loaded.pathRel, loaded.manifest, {
      ...verifyOptions,
      record: options.record,
      skipUnsupportedRepoCheck: true,
    });

    if (options.format === "json") {
      streams.writeStdout(`${JSON.stringify(report, null, 2)}\n`);
    } else {
      streams.writeStderr(`${renderClaimVerifyTerminalV1(report)}\n`);
    }
    return report.exit_code;
  } catch (error) {
    streams.writeStderr(`ascout verify: ${sanitizeAssuranceErrorV1(error, repoRoot)}\n`);
    return 2;
  }
}
