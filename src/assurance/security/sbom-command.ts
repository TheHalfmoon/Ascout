import { lstatSync, realpathSync } from "node:fs";
import { basename, dirname, isAbsolute, resolve } from "node:path";
import { redactLocalPathFromError } from "../../command-functions.js";
import { canonicalRepositoryRoot } from "../../discovery.js";
import { writeAtomicSafeRegularFileV1 } from "../../evidence/cas-store.js";
import { generateCycloneDxSbomV1 } from "./supply-chain.js";

export type SbomFormatV1 = "cyclonedx" | "json";

export interface SbomCommandOptionsV1 {
  readonly format: SbomFormatV1;
  readonly outPath?: string;
}

export interface SbomCommandIoV1 {
  readonly writeStdout: (text: string) => void;
  readonly writeStderr: (text: string) => void;
}

export function sameCanonicalPath(
  a: string,
  b: string,
  platform: NodeJS.Platform = process.platform,
): boolean {
  return platform === "win32" ? a.toLowerCase() === b.toLowerCase() : a === b;
}

function isRestrictedSegment(segment: string): boolean {
  const normalized = segment.replace(/[. ]+$/u, "").toLowerCase();
  return normalized === ".ascout" || normalized === ".git";
}

function resolveSafeSbomOutPathV1(canonicalRoot: string, rawOut: string): string {
  if (rawOut.length === 0 || rawOut.includes("\0")) {
    throw new Error("SBOM --out path must be non-empty.");
  }
  const candidate = isAbsolute(rawOut) ? resolve(rawOut) : resolve(canonicalRoot, rawOut);
  const tail: string[] = [];
  let cur = candidate;
  let matchedRoot = false;
  while (true) {
    const st = lstatSync(cur, { bigint: true, throwIfNoEntry: false });
    // Never match through a symlink/junction: require a genuine non-symlink directory whose native realpath equals canonicalRoot.
    if (st !== undefined && st.isDirectory() && !st.isSymbolicLink()) {
      const realCur = realpathSync.native(cur);
      if (sameCanonicalPath(realCur, canonicalRoot)) {
        matchedRoot = true;
        break;
      }
    }
    const parent = dirname(cur);
    if (parent === cur) {
      break;
    }
    tail.push(basename(cur));
    cur = parent;
  }
  if (!matchedRoot || tail.length === 0) {
    throw new Error(`SBOM --out path escapes repository root: ${rawOut}`);
  }
  const parts = tail.reverse();
  if (parts.some((seg) => seg.length === 0 || seg === "." || seg === ".." || isRestrictedSegment(seg))) {
    throw new Error(`SBOM --out path targets a restricted internal location: ${rawOut}`);
  }
  let walked = canonicalRoot;
  for (let i = 0; i < parts.length; i += 1) {
    walked = resolve(walked, parts[i]!);
    const st = lstatSync(walked, { bigint: true, throwIfNoEntry: false });
    if (st === undefined) {
      break;
    }
    if (st.isSymbolicLink()) {
      throw new Error(`SBOM --out must not traverse a symbolic link: ${rawOut}`);
    }
    const realSegment = basename(realpathSync.native(walked));
    if (isRestrictedSegment(realSegment)) {
      throw new Error(`SBOM --out path targets a restricted internal location: ${rawOut}`);
    }
    if (i < parts.length - 1 && !st.isDirectory()) {
      throw new Error(`SBOM --out parent path is not a directory: ${rawOut}`);
    }
    if (i === parts.length - 1 && st.isDirectory()) {
      throw new Error(`SBOM --out target path is a directory: ${rawOut}`);
    }
  }
  return resolve(canonicalRoot, ...parts);
}

/**
 * Parses CLI arguments for `ascout sbom [--format cyclonedx|json] [--out <path>]`.
 */
export function parseSbomCliArgsV1(args: readonly string[]): SbomCommandOptionsV1 {
  let format: SbomFormatV1 | undefined;
  let outPath: string | undefined;

  for (let i = 0; i < args.length; i += 1) {
    const token = args[i]!;
    if (token === "--format") {
      if (format !== undefined) {
        throw new Error("--format may be supplied only once.");
      }
      const next = args[i + 1];
      if (next !== "cyclonedx" && next !== "json") {
        throw new Error("--format requires 'cyclonedx' or 'json'.");
      }
      format = next;
      i += 1;
      continue;
    }
    if (token === "--out") {
      if (outPath !== undefined) {
        throw new Error("--out may be supplied only once.");
      }
      const next = args[i + 1];
      if (next === undefined || next.length === 0 || next.startsWith("-")) {
        throw new Error("--out requires a file path.");
      }
      outPath = next;
      i += 1;
      continue;
    }
    throw new Error(`Unknown argument for sbom: ${token}`);
  }

  return {
    format: format ?? "cyclonedx",
    ...(outPath === undefined ? {} : { outPath }),
  };
}

/**
 * Generates a CycloneDX 1.5 JSON SBOM from repository lockfiles and writes it atomically to
 * a contained `--out <path>` or `stdout`, returning exit code `0` on success or `2` on operational errors.
 */
export function runSbomCommandV1(
  cwd: string,
  options: SbomCommandOptionsV1,
  io: SbomCommandIoV1,
  sbomOptions: { readonly timestamp?: string } = {},
): number {
  try {
    const root = canonicalRepositoryRoot(cwd);
    if (options.outPath !== undefined) {
      resolveSafeSbomOutPathV1(root, options.outPath);
    }
    const sbom = generateCycloneDxSbomV1(root, sbomOptions);
    const serialized = options.format === "json" ? JSON.stringify(sbom) : JSON.stringify(sbom, null, 2);
    const jsonText = `${serialized}\n`;
    if (options.outPath !== undefined) {
      const targetPath = resolveSafeSbomOutPathV1(root, options.outPath);
      writeAtomicSafeRegularFileV1(targetPath, jsonText);
    } else {
      io.writeStdout(jsonText);
    }
    return 0;
  } catch (error: unknown) {
    io.writeStderr(`ascout sbom: ${redactLocalPathFromError(error, cwd)}\n`);
    return 2;
  }
}
