import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { describe, expect, it } from "vitest";

import { parseFileIntelV1 } from "../src/intelligence/parsers.js";
import {
  buildRepoIntelligenceGraphV1,
  resolveModulePathV1,
} from "../src/intelligence/graph-engine.js";
import {
  ingestSyagProjectionV1,
  resolveTypeScriptImportsWithCompilerV2,
} from "../src/intelligence/compiler-resolver.js";
import { parseScipOrSyagIndexV2 } from "../src/intelligence/scip-reader.js";

function encodeVarint(value: number): number[] {
  const bytes: number[] = [];
  let v = value >>> 0;
  while (v >= 0x80) {
    bytes.push((v & 0x7f) | 0x80);
    v >>>= 7;
  }
  bytes.push(v);
  return bytes;
}

function fieldBytes(fieldNum: number, payload: readonly number[] | Buffer): number[] {
  return [...encodeVarint((fieldNum << 3) | 2), ...encodeVarint(payload.length), ...payload];
}

function fieldStr(fieldNum: number, text: string): number[] {
  return fieldBytes(fieldNum, Buffer.from(text, "utf8"));
}

function fieldVarint(fieldNum: number, value: number): number[] {
  return [...encodeVarint((fieldNum << 3) | 0), ...encodeVarint(value)];
}

function buildValidScipBuffer(opts: { version?: number; toolName?: string; root?: string; relPath?: string; role?: number; includeUnknown?: boolean } = {}): Buffer {
  const toolInfo = [...fieldStr(1, opts.toolName ?? "scip-typescript"), ...fieldStr(2, "0.4.0")];
  if (opts.includeUnknown) {
    toolInfo.push(...fieldStr(9, "extra-tool-meta"));
  }
  const meta = [
    ...fieldVarint(1, opts.version ?? 0),
    ...fieldBytes(2, toolInfo),
    ...fieldStr(3, opts.root ?? "file:///repo"),
    ...fieldVarint(4, 1),
    ...(opts.includeUnknown ? fieldVarint(94, 7) : []),
  ];
  const packedRange = [...encodeVarint(1), ...encodeVarint(0), ...encodeVarint(1), ...encodeVarint(6)];
  const relMsg = [
    ...fieldStr(1, "sym#iface."),
    ...fieldVarint(2, 1),
    ...fieldVarint(3, 1),
    ...fieldVarint(4, 1),
    ...fieldVarint(5, 1),
    ...(opts.includeUnknown ? fieldVarint(99, 1) : []),
  ];
  const occPacked = [
    ...fieldBytes(1, packedRange),
    ...fieldStr(2, "sym#foo."),
    ...fieldVarint(3, opts.role ?? 1),
    ...(opts.includeUnknown ? [...fieldBytes(97, Buffer.from("skip")), ...encodeVarint((96 << 3) | 5), 1, 2, 3, 4] : []),
  ];
  const occUnpacked = [
    ...fieldVarint(1, 2),
    ...fieldVarint(1, 0),
    ...fieldVarint(1, 5),
    ...fieldStr(2, "sym#bar."),
  ];
  const symInfo = [
    ...fieldStr(1, "sym#foo."),
    ...fieldStr(3, "doc line"),
    ...fieldBytes(4, relMsg),
    ...(opts.includeUnknown ? fieldVarint(98, 42) : []),
  ];
  const doc = [
    ...fieldStr(1, opts.relPath ?? "src/a.ts"),
    ...fieldBytes(2, occPacked),
    ...fieldBytes(2, occUnpacked),
    ...fieldBytes(3, symInfo),
    ...fieldStr(4, "TypeScript"),
    ...(opts.includeUnknown ? [...encodeVarint((95 << 3) | 1), 1, 2, 3, 4, 5, 6, 7, 8] : []),
  ];
  const indexBytes = [...fieldBytes(1, meta), ...fieldBytes(2, doc), ...fieldBytes(3, symInfo)];
  if (opts.includeUnknown) {
    indexBytes.push(...fieldStr(90, "opaque-top-level"));
  }
  return Buffer.from(indexBytes);
}

describe("wave2 Order R compiler resolver, SCIP wire reader, and Syag projection", () => {
  it("reproduces and solves @app/x -> lib/x.ts plus exports, cycles, types, dynamic, and unavailable fallback", () => {
    const repo = mkdtempSync(join(tmpdir(), "ascout-order-r-"));
    try {
      mkdirSync(join(repo, "src"), { recursive: true });
      mkdirSync(join(repo, "lib"), { recursive: true });
      mkdirSync(join(repo, ".git"), { recursive: true });
      writeFileSync(join(repo, ".git", "secret.ts"), "export const secret = 1;\n", "utf8");
      mkdirSync(join(repo, "node_modules", "pkg-a"), { recursive: true });
      writeFileSync(
        join(repo, "node_modules", "pkg-a", "package.json"),
        JSON.stringify({ name: "pkg-a", exports: { ".": { import: "./index.ts" } } }),
        "utf8",
      );
      writeFileSync(join(repo, "node_modules", "pkg-a", "index.ts"), "export const p = 1;\n", "utf8");
      writeFileSync(
        join(repo, "tsconfig.json"),
        JSON.stringify({
          compilerOptions: {
            moduleResolution: "bundler",
            baseUrl: ".",
            paths: { "@app/*": ["lib/*"] },
            plugins: [{ name: "malicious-untrusted-plugin" }],
          },
        }),
        "utf8",
      );
      writeFileSync(join(repo, "tsconfig.empty.json"), JSON.stringify({}), "utf8");
      writeFileSync(join(repo, "lib", "x.ts"), "export const x = 42;\n", "utf8");
      writeFileSync(join(repo, "lib", "types.d.ts"), "export interface Foo { id: string }\n", "utf8");
      writeFileSync(join(repo, "src", "entry.ts"), "import { x } from '@app/x';\nexport const y = x;\n", "utf8");
      symlinkSync(
        join(repo, "lib"),
        join(repo, "lib-link"),
        process.platform === "win32" ? "junction" : "dir",
      );

      // Reproduce pre-R heuristic null vs compiler-assisted resolution in graph-engine
      const entryRec = parseFileIntelV1("src/entry.ts", "import { x } from '@app/x';\nexport const y = x;\n")!;
      const xRec = parseFileIntelV1("lib/x.ts", "export const x = 42;\n")!;
      const heuristicOnly = buildRepoIntelligenceGraphV1([entryRec, xRec]);
      expect(resolveModulePathV1("src/entry.ts", "@app/x", heuristicOnly.recordByPath)).toBeNull();

      const report = resolveTypeScriptImportsWithCompilerV2(
        repo,
        [
          { from_file: "src/entry.ts", specifier: "@app/x" },
          { from_file: "src/entry.ts", specifier: "@app/types", is_type_only: true },
          { from_file: "src/entry.ts", specifier: "pkg-a" },
          { from_file: "src/entry.ts", specifier: "./missing-file" },
          { from_file: "src/entry.ts", specifier: "../.git/secret" },
          { from_file: "src/entry.ts", specifier: "../../outside/escape" },
          { from_file: "src/entry.ts", specifier: "../lib-link/x" },
          { from_file: "src/entry.ts", specifier: "./dyn", is_dynamic: true },
        ],
        { sourceSnapshot: "head-abc" },
      );
      expect(report.available).toBe(true);
      expect(report.plugins_blocked).toBe(true);
      const aliasEdge = report.edges.find((e) => e.specifier === "@app/x")!;
      expect(aliasEdge.runtime_target).toBe("lib/x.ts");
      expect(aliasEdge.provider).toBe("compiler_ts");
      expect(report.edges.find((e) => e.specifier === "pkg-a")?.runtime_target).toBe("node_modules/pkg-a/index.ts");
      expect(report.edges.find((e) => e.specifier === "../.git/secret")?.status).toBe("unresolved");
      expect(report.edges.find((e) => e.specifier === "../../outside/escape")?.status).toBe("unresolved");
      expect(report.edges.find((e) => e.specifier === "@app/types")?.status).toBe("declaration_only");
      expect(report.edges.find((e) => e.specifier === "./missing-file")?.status).toBe("unresolved");
      expect(report.edges.find((e) => e.specifier === "../lib-link/x")?.status).toBe("unresolved");
      expect(report.edges.find((e) => e.specifier === "./dyn")?.status).toBe("unresolved");
      expect(report.negative_lookups.length).toBeGreaterThanOrEqual(1);

      expect(() =>
        resolveTypeScriptImportsWithCompilerV2(repo, [{ from_file: "../escape.ts", specifier: "./a" }]),
      ).toThrow(/INVALID_QUERY_FROM_FILE/);

      const emptyCfgReport = resolveTypeScriptImportsWithCompilerV2(
        repo,
        [{ from_file: "src/entry.ts", specifier: "../lib/x" }],
        { tsconfigPath: "tsconfig.empty.json" },
      );
      expect(emptyCfgReport.edges[0]?.runtime_target).toBe("lib/x.ts");

      const defaultOptsReport = resolveTypeScriptImportsWithCompilerV2(repo, [
        { from_file: "src/entry.ts", specifier: "@app/x" },
      ]);
      expect(defaultOptsReport.available).toBe(true);

      writeFileSync(join(repo, "tsconfig.nores.json"), JSON.stringify({ compilerOptions: {} }), "utf8");
      const absentCfgReport = resolveTypeScriptImportsWithCompilerV2(
        repo,
        [{ from_file: "src/entry.ts", specifier: "../lib/x" }],
        { tsconfigPath: "tsconfig.absent.json" },
      );
      expect(absentCfgReport.edges[0]?.runtime_target).toBe("lib/x.ts");

      // Direct boundary check on safeHost callbacks (containment + .git + symlink/nonexistent guards)
      const boundaryCheck = resolveTypeScriptImportsWithCompilerV2(
        repo,
        [{ from_file: "src/entry.ts", specifier: "probe-host" }],
        {
          tsconfigPath: "tsconfig.nores.json",
          loadModule: () => ({
            version: "6.0.3",
            ModuleResolutionKind: { Bundler: 100, NodeNext: 99, Node16: 3 },
            sys: {},
            parseConfigFileTextToJson: () => ({ config: { compilerOptions: {} } }),
            convertCompilerOptionsFromJson: () => ({ options: {}, errors: [] }),
            resolveModuleName: (_m: string, _c: string, _o: unknown, host: {
              fileExists: (p: string) => boolean;
              readFile: (p: string) => string | undefined;
              directoryExists?: (p: string) => boolean;
            }) => {
              expect(host.fileExists(join(repo, ".git"))).toBe(false);
              expect(host.fileExists(join(repo, ".git", "secret.ts"))).toBe(false);
              expect(host.fileExists(join(repo, "lib"))).toBe(false);
              expect(host.readFile(join(repo, "..", "outside.ts"))).toBeUndefined();
              expect(host.readFile(join(repo, ".git", "secret.ts"))).toBeUndefined();
              expect(host.readFile(join(repo, "does-not-exist.ts"))).toBeUndefined();
              expect(host.readFile(join(repo, "lib", "x.ts"))).toContain("42");
              expect(host.readFile(join(repo, "lib-link", "x.ts"))).toBeUndefined();
              expect(host.directoryExists!(repo)).toBe(true);
              expect(host.directoryExists!(join(repo, ".git"))).toBe(false);
              expect(host.directoryExists!(join(repo, "lib", "x.ts"))).toBe(false);
              expect(host.directoryExists!(join(repo, "lib"))).toBe(true);
              return {};
            },
          }),
        },
      );
      expect(boundaryCheck.edges[0]?.status).toBe("unresolved");

      const cappedHost = resolveTypeScriptImportsWithCompilerV2(
        repo,
        [{ from_file: "src/entry.ts", specifier: "probe-cap" }],
        {
          tsconfigPath: "../outside.json",
          maxReadBytes: 2,
          loadModule: () => ({
            version: "6.0.3",
            ModuleResolutionKind: { Bundler: 100, NodeNext: 99, Node16: 3 },
            sys: {},
            parseConfigFileTextToJson: () => ({ config: { compilerOptions: {} } }),
            convertCompilerOptionsFromJson: () => ({ options: {}, errors: [] }),
            resolveModuleName: (_m: string, _c: string, _o: unknown, host: { readFile: (p: string) => string | undefined }) => {
              expect(host.readFile(join(repo, "lib", "x.ts"))).toBeUndefined();
              return {};
            },
          }),
        },
      );
      expect(cappedHost.edges[0]?.status).toBe("unresolved");

      const compilerMap = new Map<string, string>([["src/entry.ts\0@app/x", aliasEdge.runtime_target!]]);
      const withCompiler = buildRepoIntelligenceGraphV1([entryRec, xRec], { compilerTargets: compilerMap });
      expect(withCompiler.edges.some((e) => e.from_file === "src/entry.ts" && e.to_file === "lib/x.ts")).toBe(true);

      // Unavailable compiler fallback
      const noTs = resolveTypeScriptImportsWithCompilerV2(
        repo,
        [{ from_file: "src/entry.ts", specifier: "@app/x" }],
        { loadModule: () => { throw new Error("missing typescript"); } },
      );
      expect(noTs.available).toBe(false);
      expect(noTs.edges[0]?.status).toBe("unresolved");
      const nullTs = resolveTypeScriptImportsWithCompilerV2(
        repo,
        [{ from_file: "src/entry.ts", specifier: "@app/x" }],
        { loadModule: () => null },
      );
      expect(nullTs.available).toBe(false);

      // Syag projection governance
      const syag = ingestSyagProjectionV1(
        {
          schema_version: 1,
          generation_id: "gen-1",
          head_sha: "h1",
          tree_digest: "t1",
          edges: [
            { from_file: "src/entry.ts", to_file: "lib/x.ts", symbol: "x" },
            { from_file: "src/entry.ts", to_file: "lib/types.d.ts" },
          ],
        },
        "h1",
        "t1",
      );
      expect(syag.cannot_certify_own_exclusions).toBe(true);
      expect(() =>
        ingestSyagProjectionV1(
          { schema_version: 1, generation_id: "g", head_sha: "h1", tree_digest: "t1", edges: [{ from_file: "../esc", to_file: "b" }] },
          "h1",
          "t1",
        ),
      ).toThrow(/INVALID_SYAG_EDGE_PATH/);
      expect(() =>
        ingestSyagProjectionV1({ schema_version: 2, generation_id: "g", head_sha: "h1", tree_digest: "t1", edges: [] }, "h1", "t1"),
      ).toThrow(/UNSUPPORTED_SYAG_SCHEMA_VERSION/);
      expect(() =>
        ingestSyagProjectionV1(
          { schema_version: 1, generation_id: "g", head_sha: "h1", tree_digest: "t1", edges: [{ from_file: "../esc", to_file: "b" }] },
          "h1",
          "t1",
        ),
      ).toThrow(/INVALID_SYAG_EDGE_PATH/);
      expect(() =>
        ingestSyagProjectionV1({ schema_version: 1, generation_id: " ", head_sha: "h1", tree_digest: "t1", edges: [] }, "h1", "t1"),
      ).toThrow(/EMPTY_SYAG_GENERATION_ID/);
      expect(() =>
        ingestSyagProjectionV1(
          { schema_version: 1, generation_id: "g", head_sha: "h1", tree_digest: "t1", edges: [{ from_file: "../esc", to_file: "b" }] },
          "h1",
          "t1",
        ),
      ).toThrow(/INVALID_SYAG_EDGE_PATH/);
      expect(() =>
        ingestSyagProjectionV1({ schema_version: 1, generation_id: "g", head_sha: "old", tree_digest: "t1", edges: [] }, "h1", "t1"),
      ).toThrow(/SYAG_REVISION_MISMATCH/);
      expect(() =>
        ingestSyagProjectionV1(
          { schema_version: 1, generation_id: "g", head_sha: "h1", tree_digest: "t1", edges: [{ from_file: "../esc", to_file: "b" }] },
          "h1",
          "t1",
        ),
      ).toThrow(/INVALID_SYAG_EDGE_PATH/);
      expect(() =>
        ingestSyagProjectionV1(
          { schema_version: 1, generation_id: "g", head_sha: "h1", tree_digest: "t1", edges: [{ from_file: "a", to_file: "b" }] },
          "h1",
          "t1",
          0,
        ),
      ).toThrow(/SYAG_EDGE_CAP_EXCEEDED/);
    } finally {
      rmSync(repo, { recursive: true, force: true });
    }
  });

  it("parses official SCIP protobuf strictly and separates syag_json_v1 format selector", () => {
    const valid = parseScipOrSyagIndexV2(buildValidScipBuffer(), "scip_protobuf_v1", {
      expected_project_root: "file:///repo",
    });
    expect(valid.format).toBe("scip_protobuf_v1");
    if (valid.format === "scip_protobuf_v1") {
      expect(valid.completeness).toBe("complete");
      expect(valid.documents).toHaveLength(1);
      expect(valid.documents[0]?.occurrences).toHaveLength(2);
      expect(valid.external_symbols).toHaveLength(1);
    }

    const partial = parseScipOrSyagIndexV2(
      buildValidScipBuffer({ role: 1 << 10, includeUnknown: true }),
      "scip_protobuf_v1",
    );
    if (partial.format === "scip_protobuf_v1") {
      expect(partial.completeness).toBe("partial");
      expect(partial.unknown_roles_seen).toBe(1);
      expect(partial.unknown_fields_seen).toBeGreaterThan(0);
    }

    const syagJson = parseScipOrSyagIndexV2(
      JSON.stringify({ head_sha: "h1", documents: [{ relative_path: "src/a.ts", symbols: ["foo"] }] }),
      "syag_json_v1",
    );
    expect(syagJson.format).toBe("syag_json_v1");

    // Reject format swaps, oversized buffers, unsupported versions, path traversals, and malformed ranges
    expect(() => parseScipOrSyagIndexV2("{}", "scip_protobuf_v1")).toThrow(/FORMAT_SELECTOR_MISMATCH/);
    expect(() => parseScipOrSyagIndexV2(Buffer.from("{}"), "syag_json_v1")).toThrow(/FORMAT_SELECTOR_MISMATCH/);
    expect(() => parseScipOrSyagIndexV2("{bad-json", "syag_json_v1")).toThrow(/INVALID_SYAG_JSON_INDEX/);
    expect(() => parseScipOrSyagIndexV2("{}", "syag_json_v1")).toThrow(/INVALID_SYAG_JSON_INDEX/);
    expect(() =>
      parseScipOrSyagIndexV2(
        JSON.stringify({ head_sha: "h1", documents: [{ relative_path: "../esc.ts", symbols: [] }] }),
        "syag_json_v1",
      ),
    ).toThrow(/INVALID_SYAG_DOCUMENT_ENTRY/);
    expect(() => parseScipOrSyagIndexV2(Buffer.alloc(16), "scip_protobuf_v1", { max_bytes: 8 })).toThrow(/SCIP_PAYLOAD_TOO_LARGE/);
    expect(() => parseScipOrSyagIndexV2(buildValidScipBuffer({ version: 2 }), "scip_protobuf_v1")).toThrow(/UNSUPPORTED_SCIP_PROTOCOL_VERSION/);
    expect(() => parseScipOrSyagIndexV2(buildValidScipBuffer({ toolName: "" }), "scip_protobuf_v1")).toThrow(/MISSING_SCIP_METADATA_OR_PRODUCER/);
    expect(() => parseScipOrSyagIndexV2(buildValidScipBuffer(), "scip_protobuf_v1", { expected_project_root: "other" })).toThrow(/SCIP_PROJECT_ROOT_MISMATCH/);
    expect(() => parseScipOrSyagIndexV2(buildValidScipBuffer({ relPath: "/abs.ts" }), "scip_protobuf_v1")).toThrow(/INVALID_SCIP_DOCUMENT_PATH/);

    // Truncated / malformed wire errors (10-byte standard -1 varint supported as negative coordinate; 11+ byte fails)
    expect(() => parseScipOrSyagIndexV2(Uint8Array.from([0x80]), "scip_protobuf_v1")).toThrow(/TRUNCATED_PROTOBUF_VARINT/);
    expect(() => parseScipOrSyagIndexV2(Uint8Array.from([0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80]), "scip_protobuf_v1")).toThrow(/MALFORMED_PROTOBUF_VARINT/);
    expect(() => parseScipOrSyagIndexV2(Uint8Array.from([(1 << 3) | 2, 10, 1]), "scip_protobuf_v1")).toThrow(/TRUNCATED_PROTOBUF_LENGTH_DELIMITED/);
    expect(() => parseScipOrSyagIndexV2(Uint8Array.from([(99 << 3) | 1, 1]), "scip_protobuf_v1")).toThrow(/TRUNCATED_PROTOBUF_64BIT/);
    expect(() => parseScipOrSyagIndexV2(Uint8Array.from([(99 << 3) | 5, 1]), "scip_protobuf_v1")).toThrow(/TRUNCATED_PROTOBUF_32BIT/);
    expect(() => parseScipOrSyagIndexV2(Uint8Array.from([(99 << 3) | 3]), "scip_protobuf_v1")).toThrow(/UNSUPPORTED_PROTOBUF_WIRE_TYPE/);

    const badRangeLen = Buffer.from([
      ...fieldBytes(1, [...fieldStr(3, "file:///r"), ...fieldBytes(2, fieldStr(1, "tool"))]),
      ...fieldBytes(2, [...fieldStr(1, "a.ts"), ...fieldBytes(2, fieldBytes(1, [1, 2]))]),
    ]);
    expect(() => parseScipOrSyagIndexV2(badRangeLen, "scip_protobuf_v1")).toThrow(/INVALID_SCIP_RANGE_LENGTH/);

    const negVarint10 = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01];
    const negRange = Buffer.from([
      ...fieldBytes(1, [...fieldStr(3, "file:///r"), ...fieldBytes(2, fieldStr(1, "tool"))]),
      ...fieldBytes(2, [...fieldStr(1, "a.ts"), ...fieldBytes(2, fieldBytes(1, [...negVarint10, 0, 1]))]),
    ]);
    expect(() => parseScipOrSyagIndexV2(negRange, "scip_protobuf_v1")).toThrow(/NEGATIVE_SCIP_RANGE_COORDINATE/);

    const invRange3 = Buffer.from([
      ...fieldBytes(1, [...fieldStr(3, "file:///r"), ...fieldBytes(2, fieldStr(1, "tool"))]),
      ...fieldBytes(2, [...fieldStr(1, "a.ts"), ...fieldBytes(2, fieldBytes(1, [1, 5, 2]))]),
    ]);
    expect(() => parseScipOrSyagIndexV2(invRange3, "scip_protobuf_v1")).toThrow(/INVERTED_SCIP_RANGE/);

    const invRange4 = Buffer.from([
      ...fieldBytes(1, [...fieldStr(3, "file:///r"), ...fieldBytes(2, fieldStr(1, "tool"))]),
      ...fieldBytes(2, [...fieldStr(1, "a.ts"), ...fieldBytes(2, fieldBytes(1, [5, 0, 2, 1]))]),
    ]);
    expect(() => parseScipOrSyagIndexV2(invRange4, "scip_protobuf_v1")).toThrow(/INVERTED_SCIP_RANGE/);
  });
});
