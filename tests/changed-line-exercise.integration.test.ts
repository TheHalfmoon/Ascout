import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";

import type { LcovLinePoint } from "../src/coverage/lcov.js";
import type { GitChangedFile } from "../src/git.js";
import { buildChangedLineExercise, isTypeOnlyTypeScriptSource } from "../src/exercise.js";

function changed(
  path: string,
  ranges: readonly (readonly [number, number])[],
  overrides: Partial<GitChangedFile> = {},
): GitChangedFile {
  return {
    path,
    change_kind: "modified",
    line_semantics: "text",
    changed_new_line_ranges: ranges,
    ...overrides,
  };
}

function point(path: string, line: number, count: number): LcovLinePoint {
  return { path, line, count, instrumented: true };
}

describe("T055 changed executable exercise intersection", () => {
  it("intersects only instrumented changed lines and preserves strict execution counts", () => {
    const exercise = buildChangedLineExercise(
      [
        changed("src/a.ts", [[1, 4]]),
        changed("src/b.ts", [[10, 11]]),
        changed("README.md", [[1, 2]]),
        changed("tests/a.test.ts", [[1, 3]]),
        changed("src/types.d.ts", [[1, 2]]),
        changed("assets/logo.bin", [], { change_kind: "type_changed", line_semantics: "binary_or_non_line" }),
        changed("src/removed.ts", [], { change_kind: "deleted", line_semantics: "deleted_only" }),
      ],
      [
        point("src/a.ts", 1, 3),
        point("src/a.ts", 2, 0),
        point("src/a.ts", 9, 7),
      ],
      "test",
    );

    expect(exercise.records).toEqual([
      {
        path: "src/a.ts",
        line: 1,
        state: "EXERCISED",
        execution_count: 3,
        source_task_ids: ["test"],
      },
      {
        path: "src/a.ts",
        line: 2,
        state: "NOT_EXERCISED",
        execution_count: 0,
        source_task_ids: ["test"],
      },
      {
        path: "src/b.ts",
        line: 10,
        state: "UNRESOLVED",
        execution_count: null,
        source_task_ids: ["test"],
        reason: "coverage_source_mapping_unresolved",
      },
      {
        path: "src/b.ts",
        line: 11,
        state: "UNRESOLVED",
        execution_count: null,
        source_task_ids: ["test"],
        reason: "coverage_source_mapping_unresolved",
      },
    ]);
    expect(exercise).toMatchObject({
      changed_executable_lines: 4,
      exercised_lines: 1,
      not_exercised_lines: 1,
      unresolved_lines: 2,
      changed_files_with_zero_exercised_lines: 1,
    });
  });

  it("does not invent executable records for changed lines absent from an otherwise related LCOV file", () => {
    const exercise = buildChangedLineExercise(
      [changed("src/a.ts", [[5, 7]])],
      [point("src/a.ts", 5, 1), point("src/a.ts", 9, 1)],
      "test",
    );

    expect(exercise.records).toEqual([
      {
        path: "src/a.ts",
        line: 5,
        state: "EXERCISED",
        execution_count: 1,
        source_task_ids: ["test"],
      },
    ]);
    expect(exercise.changed_executable_lines).toBe(1);
    expect(exercise.unresolved_lines).toBe(0);
  });

  it("is deterministic for repeated input points and changed-file ordering", () => {
    const exercise = buildChangedLineExercise(
      [changed("src/z.ts", [[2, 2]]), changed("src/a.ts", [[1, 1]])],
      [point("src/z.ts", 2, 0), point("src/a.ts", 1, 2)],
      "test",
    );

    expect(exercise.records.map(({ path, line }) => `${path}:${line}`)).toEqual(["src/a.ts:1", "src/z.ts:2"]);
  });

  it("skips docs scripts and pure type-only TypeScript files while keeping runtime TS files UNRESOLVED without points", () => {
    const files: Record<string, string> = {
      "src/intelligence/types.ts": [
        "import type { ExerciseV1 } from '../receipt/model.js';",
        "export type Mode = 'fast' | 'deep';",
        "export interface Config { readonly mode: Mode; readonly ok?: ExerciseV1; }",
      ].join("\n"),
      "src/runtime.ts": "export const answer = 42;\n",
    };
    const exercise = buildChangedLineExercise(
      [
        changed("docs/ascout/master-plan/finding-probe.mjs", [[1, 5]]),
        changed("src/intelligence/types.ts", [[1, 3]]),
        changed("src/runtime.ts", [[1, 1]]),
      ],
      [],
      "test",
      undefined,
      undefined,
      (path) => files[path] ?? null,
    );

    expect(exercise.records).toEqual([
      {
        path: "src/runtime.ts",
        line: 1,
        state: "UNRESOLVED",
        execution_count: null,
        source_task_ids: ["test"],
        reason: "coverage_source_mapping_unresolved",
      },
    ]);
    expect(exercise.unresolved_lines).toBe(1);
  });

  it("classifies pure type-only TS forms vs comments, strings, unclosed literals, and runtime statements accurately", () => {
    expect(isTypeOnlyTypeScriptSource("src/a.js", "export type X = number;")).toBe(false);
    expect(isTypeOnlyTypeScriptSource("src/a.ts", "// comment\n/* block /* nested text */ import { type Foo } from './x'\nexport { type Foo } from './x'\n")).toBe(true);
    expect(isTypeOnlyTypeScriptSource("src/a.ts", 'export type Msg = "escaped \\"quote\\"" | \'single\' | `tpl ${string}`\ninterface Box<T extends { k: string }> { items: [T] }\ndeclare const envFlag: boolean;\n')).toBe(true);
    expect(isTypeOnlyTypeScriptSource("src/a.ts", "export type A = string\nexport type B = number")).toBe(true);
    expect(isTypeOnlyTypeScriptSource("src/a.ts", "export type Unclosed = 'oops")).toBe(false);
    expect(isTypeOnlyTypeScriptSource("src/a.ts", "/* unclosed block")).toBe(false);
    expect(isTypeOnlyTypeScriptSource("src/a.ts", "import { val } from './x';")).toBe(false);
    expect(isTypeOnlyTypeScriptSource("src/a.ts", "import './side-effect';")).toBe(false);
    expect(isTypeOnlyTypeScriptSource("src/a.ts", "export { val } from './x';")).toBe(false);
    expect(isTypeOnlyTypeScriptSource("src/a.ts", "export const x = 1;")).toBe(false);
    expect(isTypeOnlyTypeScriptSource("src/a.ts", "type Broken = {")).toBe(false);
    expect(isTypeOnlyTypeScriptSource("src/a.ts", "export { unclosed")).toBe(false);
    expect(isTypeOnlyTypeScriptSource("src/a.ts", "export type A = string\nconsole.log(1)")).toBe(false);
    expect(isTypeOnlyTypeScriptSource("src/a.ts", "export type A = string\n(async () => {})()")).toBe(false);
    expect(isTypeOnlyTypeScriptSource("src/a.ts", "export type A = string\nx = 1")).toBe(false);
    expect(isTypeOnlyTypeScriptSource("src/a.ts", "declare('x');")).toBe(false);
    expect(isTypeOnlyTypeScriptSource("src/a.ts", "declare.init();")).toBe(false);
    expect(isTypeOnlyTypeScriptSource("src/a.ts", "export declare('x');")).toBe(false);
    expect(isTypeOnlyTypeScriptSource("src/a.ts", "import type from './x';")).toBe(false);
    expect(isTypeOnlyTypeScriptSource("src/a.ts", "import type, { a } from './x';")).toBe(false);
    expect(isTypeOnlyTypeScriptSource("src/a.ts", "import { type as Foo } from './x';")).toBe(false);
    expect(isTypeOnlyTypeScriptSource("src/a.ts", "export { type as Foo } from './x';")).toBe(false);
    expect(isTypeOnlyTypeScriptSource("src/a.ts", "type Incomplete\nconst x = 1")).toBe(false);
    expect(isTypeOnlyTypeScriptSource("src/a.ts", "interface Incomplete\nconst x = 1")).toBe(false);
    expect(isTypeOnlyTypeScriptSource("src/a.ts", "import type * as Types from './x'\nexport type { Foo } from './x'\n")).toBe(true);

    const realTypesText = readFileSync(resolve("src/intelligence/types.ts"), "utf8");
    expect(isTypeOnlyTypeScriptSource("src/intelligence/types.ts", realTypesText)).toBe(true);

    const srcDocsEx = buildChangedLineExercise(
      [changed("src/docs/handler.ts", [[1, 1]]), changed("docs/probe.mjs", [[1, 1]])],
      [],
      "test",
      undefined,
      undefined,
      () => "export const handle = () => 1;\n",
    );
    expect(srcDocsEx.records.map((r) => r.path)).toEqual(["src/docs/handler.ts"]);
  });
});
