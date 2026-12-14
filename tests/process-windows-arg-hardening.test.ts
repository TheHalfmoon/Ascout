import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { describe, expect, it } from "vitest";

import {
  quoteWindowsArgV1,
  windowsCommandLineV1,
} from "../src/assurance/containment/windows-task-sandbox.js";
import { ProcessControlError, runProcess } from "../src/process.js";

describe("Windows batch & cross-spawn argument injection hardening", () => {
  it("quotes backslashes before quotes and trailing backslashes with spaces losslessly", () => {
    expect(quoteWindowsArgV1('a\\"b')).toBe('"a\\\\\\"b"');
    expect(quoteWindowsArgV1("dir\\")).toBe("dir\\");
    expect(quoteWindowsArgV1("a dir\\")).toBe('"a dir\\\\"');
    expect(quoteWindowsArgV1('foo"&echo pwn')).toBe('"foo\\"&echo pwn"');
  });

  it("rejects Windows cmd shell metacharacters in batch file paths and batch arguments", () => {
    if (process.platform !== "win32") {
      // Contract still holds on non-win32 platforms for explicit win32 command-line helper
      expect(() => windowsCommandLineV1("C:\\dir\\a&whoami.cmd", ["ok"])).toThrow(/metacharacters/u);
      return;
    }
    expect(() => windowsCommandLineV1("C:\\dir\\a&whoami.cmd", ["ok"])).toThrow(/metacharacters/u);
    expect(() => windowsCommandLineV1("C:\\dir\\tool.bat", ["safe", "bad&echo pwn"])).toThrow(/metacharacters/u);
    expect(() => windowsCommandLineV1("C:\\dir\\tool.cmd", ["safe", "a|calc"])).toThrow(/metacharacters/u);
    expect(() => windowsCommandLineV1("C:\\dir\\tool.cmd", ["safe", "%OS%"])).toThrow(/metacharacters/u);
  });

  it.runIf(process.platform === "win32")(
    "blocks batch metacharacter injection in runProcess while permitting clean .exe and .cmd launches",
    async () => {
      const dir = mkdtempSync(join(tmpdir(), "ascout-win-hardening-"));
      try {
        const shim = join(dir, "echo-shim.cmd");
        const sentinel = join(dir, "injected.txt");
        writeFileSync(shim, "@echo off\r\necho %1\r\n", "utf8");

        await expect(
          runProcess({
            file: shim,
            argv: [`safe"&echo pwned > "${sentinel}"`],
            cwd: dir,
            timeout_ms: 5_000,
            termination_grace_ms: 500,
            capture_cap_bytes: 8192,
          }),
        ).rejects.toBeInstanceOf(ProcessControlError);

        await expect(
          runProcess({
            file: join(dir, "a&echo.cmd"),
            argv: ["ok"],
            cwd: dir,
            timeout_ms: 5_000,
            termination_grace_ms: 500,
            capture_cap_bytes: 8192,
          }),
        ).rejects.toBeInstanceOf(ProcessControlError);

        await expect(
          runProcess({
            file: shim,
            argv: ["!PATH!"],
            cwd: dir,
            timeout_ms: 5_000,
            termination_grace_ms: 500,
            capture_cap_bytes: 8192,
          }),
        ).rejects.toBeInstanceOf(ProcessControlError);

        const cleanBat = await runProcess({
          file: shim,
          argv: ["hello_ascout"],
          cwd: dir,
          timeout_ms: 5_000,
          termination_grace_ms: 500,
          capture_cap_bytes: 8192,
        });
        expect(cleanBat.outcome).toBe("exited");
        expect(cleanBat.exit_code).toBe(0);
        expect(cleanBat.stdout.bytes.toString("utf8").replace(/"/gu, "").trim()).toBe("hello_ascout");

        // Direct .exe invocation passes metacharacter strings safely as literal argv without cmd.exe
        const cleanExe = await runProcess({
          file: process.execPath,
          argv: ["-e", "process.stdout.write(process.argv[1])", "literal&safe|arg"],
          cwd: dir,
          timeout_ms: 5_000,
          termination_grace_ms: 500,
          capture_cap_bytes: 8192,
        });
        expect(cleanExe.outcome).toBe("exited");
        expect(cleanExe.exit_code).toBe(0);
        expect(cleanExe.stdout.bytes.toString("utf8")).toBe("literal&safe|arg");
      } finally {
        rmSync(dir, { recursive: true, force: true });
      }
    },
  );
});
