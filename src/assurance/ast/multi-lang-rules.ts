import { basename, extname } from "node:path";

export type MultiLangRuleIdV1 =
  | "GO001"
  | "GO002"
  | "GO003"
  | "GO004"
  | "GO005"
  | "JAVA001"
  | "JAVA002"
  | "JAVA003"
  | "JAVA004"
  | "JAVA005"
  | "JAVA006"
  | "SQL001"
  | "SQL002"
  | "SQL003"
  | "IAC001"
  | "IAC002"
  | "IAC003"
  | "IAC004"
  | "CPP001"
  | "CPP002"
  | "CPP003"
  | "CPP004"
  | "CS001"
  | "CS002"
  | "CS003"
  | "CS004";

export interface MultiLangIssueV1 {
  readonly rule_id: MultiLangRuleIdV1;
  readonly severity: "high" | "medium";
  readonly validation_status: "VERIFIED" | "LIKELY";
  readonly line: number;
  readonly message: string;
  readonly remediation: string;
}

const HASH_EXTS = new Set([".yaml", ".yml", ".tf", ".dockerfile"]);
const CPP_EXTS = new Set([".c", ".cc", ".cpp", ".h", ".hpp"]);

/**
 * Returns true if `filePath` is covered by Ascout's Go, Java, SQL, C/C++, C#, or IaC/YAML/Dockerfile rule engine.
 */
export function isSupportedMultiLangFileV1(filePath: string): boolean {
  const ext = extname(filePath).toLowerCase();
  if (ext === ".go" || ext === ".java" || ext === ".sql" || ext === ".cs" || CPP_EXTS.has(ext) || HASH_EXTS.has(ext)) {
    return true;
  }
  return /^dockerfile(?:\..+)?$/iu.test(basename(filePath));
}

function stripSlashBlockComments(source: string): string {
  const out: string[] = [];
  let inBlock = false;
  let inLine = false;
  let quote: string | null = null;
  for (let i = 0; i < source.length; i += 1) {
    const ch = source[i]!;
    const next = source[i + 1] ?? "";
    if (ch === "\n") {
      inLine = false;
      out.push("\n");
      continue;
    }
    if (inBlock) {
      if (ch === "*" && next === "/") {
        inBlock = false;
        out.push("  ");
        i += 1;
      } else {
        out.push(" ");
      }
      continue;
    }
    if (inLine) {
      out.push(" ");
      continue;
    }
    if (quote !== null) {
      out.push(ch);
      if (ch === "\\" && next.length > 0 && quote !== "`") {
        out.push(next);
        i += 1;
      } else if (ch === quote) {
        quote = null;
      }
      continue;
    }
    if (ch === "/" && next === "/") {
      inLine = true;
      out.push("  ");
      i += 1;
      continue;
    }
    if (ch === "/" && next === "*") {
      inBlock = true;
      out.push("  ");
      i += 1;
      continue;
    }
    if (ch === '"' || ch === "'" || ch === "`") quote = ch;
    out.push(ch);
  }
  return out.join("");
}

function stripLineComment(line: string, marker: string): string {
  let quote: string | null = null;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i]!;
    if (quote !== null) {
      if (ch === "\\" && i + 1 < line.length) i += 1;
      else if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      continue;
    }
    if (line.startsWith(marker, i)) return line.slice(0, i);
  }
  return line;
}

function analyzeGo(filePath: string, codeLines: readonly string[], out: MultiLangIssueV1[]): void {
  if (/_test\.go$/iu.test(filePath)) return;
  const loopBraceStack: number[] = [];
  let braceDepth = 0;

  for (let i = 0; i < codeLines.length; i += 1) {
    const lineNo = i + 1;
    const line = codeLines[i]!;
    const trim = line.trim();
    if (trim.length === 0) continue;

    if (/\b(?:Query|QueryRow|Exec)(?:Context)?\s*\([^)]*(?:\+|fmt\.Sprintf\s*\()/u.test(line)) {
      out.push({
        rule_id: "GO001",
        severity: "high",
        validation_status: "VERIFIED",
        line: lineNo,
        message: "Dynamic SQL concatenation or fmt.Sprintf passed to database query execution.",
        remediation: "Pass parameterized SQL placeholders ($1, ?) and separate query arguments.",
      });
    }
    if (/exec\.Command\s*\(\s*["'](?:sh|bash)["']\s*,\s*["']-c["']\s*,\s*(?!["'])/u.test(line)) {
      out.push({
        rule_id: "GO002",
        severity: "high",
        validation_status: "VERIFIED",
        line: lineNo,
        message: "Shell invocation exec.Command(\"sh\", \"-c\", ...) with non-literal argument risks command injection.",
        remediation: "Invoke the target executable directly with exec.Command(bin, arg1, arg2) without a shell.",
      });
    }
    const goCtxWindow = [codeLines[i - 1] ?? "", line, filePath].join(" ");
    const goTlsInsecure = /\bInsecureSkipVerify\s*:\s*true\b/u.test(line);
    const goWeakCrypto =
      /\b(?:md5|sha1)\.(?:New|Sum)\s*\(/u.test(line) &&
      /(?:password|secret|token|auth|hmac|sign|cred|key|session)/iu.test(goCtxWindow) &&
      !/(?:checksum|etag|cache|uuid)/iu.test(goCtxWindow);
    if (goTlsInsecure || goWeakCrypto) {
      out.push({
        rule_id: "GO005",
        severity: "high",
        validation_status: "VERIFIED",
        line: lineNo,
        message: goTlsInsecure
          ? "Go TLS configuration sets InsecureSkipVerify: true, disabling server certificate verification."
          : "Weak Go cryptographic hash (crypto/md5 or crypto/sha1) used in security-sensitive context.",
        remediation: goTlsInsecure
          ? "Remove InsecureSkipVerify: true and verify server certificates with a configured RootCAs pool."
          : "Use crypto/sha256, crypto/hmac, or golang.org/x/crypto/bcrypt/argon2 instead of MD5/SHA-1.",
      });
    }
    if (/^\s*_\s*=\s*.*\.\s*(?:Close|Write|Exec|Remove|Chmod|Setenv)\s*\(/u.test(line)) {
      out.push({
        rule_id: "GO003",
        severity: "medium",
        validation_status: "VERIFIED",
        line: lineNo,
        message: "Error return value explicitly discarded on critical Go I/O or execution call.",
        remediation: "Check and handle the returned error explicitly instead of assigning it to '_'.",
      });
    }

    if (/^\s*for\b.*\{/u.test(trim)) {
      loopBraceStack.push(braceDepth);
    }
    if (loopBraceStack.length > 0 && /^\s*defer\s+/u.test(trim)) {
      out.push({
        rule_id: "GO004",
        severity: "medium",
        validation_status: "VERIFIED",
        line: lineNo,
        message: "'defer' inside a Go 'for' loop defers cleanup until function exit, risking resource exhaustion.",
        remediation: "Extract the loop body into a helper function or close resources explicitly at each iteration.",
      });
    }

    for (const ch of line) {
      if (ch === "{") braceDepth += 1;
      else if (ch === "}") {
        braceDepth = Math.max(0, braceDepth - 1);
        if (loopBraceStack.length > 0 && braceDepth <= loopBraceStack[loopBraceStack.length - 1]!) {
          loopBraceStack.pop();
        }
      }
    }
  }
}

function analyzeJava(filePath: string, codeLines: readonly string[], out: MultiLangIssueV1[]): void {
  if (/Test\.java$/iu.test(filePath)) return;
  for (let i = 0; i < codeLines.length; i += 1) {
    const lineNo = i + 1;
    const line = codeLines[i]!;
    const trim = line.trim();
    if (trim.length === 0) continue;

    if (/\.\s*(?:executeQuery|executeUpdate|execute)\s*\([^)]*\+/u.test(line)) {
      out.push({
        rule_id: "JAVA001",
        severity: "high",
        validation_status: "VERIFIED",
        line: lineNo,
        message: "SQL string concatenation inside Statement execution risks SQL injection.",
        remediation: "Use PreparedStatement with '?' bind parameters.",
      });
    }
    const runtimeExec = /Runtime\.getRuntime\s*\(\s*\)\s*\.exec\s*\(\s*([^)]+)\)/u.exec(line);
    const processBuilderShell =
      /\bnew\s+ProcessBuilder\s*\([^)]*"(?:sh|bash|cmd(?:\.exe)?)"\s*,\s*"(?:-c|\/c)"\s*,\s*(?!")/iu.test(line);
    if ((runtimeExec !== null && !/^"[^"]*"$/u.test(runtimeExec[1]!.trim())) || processBuilderShell) {
      out.push({
        rule_id: "JAVA002",
        severity: "high",
        validation_status: "VERIFIED",
        line: lineNo,
        message: "Dynamic argument passed to Java Runtime.getRuntime().exec() or shell ProcessBuilder risks command injection.",
        remediation: "Use ProcessBuilder with a fixed executable and discrete validated argument strings without invoking a shell.",
      });
    }
    const nextTrim = codeLines[i + 1]?.trim() ?? "";
    if (/catch\s*\([^)]+\)\s*\{\s*\}/u.test(trim) || (/catch\s*\([^)]+\)\s*\{\s*$/u.test(trim) && nextTrim === "}")) {
      out.push({
        rule_id: "JAVA003",
        severity: "medium",
        validation_status: "VERIFIED",
        line: lineNo,
        message: "Empty catch block silently swallows Java exception.",
        remediation: "Log the exception cleanly or wrap and rethrow it.",
      });
    }
    if (/(?:\b[A-Za-z_]\w*\s*(?:==|!=)\s*"[^"]*"|"[^"]*"\s*(?:==|!=)\s*\b[A-Za-z_]\w*)/u.test(line)) {
      out.push({
        rule_id: "JAVA004",
        severity: "medium",
        validation_status: "VERIFIED",
        line: lineNo,
        message: "Java string reference compared with '==' or '!=' instead of .equals().",
        remediation: "Use Objects.equals(a, b) or literal.equals(value).",
      });
    }
    if (/\.(?:readObject|readUnshared)\s*\(/u.test(line) || /\bnew\s+XMLDecoder\s*\(/u.test(line)) {
      out.push({
        rule_id: "JAVA005",
        severity: "high",
        validation_status: "VERIFIED",
        line: lineNo,
        message: "Unsafe Java deserialization (ObjectInputStream.readObject/XMLDecoder) without ObjectInputFilter allows arbitrary gadget RCE.",
        remediation: "Avoid Java native serialization for untrusted data; use JSON/Protobuf or enforce a strict ObjectInputFilter allowlist.",
      });
    }
    const javaCtxWindow = [codeLines[i - 1] ?? "", line, filePath].join(" ");
    const javaTlsBypass =
      /\bALLOW_ALL_HOSTNAME_VERIFIER\b/u.test(line) ||
      (/checkServerTrusted\s*\(/u.test(line) && /\{\s*\}/u.test(`${line} ${nextTrim}`));
    const javaWeakHash =
      /MessageDigest\.getInstance\s*\(\s*"(?:MD5|SHA-?1)"\s*\)/iu.test(line) &&
      /(?:password|secret|token|auth|hmac|sign|cred|key)/iu.test(javaCtxWindow) &&
      !/(?:checksum|etag|cache|uuid)/iu.test(javaCtxWindow);
    if (javaTlsBypass || javaWeakHash) {
      out.push({
        rule_id: "JAVA006",
        severity: "high",
        validation_status: "VERIFIED",
        line: lineNo,
        message: javaTlsBypass
          ? "Java TLS certificate or hostname verification bypassed."
          : "Weak cryptographic MessageDigest algorithm (MD5/SHA-1) used in Java security-sensitive context.",
        remediation: javaTlsBypass
          ? "Validate server certificates and hostnames using the platform TrustManager and HttpsURLConnection defaults."
          : "Use SHA-256 or PBKDF2WithHmacSHA256 for cryptographic operations.",
      });
    }
  }
}

function analyzeSql(source: string, out: MultiLangIssueV1[]): void {
  const commentFree = stripSlashBlockComments(source)
    .split("\n")
    .map((l) => stripLineComment(l, "--"))
    .join("\n");
  const lines = commentFree.replace(/'(?:''|[^'])*'/gu, (m) => m.replace(/;/gu, " ")).split("\n");

  let stmtBuf = "";
  let stmtLine = 1;
  const flushStmt = (): void => {
    const clean = stmtBuf.trim();
    stmtBuf = "";
    if (clean.length === 0) return;

    if (/\b(?:DELETE\s+FROM|UPDATE\s+[\w."`]+\s+SET)\b/iu.test(clean) && !/\bWHERE\b/iu.test(clean)) {
      out.push({
        rule_id: "SQL001",
        severity: "high",
        validation_status: "VERIFIED",
        line: stmtLine,
        message: "Unbounded DELETE or UPDATE statement without a WHERE clause.",
        remediation: "Add an explicit WHERE predicate or limit scope intentionally.",
      });
    }
    if (/\bDROP\s+TABLE\b(?!\s+IF\s+EXISTS\b)|\bTRUNCATE\s+TABLE\b/iu.test(clean)) {
      out.push({
        rule_id: "SQL002",
        severity: "medium",
        validation_status: "VERIFIED",
        line: stmtLine,
        message: "Destructive unguarded DROP TABLE or TRUNCATE TABLE in SQL script.",
        remediation: "Guard migrations cleanly (DROP TABLE IF EXISTS) and confirm destructive intent.",
      });
    }
    if (/\bGRANT\s+ALL\b.*\bTO\s+(?:PUBLIC\b|['"]?%['"]?(?![\w%]))/iu.test(clean)) {
      out.push({
        rule_id: "SQL003",
        severity: "high",
        validation_status: "VERIFIED",
        line: stmtLine,
        message: "Over-broad GRANT ALL privilege assigned to PUBLIC or wildcard host.",
        remediation: "Grant least-privilege permissions only to specific database roles.",
      });
    }
  };

  for (let i = 0; i < lines.length; i += 1) {
    const raw = lines[i]!;
    if (stmtBuf.trim().length === 0 && raw.trim().length > 0) stmtLine = i + 1;
    const parts = raw.split(";");
    stmtBuf += ` ${parts[0]!}`;
    for (let p = 1; p < parts.length; p += 1) {
      flushStmt();
      stmtLine = i + 1;
      stmtBuf = parts[p]!;
    }
  }
  flushStmt();
}

function analyzeIac(filePath: string, source: string, out: MultiLangIssueV1[]): void {
  const isDockerfile =
    extname(filePath).toLowerCase() === ".dockerfile" || /^dockerfile(?:\..+)?$/iu.test(basename(filePath));
  const lines = source.split("\n").map((l) => stripLineComment(l, "#"));
  let runBlockIndent = -1;

  for (let i = 0; i < lines.length; i += 1) {
    const lineNo = i + 1;
    const line = lines[i]!;
    const trim = line.trim();
    if (trim.length === 0) continue;

    if (/\b(?:privileged|hostNetwork|hostPID|allowPrivilegeEscalation)\s*:\s*true\b/iu.test(trim)) {
      out.push({
        rule_id: "IAC001",
        severity: "high",
        validation_status: "VERIFIED",
        line: lineNo,
        message: "Container or host privilege escalation enabled in IaC manifest.",
        remediation: "Set privileged/hostNetwork/hostPID/allowPrivilegeEscalation to false.",
      });
    }
    if (
      /0\.0\.0\.0\/0/u.test(trim) ||
      /(?:^|\s)(?:Action|actions)\s*[:=]\s*(?:\[\s*)?["']\*["']/iu.test(trim)
    ) {
      out.push({
        rule_id: "IAC002",
        severity: "high",
        validation_status: "VERIFIED",
        line: lineNo,
        message: "Overly permissive 0.0.0.0/0 CIDR ingress or wildcard '*' IAM action.",
        remediation: "Restrict CIDR ranges and specify explicit least-privilege IAM actions.",
      });
    }
    if (
      isDockerfile &&
      (/\bFROM\s+[^\s:@]+:latest\b/iu.test(trim) ||
        /\bUSER\s+root\b/iu.test(trim) ||
        /\b(?:curl|wget)\b[^|]*\|\s*(?:sh|bash)\b/iu.test(trim))
    ) {
      out.push({
        rule_id: "IAC003",
        severity: "high",
        validation_status: "VERIFIED",
        line: lineNo,
        message: "Unsafe Dockerfile instruction (:latest mutable tag, USER root, or piped remote shell).",
        remediation: "Pin immutable image digests (@sha256:...), run as a non-root USER, and verify downloads explicitly.",
      });
    }

    if (!isDockerfile) {
      const indent = line.search(/\S/u);
      if (runBlockIndent >= 0 && indent <= runBlockIndent) {
        runBlockIndent = -1;
      }
      if (/^uses:\s*[\w./-]+@(?:main|master)\b/iu.test(trim.replace(/^-\s+/u, ""))) {
        out.push({
          rule_id: "IAC004",
          severity: "high",
          validation_status: "VERIFIED",
          line: lineNo,
          message: "GitHub Action pinned to mutable branch ref (@main or @master) instead of full commit SHA.",
          remediation: "Pin external GitHub Actions strictly to a full 40-character commit SHA.",
        });
      }
      const runLine = /^(?:-\s+)?run:\s*(.*)$/u.exec(trim);
      if (runLine !== null) {
        const inlineCmd = runLine[1]!;
        if (/^[|>][+-]?$/u.test(inlineCmd)) {
          runBlockIndent = line.indexOf("run:");
        } else if (/\$\{\{\s*github\.event\./u.test(inlineCmd)) {
          out.push({
            rule_id: "IAC004",
            severity: "high",
            validation_status: "VERIFIED",
            line: lineNo,
            message: "Untrusted github.event context interpolated directly in GitHub Actions 'run:' script.",
            remediation: "Bind the expression through an intermediate env variable instead of inline template expansion.",
          });
        }
      } else if (runBlockIndent >= 0 && /\$\{\{\s*github\.event\./u.test(trim)) {
        out.push({
          rule_id: "IAC004",
          severity: "high",
          validation_status: "VERIFIED",
          line: lineNo,
          message: "Untrusted github.event context interpolated directly inside GitHub Actions 'run:' block.",
          remediation: "Pass untrusted event inputs via step env variables and double-quote them cleanly.",
        });
      }
    }
  }
}

function analyzeCpp(
  filePath: string,
  rawLines: readonly string[],
  codeLines: readonly string[],
  out: MultiLangIssueV1[],
): void {
  const testFile = /(?:^|\/)(?:tests?|__tests__)\/|_(?:test)\.(?:c|cc|cpp|h|hpp)$/iu.test(filePath);
  for (let i = 0; i < codeLines.length; i += 1) {
    const code = codeLines[i]!.trim();
    const raw = rawLines[i] ?? "";
    const lineNo = i + 1;
    if (code.length === 0) continue;

    // CPP001: Unbounded C/C++ string/buffer copy APIs (strcpy/strcat/gets/sprintf)
    if (!testFile && (/\b(?:strcpy|strcat|gets)\s*\(/u.test(code) || /\bsprintf\s*\(/u.test(code))) {
      out.push({
        rule_id: "CPP001",
        severity: "high",
        validation_status: "VERIFIED",
        line: lineNo,
        message: "Unbounded C/C++ buffer copy function (strcpy/strcat/gets/sprintf) risks stack/heap buffer overflow.",
        remediation: "Replace with bounds-checked alternatives (snprintf, strncpy_s, fgets, or std::string).",
      });
    }

    // CPP002: OS command injection via system() / popen() with non-literal argument
    const sysCall = /\b(?:system|popen)\s*\(\s*([^)]+)\)/u.exec(code);
    if (!testFile && sysCall !== null) {
      const firstArg = sysCall[1]!.split(",")[0]!.trim();
      if (!/^"[^"]*"$/u.test(firstArg) && firstArg !== "NULL" && firstArg !== "nullptr") {
        out.push({
          rule_id: "CPP002",
          severity: "high",
          validation_status: "VERIFIED",
          line: lineNo,
          message: "Non-literal command passed into C/C++ system()/popen() shell execution sink.",
          remediation: "Avoid invoking a shell; use execve/posix_spawn with fixed executable paths and validated argv arrays.",
        });
      }
    }

    // CPP003: Non-literal format string passed to printf/fprintf/syslog/snprintf
    const fmtCallHead = /\b(printf|fprintf|sprintf|snprintf|syslog)\s*\(/u.exec(code);
    if (!testFile && fmtCallHead !== null) {
      const argsRaw = code.slice(fmtCallHead.index + fmtCallHead[0].length);
      const args: string[] = [];
      let cur = "";
      let depth = 0;
      let q: string | null = null;
      for (let idx = 0; idx < argsRaw.length; idx += 1) {
        const ch = argsRaw[idx]!;
        if (q !== null) {
          cur += ch;
          if (ch === "\\" && idx + 1 < argsRaw.length) {
            idx += 1;
            cur += argsRaw[idx]!;
          } else if (ch === q) q = null;
          continue;
        }
        if (ch === '"' || ch === "'") {
          q = ch;
          cur += ch;
        } else if (ch === "(") {
          depth += 1;
          cur += ch;
        } else if (ch === ")") {
          if (depth === 0) break;
          depth -= 1;
          cur += ch;
        } else if (ch === "," && depth === 0) {
          args.push(cur.trim());
          cur = "";
        } else {
          cur += ch;
        }
      }
      if (cur.trim().length > 0) args.push(cur.trim());
      const fnName = fmtCallHead[1]!;
      const fmtIdx = fnName === "fprintf" || fnName === "sprintf" || fnName === "syslog" ? 1 : fnName === "snprintf" ? 2 : 0;
      const fmtArg = args[fmtIdx];
      if (fmtArg !== undefined && fmtArg.length > 0 && !/^(?:L|u8|u|U)?"/u.test(fmtArg)) {
        out.push({
          rule_id: "CPP003",
          severity: "high",
          validation_status: "VERIFIED",
          line: lineNo,
          message: "Non-literal format string passed to formatted output function risks format-string vulnerability.",
          remediation: 'Pass a fixed string literal format specifier such as printf("%s", value).',
        });
      }
    }

    // CPP004: Unchecked memcpy length / raw atoi-to-allocation sizing without bounds check
    const memcpyCall = /\bmemcpy\s*\([^,]+,\s*[^,]+,\s*([^)]+)\)/u.exec(code);
    if (!testFile && memcpyCall !== null) {
      const lenExpr = memcpyCall[1]!.trim();
      const prevWindow = [codeLines[i - 2] ?? "", codeLines[i - 1] ?? "", raw].join(" ");
      const hasBoundsGuard =
        /\bsizeof\s*\(/u.test(lenExpr) ||
        /^\d+$/u.test(lenExpr) ||
        /\b(?:min|std::min)\s*\(/u.test(lenExpr) ||
        /(?:<=|<|>|>=)\s*\w+|\bif\s*\([^)]*(?:len|size|n|count)/u.test(prevWindow);
      if (!hasBoundsGuard) {
        out.push({
          rule_id: "CPP004",
          severity: "medium",
          validation_status: "LIKELY",
          line: lineNo,
          message: `Unbounded or unchecked length expression '${lenExpr}' passed to memcpy().`,
          remediation: "Validate length against destination buffer capacity or use std::min(len, sizeof(dst)).",
        });
      }
    }
  }
}

function analyzeCSharp(
  filePath: string,
  rawLines: readonly string[],
  codeLines: readonly string[],
  out: MultiLangIssueV1[],
): void {
  const testFile = /(?:^|\/)(?:tests?|__tests__)\/|(?:Tests?|Spec)\.cs$/iu.test(filePath);
  for (let i = 0; i < codeLines.length; i += 1) {
    const code = codeLines[i]!.trim();
    const raw = rawLines[i] ?? "";
    const lineNo = i + 1;
    if (code.length === 0) continue;

    // CS001: SQL injection via SqlCommand / ExecuteSqlRaw / CommandText concatenation or $"..." interpolation
    if (
      !testFile &&
      (/\b(?:SqlCommand|ExecuteSqlRaw(?:Async)?|FromSqlRaw)\s*\(/u.test(code) || /\.CommandText\s*=/u.test(code)) &&
      (/\$\s*"/u.test(raw) || /\+\s*[A-Za-z_]/u.test(code)) &&
      !/Parameters\.Add/u.test([raw, rawLines[i + 1] ?? "", rawLines[i + 2] ?? ""].join(" "))
    ) {
      out.push({
        rule_id: "CS001",
        severity: "high",
        validation_status: "VERIFIED",
        line: lineNo,
        message: "Dynamic SQL query built via C# string interpolation or concatenation inside ADO.NET/EF raw sink.",
        remediation: "Use SqlCommand.Parameters.AddWithValue / DbParameter bindings or FromSqlInterpolated.",
      });
    }

    // CS002: Unsafe .NET BinaryFormatter / NetDataContractSerializer / TypeNameHandling.All
    if (
      !testFile &&
      (/\b(?:BinaryFormatter|NetDataContractSerializer|SoapFormatter)\b/u.test(code) ||
        /\bTypeNameHandling\s*\.\s*(?:All|Auto|Objects)\b/u.test(code))
    ) {
      out.push({
        rule_id: "CS002",
        severity: "high",
        validation_status: "VERIFIED",
        line: lineNo,
        message: "Unsafe .NET polymorphic deserialization (BinaryFormatter or TypeNameHandling.All/Auto) enables RCE.",
        remediation: "Use System.Text.Json with closed DTO types instead of BinaryFormatter or TypeNameHandling.",
      });
    }

    // CS003: OS Command injection via Process.Start with shell + dynamic args
    if (
      !testFile &&
      /\bProcess\.Start\s*\(/u.test(code) &&
      (/"(?:cmd(?:\.exe)?|sh|bash|powershell(?:\.exe)?)"/iu.test(raw) || /\$\s*"/u.test(raw) || /\+\s*[A-Za-z_]/u.test(code)) &&
      (/\$\s*"/u.test(raw) || /\+/u.test(code) || /,\s*[A-Za-z_][\w.]*\s*\)/u.test(code))
    ) {
      out.push({
        rule_id: "CS003",
        severity: "high",
        validation_status: "VERIFIED",
        line: lineNo,
        message: "Dynamic command argument passed to C# Process.Start() shell/process sink.",
        remediation: "Use ProcessStartInfo with UseShellExecute = false and populate ArgumentList cleanly.",
      });
    }

    // CS004: Disabled TLS validation or weak MD5/SHA1 in security context
    const csHashCtx = [rawLines[i - 1] ?? "", raw, filePath].join(" ");
    const isTlsBypass =
      /\bServerCertificateCustomValidationCallback\s*=/u.test(code) && /=>\s*true\b/u.test(code);
    const isDangerousAccept = /\bDangerousAcceptAnyServerCertificateValidator\b/u.test(code);
    const isWeakHash =
      /\b(?:MD5|SHA1)\.Create\s*\(/u.test(code) &&
      /(?:password|secret|token|auth|hmac|sign|cred|key)/iu.test(csHashCtx) &&
      !/(?:checksum|etag|cache|filehash|uuid)/iu.test(csHashCtx);
    if (!testFile && (isTlsBypass || isDangerousAccept || isWeakHash)) {
      out.push({
        rule_id: "CS004",
        severity: "high",
        validation_status: "VERIFIED",
        line: lineNo,
        message: isWeakHash
          ? "Weak cryptographic hash (MD5/SHA1.Create) used in C# security-sensitive context."
          : ".NET TLS server certificate validation bypassed unconditionally.",
        remediation: isWeakHash
          ? "Use SHA256.Create(), HMACSHA256, or Rfc2898DeriveBytes/Argon2 for security operations."
          : "Remove unconditional certificate trust bypass and validate against trusted certificates.",
      });
    }
  }
}

/**
 * Analyzes Go, Java, SQL, C/C++, C#, Terraform, YAML, and Dockerfile files for deterministic security
 * and reliability defects on changed lines.
 */
export function findMultiLangIssuesV1(filePath: string, source: string): readonly MultiLangIssueV1[] {
  if (!isSupportedMultiLangFileV1(filePath)) return [];
  const ext = extname(filePath).toLowerCase();
  const out: MultiLangIssueV1[] = [];
  if (ext === ".go") {
    analyzeGo(filePath, stripSlashBlockComments(source).split("\n"), out);
  } else if (ext === ".java") {
    analyzeJava(filePath, stripSlashBlockComments(source).split("\n"), out);
  } else if (ext === ".sql") {
    analyzeSql(source, out);
  } else if (ext === ".cs") {
    analyzeCSharp(filePath, source.split("\n"), stripSlashBlockComments(source).split("\n"), out);
  } else if (CPP_EXTS.has(ext)) {
    analyzeCpp(filePath, source.split("\n"), stripSlashBlockComments(source).split("\n"), out);
  } else {
    analyzeIac(filePath, source, out);
  }
  return out;
}
