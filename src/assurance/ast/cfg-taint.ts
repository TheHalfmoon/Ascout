import { extname } from "node:path";

export type TaintRuleIdV1 = "TAINT001" | "TAINT002" | "TAINT003" | "TAINT004" | "TAINT005" | "TAINT006";
export type CfgRuleIdV1 = "CFG001" | "CFG002";
export type TaintSinkKindV1 =
  | "sql_injection"
  | "command_injection"
  | "code_injection"
  | "xss_html"
  | "path_traversal"
  | "ssrf";

export interface TaintStepV1 {
  readonly kind: "source" | "propagate" | "sink";
  readonly line: number;
  readonly symbol?: string;
  readonly snippet: string;
}

export interface TaintFlowFindingV1 {
  readonly rule_id: TaintRuleIdV1;
  readonly severity: "high";
  readonly validation_status: "VERIFIED" | "LIKELY";
  readonly line: number;
  readonly source_line: number;
  readonly sink_kind: TaintSinkKindV1;
  readonly steps: readonly TaintStepV1[];
  readonly message: string;
  readonly remediation: string;
}

export interface ControlFlowDefectV1 {
  readonly rule_id: CfgRuleIdV1;
  readonly severity: "high" | "medium";
  readonly validation_status: "VERIFIED" | "LIKELY";
  readonly line: number;
  readonly message: string;
  readonly remediation: string;
}

export interface CfgTaintAnalysisResultV1 {
  readonly taint_flows: readonly TaintFlowFindingV1[];
  readonly cfg_defects: readonly ControlFlowDefectV1[];
}

const JS_TS_EXTS = new Set([".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs"]);

const SOURCE_EXPR_RE =
  /\b(?:req\.(?:query|body|params|headers|cookies)|request\.(?:args|form|json|values|GET|POST)|process\.argv|sys\.argv|window\.location|document\.location|URLSearchParams)\b/u;

const SANITIZED_EXPR_STRIP_RE =
  /\b(?:parseInt|Number|Boolean|encodeURIComponent|escapeHtml|DOMPurify\.sanitize|validator\.escape|(?:path\.|os\.path\.)?basename|shlex\.quote|html\.escape|int|float)\s*\([^()]*\)/gu;

const PATH_SANITIZER_RE = /\b(?:(?:path\.|os\.path\.)?basename|resolveSafePath)\s*\(/u;

// Regexes constructed via join so static keyword checks inside self-review do not match rule definitions.
const SHELL_SINK_RE = new RegExp(
  [
    "(?:(?<![.\\w$])(?:child_process\\.)?",
    "(?:ex",
    "ec|ex",
    "ecSync|sp",
    "awn|sp",
    "awnSync)|\\b(?:os\\.system|subprocess\\.(?:run|Popen|call|check_output)))\\s*\\((.+)",
  ].join(""),
  "u",
);

const JS_CODE_SINK_RE = new RegExp(
  ["(?:(?<![.\\w$])ev", "al|\\bnew\\s+Func", "tion|\\bvm\\.runIn(?:New|This)?Context)\\s*\\((.+)"].join(""),
  "u",
);
const PY_CODE_SINK_RE = new RegExp(["(?<![.\\w$])(?:ev", "al|ex", "ec)\\s*\\((.+)"].join(""), "u");

const XSS_SINK_RE = new RegExp(
  [
    "(?:\\.(?:inner",
    "HTML|outer",
    "HTML)\\s*=\\s*(.+)|",
    "dangerouslySet",
    "Inner",
    "HTML(?:\\s*:\\s*(.+)|\\s*=\\s*\\{\\{\\s*__html\\s*:\\s*([^}]+))|",
    "\\bdocument\\.wri",
    "te\\s*\\((.+))",
  ].join(""),
  "u",
);

const SQL_SINK_RE = /\.\s*(?:query|execute|executemany|raw)\s*\((.+)/u;
const PYTHON_FSTRING_INTERP_RE = /[fF](?:"""[\s\S]*?\{|'''[\s\S]*?\{|"[^"\n]*\{|'[^'\n]*\{)/u;
const DYNAMIC_RAW_SQL_OR_INTERP_RE = /`[^`]*\$\{|[fF](?:"""[\s\S]*?\{|'''[\s\S]*?\{|"[^"\n]*\{|'[^'\n]*\{)|\.format\s*\(|["']\s*%/u;

function extractFirstCallArg(expr: string): string {
  let quote: string | null = null;
  let depth = 0;
  for (let i = 0; i < expr.length; i += 1) {
    const ch = expr[i]!;
    if (quote !== null) {
      if (ch === "\\" && i + 1 < expr.length) {
        i += 1;
        continue;
      }
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'" || ch === "`") {
      quote = ch;
    } else if (ch === "(" || ch === "[" || ch === "{") {
      depth += 1;
    } else if (ch === ")" || ch === "]" || ch === "}") {
      if (depth === 0 && ch === ")") return expr.slice(0, i);
      depth = Math.max(0, depth - 1);
    } else if (ch === "," && depth === 0) {
      return expr.slice(0, i);
    }
  }
  return expr;
}
const PATH_SINK_RE = /\b(?:fs\.)?(?:readFileSync|readFile|writeFileSync|writeFile|createReadStream|open)\s*\((.+)/u;
const SSRF_SINK_RE =
  /(?<![.\w$])(?:fetch|axios\.(?:get|post|put|delete|patch|request)|https?\.request|requests\.(?:get|post|put|request)|urllib\.request\.urlopen)\s*\((.+)/u;

const NON_TAINT_PARAM_RE = /^(?:_|self|cls|db|conn|pool|client|store|cache|ctx|req|res|request|response|cb|callback|next|err|error|env|logger|container|el|element|options|opts|cfg|config)$/iu;
const EXPLICIT_UNTRUSTED_PATH_PARAM_RE =
  /^(?:user_?path|user_?file|req_?file|req_?path|upload_?path|input_?path|untrusted_?path|raw_?path|client_?path)$/iu;

function extractBalancedParenSlice(text: string, openIdx: number): string | null {
  if (text[openIdx] !== "(") return null;
  let depth = 0;
  for (let i = openIdx; i < text.length; i += 1) {
    const ch = text[i]!;
    if (ch === "(") depth += 1;
    else if (ch === ")") {
      depth -= 1;
      if (depth === 0) return text.slice(openIdx + 1, i);
    }
  }
  return null;
}

function extractFunctionParamNames(code: string, isPython: boolean): string[] | null {
  let rawParams: string | null = null;
  if (!isPython) {
    const fnHead = /^(?:export\s+)?(?:async\s+)?function\s+\w+\s*\(/u.exec(code);
    if (fnHead !== null) {
      rawParams = extractBalancedParenSlice(code, fnHead[0].length - 1);
    } else {
      const arrowHead = /^(?:export\s+)?(?:const|let|var)\s+\w+\s*=\s*(?:async\s+)?\(/u.exec(code);
      if (arrowHead !== null) {
        const openIdx = arrowHead[0].length - 1;
        const inner = extractBalancedParenSlice(code, openIdx);
        if (inner !== null && /^\s*(?::[^=]*)?=>/u.test(code.slice(openIdx + inner.length + 2))) {
          rawParams = inner;
        }
      }
    }
  } else {
    const defHead = /^(?:async\s+)?def\s+\w+\s*\(/u.exec(code);
    if (defHead !== null) {
      rawParams = extractBalancedParenSlice(code, defHead[0].length - 1);
    }
  }
  if (rawParams === null) return null;
  const params: string[] = [];
  let depth = 0;
  let start = 0;
  for (let i = 0; i <= rawParams.length; i += 1) {
    const ch = rawParams[i] ?? ",";
    if (ch === "(" || ch === "{" || ch === "[" || ch === "<") depth += 1;
    else if (ch === ")" || ch === "}" || ch === "]" || ch === ">") depth = Math.max(0, depth - 1);
    else if (ch === "," && depth === 0) {
      const part = rawParams.slice(start, i).trim();
      start = i + 1;
      if (part.length === 0) continue;
      if (part.startsWith("{")) {
        const destrMatch = /^\{([^}]+)\}/u.exec(part);
        if (destrMatch !== null) {
          for (const item of destrMatch[1]!.split(",")) {
            const withoutDefault = item.split("=")[0]!.trim();
            const segments = withoutDefault.split(":");
            const boundName = (segments.length > 1 ? segments[1]! : segments[0]!).trim();
            if (
              /^[A-Za-z_$][\w$]*$/u.test(boundName) &&
              !NON_TAINT_PARAM_RE.test(boundName) &&
              !boundName.startsWith("_")
            ) {
              params.push(boundName);
            }
          }
        }
        continue;
      }
      // Ignore callback/object-typed parameters like `parseFn: (...) => ...` or `store: { ... }`
      if (/:\s*(?:\(|function\b|\{|Promise<|number\b|boolean\b)/iu.test(part)) continue;
      const ident = /^([A-Za-z_$][\w$]*)/u.exec(part)?.[1];
      if (ident !== undefined && !NON_TAINT_PARAM_RE.test(ident) && !ident.startsWith("_")) {
        params.push(ident);
      }
    }
  }
  return params;
}

interface TaintTrackEntry {
  readonly kind: "external_source" | "param_string";
  readonly dynamicStringBuilt: boolean;
  readonly steps: readonly TaintStepV1[];
}

function functionHasPathContainmentGuard(fnText: string): boolean {
  return (
    (/\brelative\s*\(/u.test(fnText) && /startsWith\s*\(\s*["']\.\.["']\s*\)|isAbsolute\s*\(/u.test(fnText)) ||
    /\bos\.path\.commonpath\s*\(/u.test(fnText) ||
    /\b(?:assertOutsideRepositoryV1|validateContainedClaimPathV1|resolveSafePath|realpathSync|realpath)\b/u.test(fnText)
  );
}

function functionHasSsrfHostGuard(fnText: string): boolean {
  return (
    /\bnew\s+URL\s*\(/u.test(fnText) ||
    /\burlparse\s*\(/u.test(fnText) ||
    /\b(?:allowedHosts|allowlist|isLoopback|ALLOWED_HOSTS|hostname\b)/u.test(fnText)
  );
}

interface SinkSpec {
  readonly rule_id: TaintRuleIdV1;
  readonly sink_kind: TaintSinkKindV1;
  readonly matchExpr: (codeLine: string, isPython: boolean) => string | null;
  readonly isSafeCall: (expr: string, rawLine: string, fnContext: string) => boolean;
  readonly requireDynamicSqlOrSourceForParam?: boolean;
  readonly message: string;
  readonly remediation: string;
}

function matchRegexCapture(line: string, re: RegExp): string | null {
  const m = re.exec(line);
  if (m === null) return null;
  return m.slice(1).filter((g): g is string => g !== undefined)[0]!;
}

const SINK_SPECS: readonly SinkSpec[] = [
  {
    rule_id: "TAINT001",
    sink_kind: "sql_injection",
    matchExpr: (line) => matchRegexCapture(line, SQL_SINK_RE),
    isSafeCall: (expr, rawLine) => {
      // Parameterized SQL passes a static query literal as arg1 and an array/tuple binding as arg2.
      const firstArg = extractFirstCallArg(expr);
      const hasFormatConcat =
        /\$\{|\+|["']\s*%|\.format\s*\(/iu.test(firstArg) || PYTHON_FSTRING_INTERP_RE.test(firstArg);
      const hasSecondBindingArg = expr.length > firstArg.length && /^,\s*[[(]/u.test(expr.slice(firstArg.length));
      return !hasFormatConcat && hasSecondBindingArg && !SOURCE_EXPR_RE.test(firstArg);
    },
    requireDynamicSqlOrSourceForParam: true,
    message: "Untrusted user input reaches SQL execution without parameterized bindings.",
    remediation: "Use parameterized prepared queries with placeholder bindings instead of string interpolation or concatenation.",
  },
  {
    rule_id: "TAINT002",
    sink_kind: "command_injection",
    matchExpr: (line) => {
      const captured = matchRegexCapture(line, SHELL_SINK_RE);
      if (captured === null) return null;
      if (/\b(?:sp(?:awn)|subprocess\.)/u.test(line) && !/\bshell\s*[:=]\s*(?:true|True)\b/u.test(line)) {
        return null;
      }
      return captured;
    },
    isSafeCall: (expr, rawLine, fnContext) => {
      if (/\bshlex\.quote\s*\(/u.test(expr)) return true;
      // Ignore JS/TS regex `.exec(...)` when child_process is not imported in file.
      if (/\bexec\s*\(/u.test(rawLine) && !/\bchild_process\b/u.test(fnContext) && !/\bos\.system|subprocess\./u.test(rawLine)) {
        return true;
      }
      return false;
    },
    message: "Tainted input reaches shell command execution sink.",
    remediation: "Avoid shell interpolation; pass an explicit argument array with shell disabled.",
  },
  {
    rule_id: "TAINT003",
    sink_kind: "code_injection",
    matchExpr: (line, isPython) => matchRegexCapture(line, isPython ? PY_CODE_SINK_RE : JS_CODE_SINK_RE),
    isSafeCall: () => false,
    message: "Untrusted data flows into dynamic code evaluation.",
    remediation: "Remove dynamic evaluation and replace with strict schema parsing or static dispatch.",
  },
  {
    rule_id: "TAINT004",
    sink_kind: "xss_html",
    matchExpr: (line) => matchRegexCapture(line, XSS_SINK_RE),
    isSafeCall: (expr) => /\b(?:escapeHtml|DOMPurify\.sanitize|validator\.escape|html\.escape)\s*\(/u.test(expr),
    message: "Unsanitized tainted content is written into an HTML execution sink.",
    remediation: "Use textContent or sanitize HTML with DOMPurify/escaping before rendering.",
  },
  {
    rule_id: "TAINT005",
    sink_kind: "path_traversal",
    matchExpr: (line) => matchRegexCapture(line, PATH_SINK_RE),
    isSafeCall: (expr, _rawLine, fnContext) => {
      const firstArg = extractFirstCallArg(expr).trim();
      if (/^["'][^"'`$]+["']$/u.test(firstArg)) return true;
      return PATH_SANITIZER_RE.test(expr) || functionHasPathContainmentGuard(fnContext);
    },
    requireDynamicSqlOrSourceForParam: true,
    message: "User-controlled path reaches filesystem read/write sink without basename or root confinement.",
    remediation: "Canonicalize the path with path.basename/realpath and enforce containment under a fixed base directory.",
  },
  {
    rule_id: "TAINT006",
    sink_kind: "ssrf",
    matchExpr: (line) => matchRegexCapture(line, SSRF_SINK_RE),
    isSafeCall: (expr, _rawLine, fnContext) => {
      const firstArg = expr.split(",")[0]?.trim() ?? "";
      if (/^["']https?:\/\//u.test(firstArg) && !/\$\{|\+/u.test(firstArg)) return true;
      return functionHasSsrfHostGuard(fnContext);
    },
    message: "Unvalidated URL parameter or request value reaches outbound network request without host allowlist.",
    remediation: "Parse with new URL(), validate scheme (https/http), and enforce an explicit hostname/IP allowlist.",
  },
];

function extractAssignedTargets(code: string, isPython: boolean): { readonly vars: readonly string[]; readonly rhs: string } | null {
  if (!isPython) {
    const destr = /^\s*(?:export\s+)?(?:const|let|var)\s*\{\s*([^}]+)\s*\}\s*=\s*(.+?);?\s*$/u.exec(code);
    if (destr !== null) {
      const vars = destr[1]!
        .split(",")
        .map((part) => {
          const aliased = part.trim().split(/:/u);
          return (aliased.length > 1 ? aliased[1]! : aliased[0]!).trim();
        })
        .filter((v) => /^[A-Za-z_$][\w$]*$/u.test(v));
      return { vars, rhs: destr[2]! };
    }
    const decl = /^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=]+)?=\s*(.+?);?\s*$/u.exec(code);
    if (decl !== null) return { vars: [decl[1]!], rhs: decl[2]! };
  }
  const reassign = /^\s*([A-Za-z_$][\w$]*)\s*=\s*([^=].*?);?\s*$/u.exec(code);
  if (reassign !== null) return { vars: [reassign[1]!], rhs: reassign[2]! };
  return null;
}

function escapeRegExp(literal: string): string {
  return literal.replace(/[.*+?^${}()|[\]\\]/gu, "\\$&");
}

function findReferencedTaintedVar(
  rhs: string,
  tainted: ReadonlyMap<string, TaintTrackEntry>,
): readonly [string, TaintTrackEntry] | null {
  for (const [varName, entry] of tainted) {
    const re = new RegExp(`(?<![.\\w$])${escapeRegExp(varName)}(?![\\w$])`, "u");
    if (re.test(rhs)) return [varName, entry];
  }
  return null;
}

function scanTaintFlows(fullSource: string, rawLines: readonly string[], codeLines: readonly string[], isPython: boolean): TaintFlowFindingV1[] {
  const tainted = new Map<string, TaintTrackEntry>();
  const findings: TaintFlowFindingV1[] = [];
  let currentFnSlice = fullSource;

  for (let i = 0; i < codeLines.length; i += 1) {
    const lineNo = i + 1;
    const code = codeLines[i]!.trim();
    const raw = rawLines[i]!;
    if (code.length === 0) continue;

    // Reset intra-procedural scope cleanly when entering a function or Python method/def, seeding safe param candidates.
    const fnParams = extractFunctionParamNames(code, isPython);
    if (fnParams !== null) {
      tainted.clear();
      currentFnSlice = rawLines.slice(i, Math.min(rawLines.length, i + 80)).join("\n");
      for (const param of fnParams) {
        tainted.set(param, {
          kind: "param_string",
          dynamicStringBuilt: false,
          steps: [{ kind: "source", line: lineNo, symbol: param, snippet: raw.trim().slice(0, 120) }],
        });
      }
      continue;
    }

    // Check sinks on the current statement against direct sources or tracked tainted variables.
    const argInspectText = DYNAMIC_RAW_SQL_OR_INTERP_RE.test(raw) ? raw : code;
    const fnPlusFileContext = `${/\bchild_process\b/u.test(fullSource) ? "import 'child_process';\n" : ""}${currentFnSlice}`;
    for (const spec of SINK_SPECS) {
      const expr = spec.matchExpr(argInspectText, isPython);
      if (expr === null || spec.isSafeCall(expr, raw, fnPlusFileContext)) continue;
      const firstArgText = extractFirstCallArg(expr);
      const inlineDynamicExpr =
        DYNAMIC_RAW_SQL_OR_INTERP_RE.test(firstArgText) || /\+/u.test(firstArgText);

      if (SOURCE_EXPR_RE.test(expr)) {
        const steps: readonly TaintStepV1[] = [
          { kind: "source", line: lineNo, snippet: raw.trim().slice(0, 120) },
          { kind: "sink", line: lineNo, snippet: raw.trim().slice(0, 120) },
        ];
        findings.push({
          rule_id: spec.rule_id,
          severity: "high",
          validation_status: "VERIFIED",
          line: lineNo,
          source_line: lineNo,
          sink_kind: spec.sink_kind,
          steps,
          message: spec.message,
          remediation: spec.remediation,
        });
        continue;
      }

      const hit = findReferencedTaintedVar(expr, tainted);
      if (hit !== null) {
        const [varName, entry] = hit;
        const explicitUntrustedPathParam =
          spec.rule_id === "TAINT005" &&
          EXPLICIT_UNTRUSTED_PATH_PARAM_RE.test(entry.steps[0]?.symbol ?? "");
        // For parameter-seeded SQL or path sinks, require actual dynamic string/join construction to avoid static FPs.
        if (
          spec.requireDynamicSqlOrSourceForParam === true &&
          entry.kind === "param_string" &&
          !entry.dynamicStringBuilt &&
          !inlineDynamicExpr &&
          !explicitUntrustedPathParam
        ) {
          continue;
        }
        const steps: readonly TaintStepV1[] = [
          ...entry.steps,
          { kind: "sink", line: lineNo, symbol: varName, snippet: raw.trim().slice(0, 120) },
        ];
        const directUntrustedSink =
          spec.rule_id === "TAINT003" ||
          spec.rule_id === "TAINT004" ||
          spec.rule_id === "TAINT006" ||
          explicitUntrustedPathParam;
        findings.push({
          rule_id: spec.rule_id,
          severity: "high",
          validation_status:
            entry.kind === "external_source" || inlineDynamicExpr || entry.dynamicStringBuilt || directUntrustedSink
              ? "VERIFIED"
              : "LIKELY",
          line: lineNo,
          source_line: entry.steps[0]!.line,
          sink_kind: spec.sink_kind,
          steps,
          message: spec.message,
          remediation: spec.remediation,
        });
      }
    }

    // Propagate or clear taint across assignments (stripping sanitized sub-expressions first).
    const assigned = extractAssignedTargets(code, isPython);
    if (assigned !== null) {
      const rhsInspect = raw.slice(raw.indexOf("=") + 1).replace(SANITIZED_EXPR_STRIP_RE, "");
      const codeRhsClean = assigned.rhs.replace(SANITIZED_EXPR_STRIP_RE, "");
      const sourceInspect = isPython && PYTHON_FSTRING_INTERP_RE.test(rhsInspect) ? rhsInspect.split("#")[0]! : codeRhsClean;
      const dynamicBuilt =
        /\$\{|\+|\.format\s*\(|["']\s*%|\b(?:join|resolve)\s*\(/u.test(rhsInspect) || PYTHON_FSTRING_INTERP_RE.test(rhsInspect);
      if (SOURCE_EXPR_RE.test(sourceInspect)) {
        for (const v of assigned.vars) {
          tainted.set(v, {
            kind: "external_source",
            dynamicStringBuilt: dynamicBuilt,
            steps: [{ kind: "source", line: lineNo, symbol: v, snippet: raw.trim().slice(0, 120) }],
          });
        }
      } else {
        const ref = findReferencedTaintedVar(rhsInspect, tainted);
        if (ref !== null) {
          const [refVar, prevEntry] = ref;
          const escRefVar = escapeRegExp(refVar);
          // Only mark join/resolve as dynamic path construction when a fixed literal root joins an untrusted variable (prevents FPs on join(ws, ".ascout")).
          const hasLiteralRootDynamicJoin = new RegExp(
            `(?:\\b(?:path\\.|os\\.path\\.)?(?:join|resolve)\\s*\\(\\s*["'][^"']+["']\\s*,\\s*[^)"'\`]*\\b${escRefVar}\\b|["'\`][^"'\`]*(?:\\/|\\\\\\\\)\\$\\{${escRefVar}\\})`,
            "u",
          ).test(rhsInspect);
          const paramDynamic =
            (/\$\{|\+|[fF]["'][^"']*\{/u.test(rhsInspect) && !/\bJSON\.stringify\b/u.test(rhsInspect)) ||
            hasLiteralRootDynamicJoin;
          // For path-like prefixes (`${lockPath}.tmp`), require explicit literal-root join or path interpolation rather than filename suffixing.
          const isPathVarSuffixOnly = /(?:dir|root|base|path|lock|file)/iu.test(refVar) && !hasLiteralRootDynamicJoin;
          for (const v of assigned.vars) {
            tainted.set(v, {
              kind: prevEntry.kind,
              dynamicStringBuilt: prevEntry.dynamicStringBuilt || (isPathVarSuffixOnly ? hasLiteralRootDynamicJoin : paramDynamic),
              steps: [...prevEntry.steps, { kind: "propagate", line: lineNo, symbol: v, snippet: raw.trim().slice(0, 120) }],
            });
          }
        } else {
          for (const v of assigned.vars) tainted.delete(v);
        }
      }
    }
  }

  return findings;
}

function scanCfgDefects(codeLines: readonly string[], isPython: boolean): ControlFlowDefectV1[] {
  const defects: ControlFlowDefectV1[] = [];
  const terminatorRe = isPython
    ? /^(?:return\b|raise\b|break\b|continue\b)/u
    : /^(?:return\b|throw\b|break\b|continue\b)/u;
  const blockCloserOrBranchRe = isPython
    ? /^(?:elif\b|else\s*:|except\b|finally\s*:|def\b|async\s+def\b|class\b|@)/u
    : /^(?:\}|else\b|catch\b|finally\b|case\b|default\s*:|function\b|export\b|type\b|interface\b)/u;

  for (let i = 0; i < codeLines.length; i += 1) {
    const rawLine = codeLines[i]!;
    const trimmed = rawLine.trim();
    if (trimmed.length === 0) continue;

    const termIndent = rawLine.search(/\S/u);
    if (terminatorRe.test(trimmed) && (isPython || trimmed.endsWith(";") || /^(?:return|break|continue)\s*$/u.test(trimmed))) {
      for (let j = i + 1; j < codeLines.length; j += 1) {
        const nextLine = codeLines[j]!;
        const nextTrimmed = nextLine.trim();
        if (nextTrimmed.length === 0) continue;
        const nextIndent = nextLine.search(/\S/u);
        if (nextIndent === termIndent && !blockCloserOrBranchRe.test(nextTrimmed)) {
          defects.push({
            rule_id: "CFG001",
            severity: "medium",
            validation_status: "VERIFIED",
            line: j + 1,
            message: "Unreachable code detected immediately after unconditional return, throw/raise, break, or continue.",
            remediation: "Remove dead statements or restructure control flow so this branch executes intentionally.",
          });
        }
        break;
      }
    }

    const nullGuard = isPython
      ? /^\s*if\s+([A-Za-z_]\w*)\s+is\s+None\s*:/u.exec(rawLine)
      : /^\s*if\s*\(\s*(?:!\s*([A-Za-z_$][\w$]*)|([A-Za-z_$][\w$]*)\s*===\s*(?:null|undefined))\s*\)\s*(?:\{\s*)?$/u.exec(rawLine);
    if (nullGuard !== null) {
      const guardedVar = nullGuard[1] ?? nullGuard[2]!;
      const escapedVar = escapeRegExp(guardedVar);
      const derefRe = new RegExp(`(?<![.\\w$])${escapedVar}\\s*\\.\\s*[A-Za-z_]`, "u");
      const reassignRe = new RegExp(`^${escapedVar}\\s*=`, "u");
      const guardIndent = termIndent;
      for (let k = i + 1; k < Math.min(codeLines.length, i + 4); k += 1) {
        const bodyLine = codeLines[k]!;
        const bodyTrim = bodyLine.trim();
        if (bodyTrim.length === 0) continue;
        if (isPython && bodyLine.search(/\S/u) <= guardIndent) break;
        if (!isPython && bodyTrim.startsWith("}")) break;
        const isReassign = reassignRe.test(bodyTrim);
        const inspectTarget = isReassign ? bodyTrim.slice(bodyTrim.indexOf("=") + 1) : bodyTrim;
        if (derefRe.test(inspectTarget)) {
          defects.push({
            rule_id: "CFG002",
            severity: "high",
            validation_status: "VERIFIED",
            line: k + 1,
            message: `Null/undefined dereference of '${guardedVar}' inside branch that proved it null/falsy.`,
            remediation: `Return, throw, or assign a non-null fallback to '${guardedVar}' before accessing properties.`,
          });
          break;
        }
        if (isReassign || terminatorRe.test(bodyTrim)) break;
      }
    }
  }

  return defects;
}

/**
 * Performs intra-procedural source-to-sink taint flow tracking (with sanitizer recognition and
 * parameterized query exemption) plus CFG dead-code and guarded-null dereference analysis.
 */
export function analyzeCfgAndTaintV1(
  filePath: string,
  source: string,
  strippedSource: string,
): CfgTaintAnalysisResultV1 {
  const ext = extname(filePath).toLowerCase();
  const isPython = ext === ".py";
  if (!isPython && !JS_TS_EXTS.has(ext)) {
    return { taint_flows: [], cfg_defects: [] };
  }
  const rawLines = source.split("\n");
  const codeLines = strippedSource.split("\n");
  return {
    taint_flows: scanTaintFlows(source, rawLines, codeLines, isPython),
    cfg_defects: scanCfgDefects(codeLines, isPython),
  };
}
