# Security Amendment Proposal — `cross-spawn@7.1.2` Runtime Dependency Remediation

- **Document ID:** `SEC-AMEND-2026-12-14-CROSS-SPAWN-7.1.2`
- **Target Implementation Branch:** `feat/astra-v2-implementation` (frozen paths unchanged without explicit founder approval)
- **Isolated Remediation Branch:** `sec/remediate-cross-spawn-7.1.2` (historical baseline `fc7c78f0bb5e0ffd1ad41ed4b57d9cf176af09ad`, rebased onto unified `feat/astra-v2-implementation` head in Wave 5)
- **Status:** **PROPOSED — AWAITING EXPLICIT FOUNDER SIGN-OFF TO LIFT `package.json` / `package-lock.json` FREEZE**

---

## 1. Executive Summary & Scope of Exception

Under the active Astra V2 engineering controls, `package.json`, `package-lock.json`, `src/receipt/**`, `src/assurance/contracts/**`, and `docs/ascout/master-plan/release-gates.json` are freeze-protected on `feat/astra-v2-implementation`.

Live `npm audit --omit=dev --json` on `feat/astra-v2-implementation` (`cross-spawn@7.0.6`, 7 production packages, 418 lockfile packages total) reports **1 critical / 1 total production vulnerability** affecting the sole direct runtime dependency `cross-spawn@7.0.6`:

| GHSA ID | CVE ID | Affected Range | Severity | CWE | Title |
|---|---|---|---|---|---|
| `GHSA-ghv9-86vm-4v8m` | `CVE-2026-137199` | `>=7.0.0 <7.1.0` | Critical | `CWE-78` | Command injection on Windows when spawning batch files |
| `GHSA-m6qr-m48x-3xhh` | `CVE-2026-137198` | `>=7.0.4 <7.1.0` | High | `CWE-88` | Argument injection on Windows via backslashes before a double quote |
| `GHSA-w3gc-668g-rf8f` | `CVE-2026-137197` | `>=7.0.0 <7.1.1` | High (CVSS 8.1) | `CWE-78` | Command injection on Windows when the command is not a plain program name or path |

**Requested Narrowly Scoped Exception:**
Authorize modifying **only**:
1. `package.json` (`"cross-spawn": "7.0.6"` -> `"7.1.2"`)
2. `package-lock.json` (`node_modules/cross-spawn` resolved `https://registry.npmjs.org/cross-spawn/-/cross-spawn-7.1.2.tgz`, SRI `sha512-8BPK2r+sKWC8sDinRwLwrFMq2lXTBBwzYYEB9LiCznfMurOi4FOvQflq3XOLGG+HPdMSVpe+k/s96+AtDEOgPg==`, license `MIT`)
3. `tests/containment-windows-task-sandbox.test.ts` (aligning the `cmd.exe` assertion regex `/\/d \/s \/c /u` -> `/\/d (?:\/e:on \/v:off )?\/s \/c /u` because `cross-spawn@7.1.2` emits `/e:on /v:off`)

No changes are requested to `src/receipt/**`, `src/assurance/contracts/**`, `docs/ascout/master-plan/release-gates.json`, or any other runtime dependency.

---

## 2. Subprocess Hardening & Windows Defense-in-Depth

In addition to preparing the isolated dependency bump on `sec/remediate-cross-spawn-7.1.2`, Ascout hardens direct subprocess command construction in `src/process.ts`:
- `WINDOWS_BATCH_BREAKOUT_RE` rejects delayed-expansion variable breakouts (`![A-Za-z_][A-Za-z0-9_]*!`) and quote-adjacent batch separators while preserving literal `%TEMP%`-style tokens required by native `.cmd` shim compatibility (`tests/process-control.test.ts` & `tests/process-windows-arg-hardening.test.ts`).
- Note: Native Node/POSIX process isolation tests and Windows argument hardening pass on both `feat/astra-v2-implementation` (`cross-spawn@7.0.6`) and the isolated remediation branch (`cross-spawn@7.1.2`).

---

## 3. Isolated Verification Evidence (`sec/remediate-cross-spawn-7.1.2`)

- **Diff surface from base `feb9418791446b1fe05f1d079ef0eb2e99840541` to `fc7c78f0bb5e0ffd1ad41ed4b57d9cf176af09ad`:** strictly 3 files (`package.json`, `package-lock.json`, `tests/containment-windows-task-sandbox.test.ts`, +6/-6 lines).
- Rebased on unified Wave 1–5 HEAD (`NEW_SEC_HEAD`) and re-verified with `npm audit --omit=dev --json` (targeting 0 vulnerabilities across 7 production / 418 lockfile packages), `npm run typecheck`, `npm run build`, and subprocess/sandbox/packaging qualification suites in an isolated worktree without mutating `feat/astra-v2-implementation`.

---

## 4. Governance Controls Preserved

- **R1 / Release Gates:** Human R1 sign-off and `docs/ascout/master-plan/release-gates.json` (`NO-GO`) remain unchanged; independent AI audits are never represented as human R1 sign-off.
- **No Unapproved Promotion:** `sec/remediate-cross-spawn-7.1.2` MUST NOT be merged into `feat/astra-v2-implementation` or released until the founder explicitly approves lifting the dependency-lock freeze for `cross-spawn@7.1.2`.
